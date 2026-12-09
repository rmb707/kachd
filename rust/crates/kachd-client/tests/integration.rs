mod support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use kachd_client::{
    api::Origin,
    mls::{legacy_raw, secure_raw, MlsManager},
    store::{LocalStore, OutboxItem, OutboxRoute},
    ClientError, KachdEngine,
};
use kachd_protocol::{
    auth::LoginRequest, discovery::ServerCapabilities, ffi::FfiCommand,
    messaging::CreatePollRequest, realtime::WsClientFrame,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::{storage_key, MockServer, Reply, TempDir};
use uuid::Uuid;

#[test]
fn origin_validation_normalizes_only_valid_origins() {
    assert_eq!(
        "HTTPS://Example.Com:443/"
            .parse::<Origin>()
            .unwrap()
            .as_str(),
        "https://example.com"
    );
    assert_eq!(
        "http://localhost:9876/".parse::<Origin>().unwrap().as_str(),
        "http://localhost:9876"
    );
    assert_eq!(
        "http://127.0.0.1"
            .parse::<Origin>()
            .unwrap()
            .websocket_url()
            .as_str(),
        "ws://127.0.0.1/api/v1/ws"
    );
    for invalid in [
        "http://example.com",
        "http://127.1",
        "http://127.0.0.2",
        "https://user@example.com",
        "https://example.com/a/..",
        "https://example.com?",
        "https://example.com/#",
        "https://example.com\\",
        "https:example.com",
    ] {
        assert!(invalid.parse::<Origin>().is_err(), "accepted {invalid}");
    }
}

#[test]
fn sqlite_reopens_encrypted_cache_drafts_sessions_and_outbox() {
    let dir = TempDir::new();
    let origin: Origin = "https://example.com".parse().unwrap();
    let key = storage_key(42);
    let account = Uuid::new_v4();
    let other = Uuid::new_v4();
    let target = Uuid::new_v4();
    let cursor = Uuid::new_v4();
    let secret = "one unmistakable secret draft";
    let item = OutboxItem {
        id: Uuid::new_v4(),
        route: OutboxRoute::ChannelMessage(target),
        body: json!({"content":secret}),
    };
    let first = LocalStore::open(dir.path(), origin.clone(), &key).unwrap();
    let path = first.path().to_path_buf();
    first.put_draft(account, target, secret).unwrap();
    first
        .put_cache(account, "messages", &json!([secret]))
        .unwrap();
    first
        .put_session(account, &json!({"userId":account}))
        .unwrap();
    first.put_read_cursor(account, target, &cursor).unwrap();
    first.enqueue(account, &item).unwrap();
    first.enqueue(account, &item).unwrap();
    drop(first);
    let bytes = std::fs::read(path).unwrap();
    assert!(!bytes
        .windows(secret.len())
        .any(|window| window == secret.as_bytes()));
    assert!(matches!(
        LocalStore::open(dir.path(), origin.clone(), &storage_key(43)),
        Err(ClientError::Seal)
    ));
    let reopened = LocalStore::open(dir.path(), origin, &key).unwrap();
    assert_eq!(
        reopened.draft(account, target).unwrap().as_deref(),
        Some(secret)
    );
    assert_eq!(
        reopened.cache::<Value>(account, "messages").unwrap(),
        Some(json!([secret]))
    );
    assert_eq!(
        reopened.session::<Value>(account).unwrap(),
        Some(json!({"userId":account}))
    );
    assert_eq!(
        reopened.read_cursor::<Uuid>(account, target).unwrap(),
        Some(cursor)
    );
    assert_eq!(reopened.outbox(account).unwrap(), vec![item.clone()]);
    assert!(reopened.outbox(other).unwrap().is_empty());
    assert_eq!(reopened.draft(other, target).unwrap(), None);
    reopened.remove_outbox_item(account, item.id).unwrap();
    assert!(reopened.outbox(account).unwrap().is_empty());
    let second = LocalStore::open(
        dir.path(),
        "https://other.example.com".parse().unwrap(),
        &key,
    )
    .unwrap();
    assert_ne!(second.path(), reopened.path());
    assert_eq!(second.draft(account, target).unwrap(), None);
}

#[test]
fn sqlite_rejects_origin_swaps_and_authenticated_record_tampering() {
    let dir = TempDir::new();
    let key = storage_key(8);
    let origin: Origin = "https://first.example.com".parse().unwrap();
    let other: Origin = "https://second.example.com".parse().unwrap();
    let store = LocalStore::open(dir.path(), origin, &key).unwrap();
    let other = LocalStore::open(dir.path(), other, &key).unwrap();
    let a = store.path().to_path_buf();
    let b = other.path().to_path_buf();
    let other_origin = other.origin().clone();
    let account = Uuid::new_v4();
    let target = Uuid::new_v4();
    store.put_draft(account, target, "integrity check").unwrap();
    let origin = store.origin().clone();
    drop(store);
    drop(other);
    std::fs::copy(&a, &b).unwrap();
    assert!(matches!(
        LocalStore::open(dir.path(), other_origin, &key),
        Err(ClientError::Seal)
    ));
    let store = LocalStore::open(dir.path(), origin, &key).unwrap();
    rusqlite::Connection::open(a)
        .unwrap()
        .execute(
            "UPDATE records SET sealed=zeroblob(length(sealed)) WHERE bucket='draft'",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.draft(account, target),
        Err(ClientError::Seal)
    ));
}

#[test]
fn mls_device_identity_is_per_account_and_survives_reopen() {
    let dir = TempDir::new();
    let origin: Origin = "https://example.com".parse().unwrap();
    let store = Arc::new(LocalStore::open(dir.path(), origin.clone(), &storage_key(9)).unwrap());
    let account_a = Uuid::new_v4();
    let account_b = Uuid::new_v4();
    let a = MlsManager::new(store.clone(), account_a).unwrap();
    let b = MlsManager::new(store.clone(), account_b).unwrap();
    assert_ne!(a.device_id(), b.device_id());
    let status = a.status().unwrap();
    assert!(!status.enrolled);
    assert_eq!(status.key_packages_remaining, 0);
    assert_eq!(status.active_group_count, 0);
    let device = a.device_id();
    drop((a, store));
    let store = Arc::new(LocalStore::open(dir.path(), origin, &storage_key(9)).unwrap());
    assert_eq!(MlsManager::new(store, account_a).unwrap().device_id(), device);
    // The audited native engine stays linked for raw pass-through callers.
    assert_eq!(secure_raw(&json!({"op":"version"})).unwrap()["recordStorageVersion"], 2);
}

#[test]
fn legacy_reader_restores_decrypts_and_locks_existing_history() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../packages/kachd_native/test/fixtures/legacy-webcrypto-v1.json"
    ))
    .unwrap();
    let account = Uuid::new_v4();
    assert_eq!(
        legacy_raw(&json!({"op":"version"})).unwrap()["abiVersion"],
        1
    );
    let opened = legacy_raw(&json!({"op":"restore","accountId":account,"phrase":vector["phrase"],"backup":vector["backup"]})).unwrap();
    let request = json!({"op":"decrypt_dm","accountId":account,"handle":opened["handle"],"peerPublicKey":vector["peerPublicKey"],"ciphertext":vector["dm"]["ciphertext"],"nonce":vector["dm"]["nonce"]});
    assert_eq!(
        legacy_raw(&request).unwrap()["plaintext"],
        vector["dm"]["plaintext"]
    );
    legacy_raw(&json!({"op":"lock_account","accountId":account})).unwrap();
    assert_eq!(legacy_raw(&request).unwrap_err().code(), "locked");
    assert_eq!(
        secure_raw(&json!({"op":"bad_op"})).unwrap_err().code(),
        "invalid_input"
    );
}

#[tokio::test]
async fn engine_dispatches_http_and_realtime_and_queues_offline_messages() {
    let dir = TempDir::new();
    let account = Uuid::new_v4();
    let session = Uuid::new_v4();
    let channel = Uuid::new_v4();
    let conversation = Uuid::new_v4();
    let now = Utc::now();
    let server = MockServer::start(|origin| Box::new(move |request| {
        let features = ServerCapabilities::default();
        let user = json!({"id":account,"username":"native","displayName":"Native User","status":"online","isInstanceOwner":false,"createdAt":now});
        if !matches!(request.path.as_str(), "/.well-known/kachd-instance" | "/api/v1/auth/login") {
            assert_eq!(request.header("authorization"), Some("Bearer token"));
        }
        let data = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/.well-known/kachd-instance") => return Reply::Json(200, json!({"product":"kachd","protocolVersion":1,"serverVersion":"0.8.0","instanceName":"Loopback","canonicalOrigin":origin,"authMode":"local","localAuthEnabled":true,"registrationMode":"open","oidcEnabled":false,"privateInstanceNativeLogin":true,"websocketPath":"/api/v1/ws","features":features})),
            ("POST", "/api/v1/auth/login") => { assert_eq!(request.body["identifier"], "native"); json!({"token":"token","sessionId":session,"expiresAt":now,"user":user,"capabilities":features}) }
            ("GET", "/api/v1/bootstrap") => json!({"user":user,"instanceName":"Loopback","canonicalOrigin":origin,"capabilities":features,"unreadNotifications":0,"unreadDms":0}),
            ("GET", "/api/v1/communities" | "/api/v1/vault/files" | "/api/v1/notifications") => json!([]),
            ("GET", "/api/v1/conversations") => json!([{"id":conversation,"kind":"direct","participants":[],"encryptionMode":"plaintext","unreadCount":0,"createdAt":now}]),
            ("GET", "/api/v1/ws") => return Reply::WebSocket(vec![json!({"type":"ready","user_id":account,"session_id":session,"server_time_ms":0})]),
            ("POST", path) if path == format!("/api/v1/channels/{channel}/messages") => {
                assert_eq!(request.body["content"], "test message");
                assert!(request.body["clientNonce"].is_string());
                json!({"id":Uuid::new_v4(),"channelId":channel,"authorId":account,"authorUsername":"native","authorDisplayName":"Native User","content":"test message","pinned":false,"attachments":[],"reactions":[],"createdAt":now})
            }
            ("POST", path) if path == format!("/api/v1/channels/{channel}/polls") => {
                assert_eq!(request.body["question"], "Survey?");
                json!({"id":Uuid::new_v4(),"channelId":channel,"createdBy":account,"question":"Survey?","allowMultiple":false,"closed":false,"totalVotes":0,"options":[],"createdAt":now})
            }
            ("POST", path) if path == format!("/api/v1/conversations/{conversation}/messages") => {
                assert_eq!(request.body["content"], "test DM");
                json!({"id":Uuid::new_v4(),"conversationId":conversation,"senderId":account,"senderUsername":"native","senderDisplayName":"Native User","content":"test DM","encryptionMode":"plaintext","attachments":[],"reactions":[],"createdAt":now})
            }
            _ => panic!("unexpected request {} {}", request.method, request.path),
        };
        Reply::Json(200, json!({"ok":true,"data":data}))
    })).await;
    let engine = KachdEngine::new();
    assert_eq!(
        execute(
            &engine,
            FfiCommand::DiscoverInstance {
                base_url: server.origin.clone()
            }
        )
        .await["instanceName"],
        "Loopback"
    );
    execute(
        &engine,
        FfiCommand::ConfigureInstance {
            base_url: server.origin.clone(),
            storage_dir: dir.path().display().to_string(),
            storage_key_b64: storage_key(10),
        },
    )
    .await;
    execute(
        &engine,
        FfiCommand::Login {
            request: LoginRequest {
                identifier: "native".into(),
                password: "test fixture".into(),
                device_name: None,
                platform: None,
            },
        },
    )
    .await;
    for command in [
        FfiCommand::Bootstrap,
        FfiCommand::ListCommunities,
        FfiCommand::ListConversations,
        FfiCommand::ListVaultFiles,
        FfiCommand::ListNotifications { filter: None },
    ] {
        execute(&engine, command).await;
    }
    let send = || FfiCommand::SendMessage {
        channel_id: channel,
        content: "test message".into(),
        reply_to_id: None,
        attachment_ids: None,
    };
    assert_eq!(execute(&engine, send()).await["content"], "test message");
    execute(
        &engine,
        FfiCommand::CreatePoll {
            channel_id: channel,
            request: CreatePollRequest {
                question: "Survey?".into(),
                options: vec!["One".into(), "Two".into()],
                allow_multiple: None,
                expires_in_seconds: None,
            },
        },
    )
    .await;
    assert_eq!(
        execute(
            &engine,
            FfiCommand::SendDmMessage {
                conversation_id: conversation,
                content: "test DM".into(),
                reply_to_id: None
            }
        )
        .await["content"],
        "test DM"
    );
    execute(&engine, FfiCommand::ConnectRealtime).await;
    engine
        .send_realtime(WsClientFrame::Subscribe {
            channel_ids: vec![channel],
            conversation_ids: vec![conversation],
            community_ids: vec![],
        })
        .await
        .unwrap();
    engine
        .send_realtime(WsClientFrame::Presence {
            status: "online".into(),
            custom_status: None,
        })
        .await
        .unwrap();
    engine
        .send_realtime(WsClientFrame::Typing {
            channel_id: Some(channel),
            conversation_id: None,
        })
        .await
        .unwrap();
    engine
        .send_realtime(WsClientFrame::Ping { ts: 12 })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut ready = false;
        let mut pong = false;
        while !ready || !pong {
            let events = execute(&engine, FfiCommand::DrainRealtimeEvents).await;
            for event in events["events"].as_array().unwrap() {
                ready |= event["type"] == "ready" && event["user_id"] == account.to_string();
                pong |= event["type"] == "pong" && event["ts"] == 12;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(engine.outbox().await.unwrap().is_empty());
    drop(server);
    assert_eq!(
        execute(&engine, FfiCommand::ListCommunities).await,
        json!([])
    );
    assert_eq!(execute(&engine, send()).await["queued"], true);
    assert_eq!(engine.outbox().await.unwrap().len(), 1);
}

/// Mock of the kachd-server enrollment contract that strictly verifies every
/// Ed25519 proof the client produces (enrollment, session binding, device list).
#[derive(Default)]
struct EnrollmentMock {
    signing_key: Option<VerifyingKey>,
    device_id: Option<String>,
    enroll_challenge: Vec<u8>,
    device_challenge: Vec<u8>,
    proofs: usize,
    list_version: i64,
    packages: usize,
}

fn verify(key: &VerifyingKey, context: &[u8], challenge: &[u8], signature: &Value) {
    let mut message = context.to_vec();
    message.extend_from_slice(challenge);
    let signature = STANDARD.decode(signature.as_str().unwrap()).unwrap();
    key.verify_strict(&message, &Signature::from_slice(&signature).unwrap())
        .expect("valid Ed25519 proof");
}

#[tokio::test]
async fn enrollment_signs_server_challenges_and_publishes_key_packages() {
    let dir = TempDir::new();
    let account = Uuid::new_v4();
    let session = Uuid::new_v4();
    let state = Arc::new(Mutex::new(EnrollmentMock::default()));
    let server = MockServer::start(|origin| {
        let state = state.clone();
        Box::new(move |request| {
            assert_eq!(request.header("authorization"), Some("Bearer enrollment-test"));
            let mut mock = state.lock().unwrap();
            let device_record = |mock: &EnrollmentMock| json!({"deviceId":mock.device_id,"userId":account,"platform":"linux","deviceName":"Laptop",
                "signingPublicKeyB64":STANDARD.encode(mock.signing_key.unwrap().as_bytes()),"credentialB64":"e30=","status":"active","createdAt":Utc::now()});
            let data = match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/api/secure/v1/realm") => json!({"realmId":"kachd:test","origin":origin,"protocolVersion":1,"cipherSuite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519","mlsEnabled":true}),
                ("POST", "/api/secure/v1/enroll/start") => {
                    let key: [u8; 32] = STANDARD.decode(request.body["signingPublicKeyB64"].as_str().unwrap()).unwrap().try_into().unwrap();
                    mock.signing_key = Some(VerifyingKey::from_bytes(&key).unwrap());
                    mock.device_id = Some(request.body["deviceId"].as_str().unwrap().to_owned());
                    assert_eq!(request.body["platform"], "linux");
                    let credential: Value = serde_json::from_slice(&STANDARD.decode(request.body["credentialB64"].as_str().unwrap()).unwrap()).unwrap();
                    assert_eq!(credential["identity"], format!("kachd/v1/{account}/{}", request.body["deviceId"].as_str().unwrap()));
                    assert_eq!(STANDARD.decode(credential["mlsSignatureKeyB64"].as_str().unwrap()).unwrap().len(), 32);
                    mock.enroll_challenge = vec![3; 32];
                    json!({"enrollmentId":session,"challengeB64":STANDARD.encode(&mock.enroll_challenge),"expiresAt":Utc::now()})
                }
                ("POST", "/api/secure/v1/enroll/verify") => {
                    assert_eq!(request.body["enrollmentId"], session.to_string());
                    verify(&mock.signing_key.unwrap(), b"kachd-secure/v1/enroll\0", &mock.enroll_challenge, &request.body["signatureB64"]);
                    device_record(&mock)
                }
                ("POST", "/api/secure/v1/devices/challenge") => {
                    assert_eq!(request.body["deviceId"].as_str(), mock.device_id.as_deref());
                    mock.device_challenge = vec![mock.proofs as u8 + 10; 32];
                    json!({"challengeId":session,"challengeB64":STANDARD.encode(&mock.device_challenge),"expiresAt":Utc::now()})
                }
                ("POST", "/api/secure/v1/devices/prove") => {
                    verify(&mock.signing_key.unwrap(), b"kachd-secure/v1/device-proof\0", &mock.device_challenge, &request.body["signatureB64"]);
                    mock.proofs += 1;
                    json!({"sessionId":session,"deviceId":mock.device_id,"boundAt":Utc::now(),"device":device_record(&mock)})
                }
                ("GET", "/api/secure/v1/device-lists") => json!({"userId":account,"version":null,"devices":[device_record(&mock)]}),
                ("POST", "/api/secure/v1/device-lists") => {
                    assert_eq!(request.body["version"], 1);
                    let list = STANDARD.decode(request.body["deviceListB64"].as_str().unwrap()).unwrap();
                    let mut signed = b"kachd-secure/v1/device-list\0".to_vec();
                    signed.extend_from_slice(account.as_bytes());
                    signed.extend_from_slice(&1u64.to_be_bytes());
                    signed.extend_from_slice(&Sha256::digest(&list));
                    verify(&mock.signing_key.unwrap(), &signed, &[], &request.body["signatureB64"]);
                    mock.list_version = 1;
                    json!({"userId":account,"version":1,"devices":[device_record(&mock)]})
                }
                ("GET", "/api/secure/v1/key-packages/inventory") => json!([{"deviceId":mock.device_id,"available":mock.packages,"reserved":0}]),
                ("POST", "/api/secure/v1/key-packages/publish") => {
                    assert_eq!(request.body["deviceId"].as_str(), mock.device_id.as_deref());
                    let packages = request.body["keyPackagesB64"].as_array().unwrap();
                    assert_eq!(packages.len(), 20);
                    assert!(packages.iter().all(|p| STANDARD.decode(p.as_str().unwrap()).is_ok_and(|b| b.len() > 64)));
                    mock.packages += packages.len();
                    json!({"deviceId":mock.device_id,"published":packages.len(),"duplicates":0,"available":mock.packages})
                }
                _ => panic!("unexpected request {} {}", request.method, request.path),
            };
            Reply::Json(200, json!({"ok":true,"data":data}))
        })
    })
    .await;
    let origin: Origin = server.origin.parse().unwrap();
    let store = Arc::new(LocalStore::open(dir.path(), origin.clone(), &storage_key(5)).unwrap());
    let api = kachd_client::api::ApiClient::new(origin)
        .unwrap()
        .with_token(zeroize::Zeroizing::new("enrollment-test".into()))
        .unwrap();
    let manager = MlsManager::new(store.clone(), account).unwrap();
    assert!(manager.enroll(&api, " ".into(), "linux".into()).await.is_err());
    assert!(manager.enroll(&api, "Laptop".into(), "beos".into()).await.is_err());
    let enrolled = manager.enroll(&api, "Laptop".into(), "linux".into()).await.unwrap();
    assert_eq!(enrolled["stage"], "enrolled");
    let status = manager.status().unwrap();
    assert!(status.enrolled);
    assert_eq!(status.key_packages_remaining, 20);
    assert_eq!(state.lock().unwrap().proofs, 1);
    assert_eq!(state.lock().unwrap().list_version, 1);
    let device_id = manager.device_id();
    drop(manager);
    // A new session on the reopened store re-proves possession of the same device key.
    let manager = MlsManager::new(store, account).unwrap();
    assert_eq!(manager.device_id(), device_id);
    assert!(manager.status().unwrap().enrolled);
    manager.bind_session(&api).await.unwrap();
    assert_eq!(state.lock().unwrap().proofs, 2);
    let again = manager.enroll(&api, "Laptop".into(), "linux".into()).await.unwrap();
    assert_eq!(again["status"]["keyPackagesRemaining"], 20);
    assert_eq!(state.lock().unwrap().packages, 20, "no duplicate key package batch");
}

async fn execute(engine: &KachdEngine, command: FfiCommand) -> Value {
    let response = engine.execute_command(command).await;
    assert!(response.ok, "{:?}", response.error);
    response.data.unwrap()
}

#[test]
fn forgetting_one_account_removes_its_device_records_and_keeps_the_other_account() {
    let dir = TempDir::new();
    let origin: Origin = "https://example.com".parse().unwrap();
    let key = storage_key(43);
    let store = Arc::new(LocalStore::open(dir.path(), origin.clone(), &key).unwrap());
    let (leaving, remaining, target) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let leaving_device = MlsManager::new(store.clone(), leaving).unwrap().device_id();
    let remaining_device = MlsManager::new(store.clone(), remaining).unwrap().device_id();
    for user in [leaving, remaining] {
        store.put_draft(user, target, "draft").unwrap();
        store.put_cache(user, "list", &json!(["cached"])).unwrap();
        store.put_session(user, &json!({"name":"session"})).unwrap();
    }
    let db = rusqlite::Connection::open(store.path()).unwrap();
    for (user, device) in [(leaving, leaving_device), (remaining, remaining_device)] {
        db.execute("INSERT INTO records (scope,bucket,name,sealed) VALUES (?1,'mls','scope-test',X'01')", [format!("{user}:{device}")]).unwrap();
    }
    store.forget_account(leaving).unwrap();
    store.forget_account(leaving).unwrap();
    let scoped: Vec<String> = db.prepare("SELECT scope FROM records WHERE bucket='mls' AND name='scope-test'").unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(scoped, vec![format!("{remaining}:{remaining_device}")]);
    drop(store);
    let store = Arc::new(LocalStore::open(dir.path(), origin, &key).unwrap());
    assert!(store.session::<Value>(leaving).unwrap().is_none());
    assert!(store.draft(leaving, target).unwrap().is_none());
    assert!(store.cache::<Value>(leaving, "list").unwrap().is_none());
    assert_ne!(MlsManager::new(store.clone(), leaving).unwrap().device_id(), leaving_device);
    assert_eq!(MlsManager::new(store.clone(), remaining).unwrap().device_id(), remaining_device);
    assert_eq!(store.draft(remaining, target).unwrap().as_deref(), Some("draft"));
    assert!(store.cache::<Value>(remaining, "list").unwrap().is_some());
    assert!(store.session::<Value>(remaining).unwrap().is_some());
}
