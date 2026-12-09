//! Real OpenMLS end to end through the desktop adapter (`ClientMlsCrypto` -> `kachd-client`):
//! two and three enrolled desktop devices talk through an in-process `/api/secure/v1`
//! delivery service speaking `kachd-protocol::secure`, proving that:
//!   * an unenrolled device never sends anything into a private conversation,
//!   * 1-click enrollment flips `NotEnrolled -> Ready` and opens the private composer,
//!   * messages are encrypted in transit (no HTTP request ever carries plaintext),
//!   * 1:1 and 3-member group conversations are readable by their members,
//!   * history survives an app restart over the same encrypted SQLite store, and
//!   * a server without `/api/secure/v1` fails closed cleanly.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use kachd_desktop::{
    crypto::{self, Composer, DmCrypto, MlsDeviceStatus, MODE_MLS},
    mls::{ClientMlsCrypto, Enrollment},
};
use kachd_protocol::{
    discovery::ServerCapabilities,
    dm::{DmConversationSummary, DmMessageItem, KeyPackageRecord, MlsLogEnvelope, SecureDeviceRecord},
    secure::{
        AcceptDmGroupResponse, DeviceChallengeResponse, DeviceListView, DeviceSessionView,
        KeyPackageInventoryItem, KeyPackagePublishResult, KeyPackageReservation, MlsGroupState,
        MlsLogPage, MlsPublishResponse, MlsWelcomeView, ReservedKeyPackage,
    },
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use uuid::Uuid;

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    raw_body: String,
}

#[derive(Clone)]
struct PendingEnrollment {
    device_id: String,
    user_id: Uuid,
    platform: String,
    device_name: String,
    signing_public_key_b64: String,
    credential_b64: String,
}

#[derive(Clone)]
struct GroupRec {
    state: MlsGroupState,
    entries: Vec<MlsLogEnvelope>,
    welcomes: Vec<MlsWelcomeView>,
}

#[derive(Default)]
struct Service {
    enrollments: HashMap<Uuid, PendingEnrollment>,
    devices: BTreeMap<Uuid, Vec<SecureDeviceRecord>>,
    device_lists: BTreeMap<Uuid, (i64, String, String, String)>,
    packages: HashMap<String, Vec<KeyPackageRecord>>,
    groups: HashMap<Uuid, GroupRec>,
    conversations: Vec<Value>,
    dm_messages: HashMap<Uuid, Vec<DmMessageItem>>,
    names: HashMap<Uuid, (String, String)>,
}

impl Service {
    fn respond(&mut self, origin: &str, account: Uuid, method: &str, raw_path: &str, body: Value) -> (u16, Value) {
        let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
        let params: HashMap<&str, &str> = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .collect();
        let caps = serde_json::to_value(ServerCapabilities::full_self_host(true, true, true, false)).unwrap();
        let (uname, dname) = self.names.get(&account).cloned().unwrap_or_else(|| ("me".into(), "Me".into()));

        let data: Value = match (method, path) {
            ("GET", "/api/v1/bootstrap") => json!({
                "user": {
                    "id": account, "username": uname, "displayName": dname,
                    "email": format!("{uname}@example.com"), "avatarUrl": null, "bannerUrl": null,
                    "bio": "", "status": "online", "customStatus": null,
                    "isInstanceOwner": false, "createdAt": Utc::now()
                },
                "instanceName": "Loopback", "canonicalOrigin": origin, "capabilities": caps,
                "unreadNotifications": 0, "unreadDms": 0
            }),
            ("GET", "/api/v1/conversations") => Value::Array(
                self.conversations
                    .iter()
                    .filter(|c| c["participants"].as_array().is_some_and(|p| p.iter().any(|u| u["userId"] == account.to_string())))
                    .cloned()
                    .collect(),
            ),
            ("GET", p) if (p.starts_with("/api/v1/conversations/") || p.starts_with("/api/v1/groups/")) && p.ends_with("/messages") => {
                let parts: Vec<&str> = p.split('/').collect();
                let cid = Uuid::parse_str(parts[4]).unwrap();
                let rows = self.dm_messages.get(&cid).cloned().unwrap_or_default();
                serde_json::to_value(kachd_protocol::Page::new(rows, None)).unwrap()
            }
            ("GET", "/api/secure/v1/realm") => json!({
                "realmId": "kachd:loopback", "origin": origin, "protocolVersion": 1,
                "cipherSuite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", "mlsEnabled": true
            }),
            ("POST", "/api/secure/v1/enroll/start") => {
                let eid = Uuid::new_v4();
                self.enrollments.insert(eid, PendingEnrollment {
                    device_id: body["deviceId"].as_str().unwrap().to_string(),
                    user_id: account,
                    platform: body["platform"].as_str().unwrap().to_string(),
                    device_name: body["deviceName"].as_str().unwrap().to_string(),
                    signing_public_key_b64: body["signingPublicKeyB64"].as_str().unwrap().to_string(),
                    credential_b64: body["credentialB64"].as_str().unwrap().to_string(),
                });
                json!({"enrollmentId": eid, "challengeB64": STANDARD.encode([7u8; 32]), "expiresAt": Utc::now()})
            }
            ("POST", "/api/secure/v1/enroll/verify") => {
                let eid = Uuid::parse_str(body["enrollmentId"].as_str().unwrap()).unwrap();
                let p = self.enrollments.remove(&eid).unwrap();
                let rec = SecureDeviceRecord {
                    device_id: p.device_id,
                    user_id: p.user_id,
                    platform: p.platform,
                    device_name: p.device_name,
                    signing_public_key_b64: p.signing_public_key_b64,
                    credential_b64: p.credential_b64,
                    status: "active".into(),
                    created_at: Utc::now(),
                };
                let entry = self.devices.entry(account).or_default();
                if !entry.iter().any(|d| d.device_id == rec.device_id) {
                    entry.push(rec.clone());
                }
                serde_json::to_value(rec).unwrap()
            }
            ("POST", "/api/secure/v1/devices/challenge") => serde_json::to_value(DeviceChallengeResponse {
                challenge_id: Uuid::new_v4(),
                challenge_b64: STANDARD.encode([9u8; 32]),
                expires_at: Utc::now(),
            })
            .unwrap(),
            ("POST", "/api/secure/v1/devices/prove") | ("GET", "/api/secure/v1/devices/session") => {
                let dev = self.devices.get(&account).and_then(|v| v.first()).cloned();
                serde_json::to_value(DeviceSessionView {
                    session_id: Uuid::new_v4(),
                    device_id: dev.as_ref().map(|d| d.device_id.clone()),
                    bound_at: Some(Utc::now()),
                    device: dev,
                })
                .unwrap()
            }
            ("GET", "/api/secure/v1/device-lists") => self.device_list_view(account),
            ("POST", "/api/secure/v1/device-lists") => {
                let ver = body["version"].as_i64().unwrap();
                let list_b64 = body["deviceListB64"].as_str().unwrap().to_string();
                let sig_b64 = body["signatureB64"].as_str().unwrap_or_default().to_string();
                let signer = self.devices.get(&account).and_then(|v| v.first()).map(|d| d.device_id.clone()).unwrap_or_default();
                self.device_lists.insert(account, (ver, list_b64, sig_b64, signer));
                self.device_list_view(account)
            }
            ("GET", p) if p.starts_with("/api/secure/v1/users/") && p.ends_with("/device-lists") => {
                let parts: Vec<&str> = p.split('/').collect();
                let target = Uuid::parse_str(parts[5]).unwrap();
                self.device_list_view(target)
            }
            ("GET", "/api/secure/v1/key-packages/inventory") => {
                let items: Vec<KeyPackageInventoryItem> = self
                    .devices
                    .get(&account)
                    .into_iter()
                    .flatten()
                    .map(|d| KeyPackageInventoryItem {
                        device_id: d.device_id.clone(),
                        available: self.packages.get(&d.device_id).map(|v| v.len() as i64).unwrap_or(0),
                        reserved: 0,
                    })
                    .collect();
                serde_json::to_value(items).unwrap()
            }
            ("POST", "/api/secure/v1/key-packages/publish") => {
                let did = body["deviceId"].as_str().unwrap().to_string();
                let pkgs = body["keyPackagesB64"].as_array().unwrap();
                let bucket = self.packages.entry(did.clone()).or_default();
                for kp in pkgs {
                    bucket.push(KeyPackageRecord {
                        id: Uuid::new_v4(),
                        user_id: account,
                        device_id: did.clone(),
                        key_package_b64: kp.as_str().unwrap().to_string(),
                        created_at: Utc::now(),
                    });
                }
                serde_json::to_value(KeyPackagePublishResult {
                    device_id: did,
                    published: pkgs.len() as i64,
                    duplicates: 0,
                    available: bucket.len() as i64,
                })
                .unwrap()
            }
            ("POST", "/api/secure/v1/dm-key-reservations/reserve") => {
                let caller_did = self.devices.get(&account).and_then(|v| v.first()).map(|d| d.device_id.clone()).unwrap_or_default();
                let mut reserved = Vec::new();
                for uid in body["targetUserIds"].as_array().into_iter().flatten() {
                    let target = Uuid::parse_str(uid.as_str().unwrap()).unwrap();
                    for dev in self.devices.get(&target).cloned().unwrap_or_default() {
                        if dev.device_id == caller_did {
                            continue;
                        }
                        if let Some(kp) = self.packages.get_mut(&dev.device_id).and_then(|v| v.pop()) {
                            reserved.push(ReservedKeyPackage {
                                reservation_id: Uuid::new_v4(),
                                target_user_id: target,
                                target_device_id: dev.device_id,
                                key_package: kp,
                            });
                        }
                    }
                }
                serde_json::to_value(KeyPackageReservation {
                    reservation_key: Uuid::new_v4().to_string(),
                    reservations: reserved,
                    missing_devices: vec![],
                    created: true,
                })
                .unwrap()
            }
            ("POST", "/api/secure/v1/dm-groups/accept") => {
                let cid = Uuid::parse_str(body["conversationId"].as_str().unwrap()).unwrap();
                let gid = body["mlsGroupId"].as_str().unwrap().to_string();
                let did = self.devices.get(&account).and_then(|v| v.first()).map(|d| d.device_id.clone()).unwrap_or_default();
                let state = MlsGroupState {
                    conversation_id: cid,
                    mls_group_id: gid.clone(),
                    creator_user_id: account,
                    creator_device_id: did,
                    epoch: 0,
                    last_seq: 0,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                };
                self.groups.entry(cid).or_insert_with(|| GroupRec { state: state.clone(), entries: vec![], welcomes: vec![] });
                for c in &mut self.conversations {
                    if c["id"] == cid.to_string() {
                        c["encryptionMode"] = json!(MODE_MLS);
                        c["mlsGroupId"] = json!(gid);
                    }
                }
                serde_json::to_value(AcceptDmGroupResponse { group: state, created: true }).unwrap()
            }
            ("POST", "/api/secure/v1/dm-groups/resolve") => {
                let cid = Uuid::parse_str(body["conversationId"].as_str().unwrap()).unwrap();
                match self.groups.get(&cid) {
                    Some(g) => serde_json::to_value(&g.state).unwrap(),
                    None => return (404, json!({"ok": false, "error": {"code": "not_found", "message": "no group"}})),
                }
            }
            ("POST", "/api/secure/v1/dm-groups/text/publish")
            | ("POST", "/api/secure/v1/dm-groups/members/publish") => {
                let cid = Uuid::parse_str(body["conversationId"].as_str().unwrap()).unwrap();
                let did = self.devices.get(&account).and_then(|v| v.first()).map(|d| d.device_id.clone()).unwrap_or_default();
                let kind = body["kind"].as_str().unwrap_or("application").to_string();
                let epoch = body["epoch"].as_i64().unwrap_or(0);
                let payload_b64 = body["payloadB64"].as_str().unwrap().to_string();
                let g = self.groups.get_mut(&cid).unwrap();
                g.state.last_seq += 1;
                g.state.epoch = g.state.epoch.max(epoch);
                let seq = g.state.last_seq;
                let env_id = Uuid::new_v4();
                let now = Utc::now();
                let envelope = MlsLogEnvelope {
                    conversation_id: cid,
                    mls_group_id: g.state.mls_group_id.clone(),
                    epoch,
                    seq,
                    sender_user_id: account,
                    sender_device_id: did,
                    kind: kind.clone(),
                    payload_b64: payload_b64.clone(),
                    created_at: now,
                };
                g.entries.push(envelope.clone());
                for w in body["welcomeTargets"].as_array().into_iter().flatten() {
                    g.welcomes.push(MlsWelcomeView {
                        id: Uuid::new_v4(),
                        conversation_id: cid,
                        mls_group_id: g.state.mls_group_id.clone(),
                        epoch,
                        log_seq: seq,
                        sender_user_id: account,
                        recipient_device_id: w["recipientDeviceId"].as_str().unwrap().to_string(),
                        welcome_b64: w["welcomeB64"].as_str().unwrap().to_string(),
                        created_at: now,
                        delivered_at: None,
                    });
                }
                let mirrored = if kind == "application" {
                    let msg = DmMessageItem {
                        id: env_id,
                        conversation_id: cid,
                        sender_id: account,
                        sender_username: uname,
                        sender_display_name: dname,
                        sender_avatar_url: None,
                        content: String::new(),
                        ciphertext_b64: Some(payload_b64),
                        encryption_mode: MODE_MLS.into(),
                        epoch: Some(epoch),
                        seq: Some(seq),
                        reply_to_id: None,
                        edited_at: None,
                        deleted_at: None,
                        attachments: vec![],
                        reactions: vec![],
                        created_at: now,
                    };
                    self.dm_messages.entry(cid).or_default().push(msg.clone());
                    Some(msg)
                } else {
                    None
                };
                serde_json::to_value(MlsPublishResponse { envelope, epoch: g.state.epoch, created: true, message: mirrored }).unwrap()
            }
            ("GET", "/api/secure/v1/dm-groups/members/welcome") => {
                let did = params
                    .get("deviceId")
                    .map(|s| (*s).to_string())
                    .or_else(|| self.devices.get(&account).and_then(|v| v.first()).map(|d| d.device_id.clone()))
                    .unwrap_or_default();
                let filter_cid = params.get("conversationId").and_then(|v| Uuid::parse_str(v).ok());
                let welcomes: Vec<MlsWelcomeView> = self
                    .groups
                    .values()
                    .flat_map(|g| {
                        g.welcomes
                            .iter()
                            .filter(|w| w.recipient_device_id == did && filter_cid.is_none_or(|c| w.conversation_id == c))
                            .cloned()
                    })
                    .collect();
                serde_json::to_value(welcomes).unwrap()
            }
            ("GET", "/api/secure/v1/dm-groups/text/read")
            | ("GET", "/api/secure/v1/dm-groups/receive") => {
                let cid = Uuid::parse_str(params.get("conversationId").unwrap()).unwrap();
                let after = params.get("after").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
                let g = self.groups.get(&cid).unwrap();
                let entries: Vec<MlsLogEnvelope> = g.entries.iter().filter(|e| e.seq > after).cloned().collect();
                serde_json::to_value(MlsLogPage { entries, epoch: g.state.epoch, last_seq: g.state.last_seq, has_more: false }).unwrap()
            }
            _ => return (404, json!({"ok": false, "error": {"code": "not_found", "message": format!("unhandled {method} {raw_path}")}})),
        };
        (200, json!({"ok": true, "data": data}))
    }

    fn device_list_view(&self, user_id: Uuid) -> Value {
        let devices = self.devices.get(&user_id).cloned().unwrap_or_default();
        let (version, list_b64, sig_b64, signer) = match self.device_lists.get(&user_id) {
            Some((v, l, s, d)) => (Some(*v), Some(l.clone()), Some(s.clone()), Some(d.clone())),
            None => (None, None, None, None),
        };
        serde_json::to_value(DeviceListView {
            user_id,
            version,
            device_list_b64: list_b64,
            signature_b64: sig_b64,
            signer_device_id: signer,
            created_at: version.map(|_| Utc::now()),
            devices,
        })
        .unwrap()
    }
}

async fn serve(service: Arc<Mutex<Service>>) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::<Seen>::new()));
    let origin_c = origin.clone();
    let log_c = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let service = service.clone();
            let origin = origin_c.clone();
            let log = log_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let mut content_len = 0usize;
                let mut account = Uuid::nil();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("authorization") {
                            if let Some(tok) = v.trim().strip_prefix("Bearer ") {
                                account = Uuid::parse_str(tok.trim()).unwrap_or(Uuid::nil());
                            }
                        }
                    }
                }
                while buf.len() < header_end + content_len {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let raw_body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
                log.lock().unwrap().push(Seen { method: method.clone(), path: path.clone(), raw_body: raw_body.clone() });
                let body: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
                let (status, payload) = service.lock().unwrap().respond(&origin, account, &method, &path, body);
                let payload = payload.to_string();
                let resp = format!("HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}", payload.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (origin, log)
}

fn temp_dir() -> PathBuf {
    std::env::temp_dir().join(format!("kachd-desktop-mls-e2e-{}", Uuid::new_v4()))
}

struct Desktop {
    account: Uuid,
    dir: PathBuf,
    mls: ClientMlsCrypto,
}

impl Desktop {
    async fn launch(account: Uuid, dir: PathBuf, origin: &str) -> Self {
        let mls = ClientMlsCrypto::open_in(dir.clone()).unwrap();
        mls.attach(origin, &account.to_string()).await.unwrap();
        Self { account, dir, mls }
    }

    async fn enroll(&self) {
        let res = self.mls.begin_enrollment("Kachd Desktop (Linux)", "linux").await.unwrap();
        assert_eq!(res, Enrollment::Done);
    }
}

fn participant(id: Uuid, username: &str, display: &str) -> Value {
    json!({"userId": id, "username": username, "displayName": display, "avatarUrl": null, "status": "online"})
}

fn summary(v: &Value) -> DmConversationSummary {
    serde_json::from_value(v.clone()).unwrap()
}

#[tokio::test]
async fn openmls_one_to_one_group_restart_and_no_plaintext_in_transit() {
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    let cleo_id = Uuid::new_v4();
    let direct_id = Uuid::new_v4();
    let team_id = Uuid::new_v4();
    let now = Utc::now();

    let direct = json!({
        "id": direct_id, "kind": "direct", "name": null, "ownerId": null,
        "participants": [participant(alice_id, "alice", "Alice"), participant(bob_id, "bob", "Bob")],
        "mlsGroupId": null, "encryptionMode": "pending-setup", "unreadCount": 0,
        "lastMessagePreview": null, "lastMessageAt": null, "createdAt": now
    });
    let team = json!({
        "id": team_id, "kind": "group", "name": "Founders", "ownerId": alice_id,
        "participants": [participant(alice_id, "alice", "Alice"), participant(bob_id, "bob", "Bob"), participant(cleo_id, "cleo", "Cleo")],
        "mlsGroupId": null, "encryptionMode": "pending-setup", "unreadCount": 0,
        "lastMessagePreview": null, "lastMessageAt": null, "createdAt": now
    });

    let service = Arc::new(Mutex::new(Service::default()));
    {
        let mut s = service.lock().unwrap();
        s.names.insert(alice_id, ("alice".into(), "Alice".into()));
        s.names.insert(bob_id, ("bob".into(), "Bob".into()));
        s.names.insert(cleo_id, ("cleo".into(), "Cleo".into()));
        s.conversations = vec![direct.clone(), team.clone()];
    }

    let (origin, log) = serve(service.clone()).await;
    let (mut direct_c, mut team_c) = (summary(&direct), summary(&team));
    let mut locked_private = direct_c.clone();
    locked_private.encryption_mode = MODE_MLS.into();

    let alice = Desktop::launch(alice_id, temp_dir(), &origin).await;
    let bob = Desktop::launch(bob_id, temp_dir(), &origin).await;
    let cleo = Desktop::launch(cleo_id, temp_dir(), &origin).await;

    // ── Not enrolled: the composer is closed and nothing is ever sent ─────────
    assert_eq!(alice.mls.status(), MlsDeviceStatus::NotEnrolled);
    assert!(!alice.mls.can_send_private());
    let policy = crypto::policy(&locked_private, &alice.mls);
    assert!(matches!(policy.composer, Composer::Disabled(_)), "no composer for an unenrolled device");
    assert!(policy.needs_setup);
    assert_eq!(policy.badge, Some("Private conversation"));
    let before = log.lock().unwrap().len();
    let refused = alice.mls.send(&locked_private, "sneaky plaintext", None).await.unwrap_err();
    assert!(refused.0.contains("Set up private messaging"), "{refused}");
    assert_eq!(log.lock().unwrap().len(), before, "an unenrolled send must not touch the network at all");

    // ── 1-click enrollment flips NotEnrolled -> Ready and opens composer ──────
    for d in [&alice, &bob, &cleo] {
        d.enroll().await;
        assert!(matches!(d.mls.status(), MlsDeviceStatus::Ready { .. }));
    }
    assert!(alice.mls.can_send_private());
    assert_eq!(crypto::policy(&locked_private, &alice.mls).composer, Composer::Enabled);
    // Enrolling again is a no-op, not a second device.
    assert_eq!(alice.mls.begin_enrollment("Kachd Desktop (Linux)", "linux").await.unwrap(), Enrollment::Done);

    // ── Starting conversations prepares their OpenMLS groups ──────────────────
    alice.mls.prepare(&direct_c).await.unwrap();
    alice.mls.prepare(&team_c).await.unwrap();
    {
        let s = service.lock().unwrap();
        direct_c = summary(&s.conversations[0]);
        team_c = summary(&s.conversations[1]);
    }
    assert_eq!(direct_c.encryption_mode, MODE_MLS);
    assert!(direct_c.mls_group_id.is_some());
    assert_eq!(team_c.encryption_mode, MODE_MLS);
    assert!(team_c.mls_group_id.is_some());

    // ── 1:1: Alice -> Bob and back ────────────────────────────────────────────
    let sent = alice.mls.send(&direct_c, "hello bob, this is private", None).await.unwrap();
    assert!(sent.iter().any(|m| m.content == "hello bob, this is private" && m.sender_id == alice_id));
    let inbox = bob.mls.sync(&[direct_c.clone(), team_c.clone()]).await.unwrap();
    let got = inbox.iter().find(|m| m.conversation_id == direct_id && m.content == "hello bob, this is private").expect("bob received it");
    assert_eq!(got.sender_id, alice_id);
    assert_eq!(got.encryption_mode, MODE_MLS);
    assert_eq!(bob.mls.open(got).as_deref(), Some("hello bob, this is private"));

    bob.mls.send(&direct_c, "hi alice", Some(got.id)).await.unwrap();
    let back = alice.mls.sync(std::slice::from_ref(&direct_c)).await.unwrap();
    assert!(back.iter().any(|m| m.content == "hi alice"), "alice received the reply");

    // ── Group: Alice -> Bob and Cleo ──────────────────────────────────────────
    alice.mls.send(&team_c, "standup at ten", None).await.unwrap();
    for d in [&bob, &cleo] {
        let inbox = d.mls.sync(std::slice::from_ref(&team_c)).await.unwrap();
        assert!(inbox.iter().any(|m| m.conversation_id == team_id && m.content == "standup at ten"), "group member missed the message");
    }

    // ── Encrypted in transit: zero plaintext in any HTTP request ──────────────
    for seen in log.lock().unwrap().iter() {
        for secret in ["hello bob", "hi alice", "standup at ten", "sneaky plaintext"] {
            assert!(!seen.raw_body.contains(secret), "{} {} leaked plaintext: {secret}", seen.method, seen.path);
        }
    }
    assert!(log.lock().unwrap().iter().any(|s| s.path == "/api/secure/v1/dm-groups/text/publish"));
    assert!(!log.lock().unwrap().iter().any(|s| s.path.contains("/conversations/") && s.method == "POST"));

    // ── Restart: a fresh engine over the same encrypted store keeps history ───
    let dir = bob.dir.clone();
    drop(bob);
    let bob = Desktop::launch(bob_id, dir, &origin).await;
    assert!(matches!(bob.mls.status(), MlsDeviceStatus::Ready { .. }), "enrollment persisted across restarts");
    let history = bob.mls.sync(&[direct_c.clone(), team_c.clone()]).await.unwrap();
    assert!(history.iter().any(|m| m.content == "hello bob, this is private"), "history re-read from the sealed local log");
    assert!(history.iter().any(|m| m.content == "standup at ten"));
    assert_eq!(bob.account, bob_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(alice.dir.join("storage.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    for d in [&alice, &bob, &cleo] {
        std::fs::remove_dir_all(&d.dir).ok();
    }
}

#[tokio::test]
async fn a_server_without_the_private_messaging_service_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let account = Uuid::new_v4();
    let boot = {
        let caps = serde_json::to_value(ServerCapabilities::full_self_host(true, true, true, false)).unwrap();
        json!({"ok": true, "data": {"user": {"id": account, "username": "me", "displayName": "Me", "email": "me@example.com", "avatarUrl": null, "bannerUrl": null,
            "bio": "", "status": "online", "customStatus": null, "isInstanceOwner": false, "createdAt": Utc::now()},
            "instanceName": "Plain", "canonicalOrigin": origin, "capabilities": caps, "unreadNotifications": 0, "unreadDms": 0}})
        .to_string()
    };
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let boot = boot.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                let (status, payload) = if first.contains("/api/v1/bootstrap") { (200, boot) } else { (404, json!({"ok": false, "error": {"code": "not_found", "message": "nope"}}).to_string()) };
                let resp = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}", payload.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    let dir = temp_dir();
    let mls = ClientMlsCrypto::open_in(dir.clone()).unwrap();
    assert_eq!(mls.attach(&origin, &account.to_string()).await.unwrap(), MlsDeviceStatus::NotEnrolled);
    let err = mls.begin_enrollment("Kachd Desktop (Linux)", "linux").await.unwrap_err();
    assert!(err.0.contains("isn't available here yet"), "{err}");
    assert_eq!(mls.status(), MlsDeviceStatus::NotEnrolled);
    assert!(!mls.can_send_private());
    std::fs::remove_dir_all(dir).ok();
}
