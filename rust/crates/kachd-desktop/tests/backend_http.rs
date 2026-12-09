//! Backend client against an in-process HTTP server: wire format, auth and error mapping.

use std::sync::{Arc, Mutex};

use kachd_desktop::{
    actions::{self, Action},
    backend::{ApiError, Backend, ModAction},
    state::Msg,
};
use kachd_protocol::{auth::LoginRequest, community::CreateCommunityRequest, discovery::ServerCapabilities};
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
    auth: Option<String>,
    body: Value,
}

type Handler = Arc<dyn Fn(&Seen) -> (u16, String) + Send + Sync>;

/// Serves canned responses and records every request.
async fn serve(handler: Handler) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let handler = handler.clone();
            let log = log2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, content_len) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0usize);
                        break (pos + 4, len);
                    }
                };
                while buf.len() < head_end + content_len {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut lines = head.lines();
                let mut first = lines.next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_string();
                let path = first.next().unwrap_or("").to_string();
                let auth = lines.find_map(|l| l.to_lowercase().strip_prefix("authorization:").map(|_| l.split_once(':').unwrap().1.trim().to_string()));
                let body = serde_json::from_slice(&buf[head_end..]).unwrap_or(Value::Null);
                let seen = Seen { method, path, auth, body };
                let (status, payload) = handler(&seen);
                log.lock().unwrap().push(seen);
                let resp = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}", payload.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (origin, log)
}

fn caps() -> Value {
    serde_json::to_value(ServerCapabilities::full_self_host(false, false, false, false)).unwrap()
}

fn user() -> Value {
    json!({"id": Uuid::nil(), "username": "ada", "displayName": "Ada", "email": null, "avatarUrl": null, "bannerUrl": null,
           "bio": null, "status": "online", "customStatus": null, "isInstanceOwner": false, "createdAt": "2026-12-06T12:00:00Z"})
}

#[tokio::test]
async fn login_posts_camel_case_and_decodes_the_envelope() {
    let handler: Handler = Arc::new(|_| {
        (200, json!({"ok": true, "data": {"token": "t0k", "sessionId": Uuid::nil(), "expiresAt": "2026-12-07T00:00:00Z",
            "user": user(), "capabilities": caps()}}).to_string())
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, None).unwrap();
    let session = be
        .login(&LoginRequest { identifier: "ada".into(), password: "pw".into(), device_name: Some("Laptop".into()), platform: Some("linux".into()) })
        .await
        .unwrap();
    assert_eq!(session.token, "t0k");
    let seen = log.lock().unwrap()[0].clone();
    assert_eq!((seen.method.as_str(), seen.path.as_str()), ("POST", "/api/v1/auth/login"));
    assert_eq!(seen.body, json!({"identifier": "ada", "password": "pw", "deviceName": "Laptop", "platform": "linux"}));
    assert!(seen.auth.is_none(), "no token before sign-in");
}

#[tokio::test]
async fn authenticated_calls_send_the_bearer_token_and_lists_accept_pages() {
    let handler: Handler = Arc::new(|req| match req.path.as_str() {
        "/api/v1/communities" => (200, json!({"data": {"items": [], "hasMore": false}}).to_string()),
        "/api/v1/notifications" => (200, json!({"ok": true, "data": []}).to_string()),
        _ => (404, json!({"ok": false, "error": {"code": "not_found", "message": "nope"}}).to_string()),
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("secret".into())).unwrap();
    assert!(be.communities().await.unwrap().is_empty());
    assert!(be.notifications().await.unwrap().is_empty());
    for seen in log.lock().unwrap().iter() {
        assert_eq!(seen.auth.as_deref(), Some("Bearer secret"));
    }
    let err = be.friends().await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (404, "not_found"));
}

#[tokio::test]
async fn server_errors_map_to_plain_language() {
    let handler: Handler = Arc::new(|req| match req.path.as_str() {
        "/api/v1/bootstrap" => (401, json!({"ok": false, "error": {"code": "unauthorized", "message": "bad token"}}).to_string()),
        "/api/v1/home/activity" => (503, "<html>upstream down</html>".into()),
        _ => (200, "{}".into()),
    });
    let (origin, _) = serve(handler).await;
    let be = Backend::new(&origin, Some("x".into())).unwrap();
    let e = be.bootstrap().await.unwrap_err();
    assert!(e.is_unauthorized());
    let e = be.home_activity().await.unwrap_err();
    assert_eq!(e.status, 503);
    assert!(e.user_message().contains("server had a problem"));
    // Nothing listening: transport failure, not a panic.
    let dead = Backend::new("http://127.0.0.1:9", None).unwrap();
    let e: ApiError = dead.descriptor().await.unwrap_err();
    assert_eq!(e.code, "network");
    assert!(e.user_message().contains("Can't reach the server"));
}

#[tokio::test]
async fn descriptor_is_read_as_bare_json() {
    let handler: Handler = Arc::new(|_| {
        (200, json!({"product": "kachd", "protocolVersion": 1, "serverVersion": "0.8.0", "instanceName": "Home", "canonicalOrigin": "http://x",
            "authMode": "local", "localAuthEnabled": true, "registrationMode": "open", "oidcEnabled": false,
            "privateInstanceNativeLogin": false, "websocketPath": "/api/v1/ws", "features": caps()}).to_string())
    });
    let (origin, log) = serve(handler).await;
    let d = Backend::new(&origin, None).unwrap().descriptor().await.unwrap();
    assert_eq!(d.instance_name, "Home");
    assert_eq!(log.lock().unwrap()[0].path, "/.well-known/kachd-instance");
}

#[tokio::test]
async fn attachments_upload_via_presign_put_confirm_without_leaking_the_token() {
    // A separate "storage" host stands in for presigned S3/R2 URLs.
    let storage_handler: Handler = Arc::new(|_| (200, "{}".into()));
    let (storage, storage_log) = serve(storage_handler).await;
    let attachment = Uuid::new_v4();
    let storage_url = format!("{storage}/bucket/obj");
    let handler: Handler = Arc::new(move |req| match req.path.as_str() {
        "/api/v1/attachments/presign" => (
            200,
            json!({"ok": true, "data": {"attachmentId": attachment, "uploadUrl": storage_url, "uploadMethod": "PUT",
                "uploadToken": "u", "expiresAt": "2026-12-07T00:00:00Z"}})
            .to_string(),
        ),
        "/api/v1/attachments/confirm" => (200, json!({"ok": true}).to_string()),
        _ => (404, "{}".into()),
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("secret".into())).unwrap();
    let got = be.upload_attachment(Some(Uuid::nil()), "a.txt", "text/plain", b"hello".to_vec()).await.unwrap();
    assert_eq!(got, attachment);

    let api = log.lock().unwrap().clone();
    assert_eq!(api[0].body["filename"], "a.txt");
    assert_eq!(api[0].body["sizeBytes"], 5);
    assert_eq!(api[1].path, "/api/v1/attachments/confirm");
    assert_eq!(api[1].body["attachmentId"], attachment.to_string());
    let put = storage_log.lock().unwrap()[0].clone();
    assert_eq!(put.method, "PUT");
    assert_eq!(put.path, "/bucket/obj");
    assert!(put.auth.is_none(), "device token must never reach a third-party storage host");
}

#[tokio::test]
async fn actions_return_reducer_messages() {
    let handler: Handler = Arc::new(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/api/v1/communities") => (
            200,
            json!({"ok": true, "data": {"id": Uuid::nil(), "slug": "c", "name": "C", "description": null, "iconUrl": null, "bannerUrl": null,
                "ownerId": Uuid::nil(), "visibility": "public", "topic": null, "memberCount": 1, "unreadCount": 0, "joined": true,
                "myRole": "owner", "myPermissions": 65535, "createdAt": "2026-12-06T12:00:00Z"}})
            .to_string(),
        ),
        ("GET", "/api/v1/communities") => (200, json!({"ok": true, "data": []}).to_string()),
        ("POST", p) if p.ends_with("/ban") => (403, json!({"ok": false, "error": {"code": "forbidden", "message": "no"}}).to_string()),
        _ => (404, "{}".into()),
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("t".into())).unwrap();

    let msgs = actions::run(
        be.clone(),
        Action::CreateCommunity(CreateCommunityRequest { name: "C".into(), slug: Some("c".into()), description: None, visibility: Some("public".into()), topic: None }),
    )
    .await;
    assert!(matches!(msgs.as_slice(), [Msg::Toast(_, t), Msg::Communities(Ok(_))] if t == "Created C"), "{msgs:?}");
    assert_eq!(log.lock().unwrap()[0].body["visibility"], "public");

    let msgs = actions::run(
        be,
        Action::Moderate { community: Uuid::nil(), member: Uuid::nil(), action: ModAction::Ban, reason: None, duration_seconds: None },
    )
    .await;
    assert!(matches!(msgs.as_slice(), [Msg::Error(e)] if e.status == 403), "{msgs:?}");
}

#[tokio::test]
async fn sign_in_action_produces_an_auth_session_message() {
    let handler: Handler = Arc::new(|_| {
        (401, json!({"ok": false, "error": {"code": "invalid_credentials", "message": "bad"}}).to_string())
    });
    let (origin, _) = serve(handler).await;
    let be = Backend::new(&origin, None).unwrap();
    let msgs = actions::run(be, Action::SignIn { url: origin.clone(), identifier: "ada".into(), password: "x".into() }).await;
    assert!(matches!(msgs.as_slice(), [Msg::AuthSession(Err(e))] if e.status == 401), "{msgs:?}");
}

fn friend_request(id: Uuid, from: Uuid, to: Uuid, direction: &str) -> Value {
    json!({"id": id, "fromUserId": from, "toUserId": to, "peerUsername": "bo", "peerDisplayName": "Bo Peep", "peerAvatarUrl": null,
           "direction": direction, "status": "pending", "createdAt": "2026-12-06T12:00:00Z"})
}

fn friend(user: Uuid) -> Value {
    json!({"userId": user, "username": "cy", "displayName": "Cy", "avatarUrl": null, "status": "online", "customStatus": null})
}

/// kachd-server serves friends and requests from ONE route (`GET /api/v1/friends` ->
/// `{ friends, requests }`) and has no `DELETE /friends/requests/{id}`: declining or cancelling
/// removes the friendship row via `DELETE /friends/{peer}`.
#[tokio::test]
async fn friends_match_what_kachd_server_serves() {
    let (me, bo, cy, req_in, req_out) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let handler: Handler = Arc::new(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/friends") => (
            200,
            json!({"ok": true, "data": {"friends": [friend(cy)], "requests": [friend_request(req_in, bo, me, "incoming"), friend_request(req_out, me, bo, "outgoing")]}}).to_string(),
        ),
        ("GET", "/api/v1/blocks") => (200, json!({"ok": true, "data": []}).to_string()),
        ("DELETE", p) if p.starts_with("/api/v1/friends/") => (200, json!({"ok": true, "data": {"removed": true}}).to_string()),
        _ => (404, json!({"ok": false, "error": {"code": "not_found", "message": "no such route"}}).to_string()),
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("t".into())).unwrap();

    let msgs = actions::run(be.clone(), Action::LoadFriends).await;
    assert!(
        matches!(msgs.as_slice(), [Msg::Friends(Ok(f)), Msg::FriendRequests(Ok(r)), Msg::Blocks(Ok(_))] if f.len() == 1 && r.len() == 2),
        "{msgs:?}"
    );
    assert!(!log.lock().unwrap().iter().any(|s| s.path.starts_with("/api/v1/friends/requests")), "no GET /friends/requests: the server has no such route");

    // Declining an incoming request removes the *requester*; cancelling an outgoing one removes the addressee.
    actions::run(be.clone(), Action::DeclineFriendRequest(req_in)).await;
    actions::run(be, Action::DeclineFriendRequest(req_out)).await;
    let deletes: Vec<String> = log.lock().unwrap().iter().filter(|s| s.method == "DELETE").map(|s| s.path.clone()).collect();
    assert_eq!(deletes, [format!("/api/v1/friends/{bo}"), format!("/api/v1/friends/{bo}")]);
}

/// kachd-server removes a reaction with `DELETE .../reactions?emoji=` (body also accepted). The
/// query form survives proxies that drop DELETE bodies, including the web bridge.
#[tokio::test]
async fn removing_a_reaction_sends_the_emoji_as_a_query_parameter() {
    let handler: Handler = Arc::new(|req| match req.method.as_str() {
        "POST" | "DELETE" => (200, json!({"ok": true, "data": []}).to_string()),
        _ => (404, "{}".into()),
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("t".into())).unwrap();
    let (channel, message, conversation) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    be.set_reaction(channel, message, "👍", true).await.unwrap();
    be.set_reaction(channel, message, "👍", false).await.unwrap();
    be.set_dm_reaction(conversation, message, "🎉", false).await.unwrap();
    let seen = log.lock().unwrap().clone();
    assert_eq!((seen[0].method.as_str(), seen[0].body["emoji"].as_str()), ("POST", Some("👍")), "adding sends a JSON body");
    assert_eq!(seen[1].method, "DELETE");
    assert_eq!(seen[1].path, format!("/api/v1/channels/{channel}/messages/{message}/reactions?emoji=%F0%9F%91%8D"));
    assert!(seen[1].body.is_null(), "no body on DELETE");
    assert_eq!(seen[2].path, format!("/api/v1/conversations/{conversation}/messages/{message}/reactions?emoji=%F0%9F%8E%89"));
}

#[tokio::test]
async fn vault_reporting_scope_voice_flags_and_admin_use_dedicated_routes() {
    let handler: Handler = Arc::new(|request| {
        let data = if request.path.starts_with("/api/v1/search") {
            json!({"messages": [], "communities": [], "users": []})
        } else if request.method == "GET" { json!([]) } else { json!({}) };
        (200, json!({"ok": true, "data": data}).to_string())
    });
    let (origin, log) = serve(handler).await;
    let be = Backend::new(&origin, Some("token".into())).unwrap();
    let (file, community, channel, report) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let result = actions::run(be.clone(), Action::ReportFile { id: file, reason: "Spam".into(), details: None }).await;
    assert!(!result.iter().any(Msg::failed));
    be.my_vault_files().await.unwrap();
    be.join_voice(channel, &kachd_protocol::voice::VoiceJoinRequest { muted: Some(true), deafened: Some(true), video_enabled: Some(false) }).await.unwrap();
    // Scoped search sends the community even when its results are empty.
    let _ = be.search_scoped("hello", Some(community)).await;
    for section in ["reports", "automod", "webhooks", "emojis"] { be.admin_list(community, section).await.unwrap(); }
    be.admin_mutate(community, "reports", Some(report), Some(json!({"status": "resolved"}))).await.unwrap();
    be.admin_mutate(community, "automod", None, Some(json!({"name": "spam", "pattern": "spam", "action": "block"}))).await.unwrap();
    be.admin_mutate(community, "emojis", Some(file), None).await.unwrap();
    let requests = log.lock().unwrap();
    assert_eq!(requests[0].path, format!("/api/v1/vault/files/{file}/report"));
    assert_eq!(requests[0].body, json!({"reason":"Spam", "details":null}));
    assert_eq!(requests[1].path, "/api/v1/vault/files?scope=mine");
    assert_eq!(requests[2].body["muted"], true);
    assert_eq!(requests[2].body["deafened"], true);
    assert!(requests[3].path.contains(&format!("communityId={community}")));
    assert!(requests.iter().any(|r| r.method == "PATCH" && r.path == format!("/api/v1/communities/{community}/reports/{report}")));
    assert!(requests.iter().any(|r| r.method == "DELETE" && r.path == format!("/api/v1/communities/{community}/emojis/{file}")));
    assert!(requests.iter().all(|r| r.auth.as_deref() == Some("Bearer token")));
}

#[tokio::test]
async fn failed_read_keeps_its_retry_action() {
    let (origin, _) = serve(Arc::new(|_| (503, json!({"ok":false,"error":{"code":"unavailable","message":"offline"}}).to_string()))).await;
    let result = actions::run(Backend::new(&origin, None).unwrap(), Action::LoadHome).await;
    assert!(result.iter().any(Msg::failed));
    assert!(result.iter().any(|msg| matches!(msg, Msg::RetryAvailable(Action::LoadHome))));
}

#[tokio::test]
async fn incoming_calls_accept_and_reject_through_the_call_endpoints() {
    let call = json!({"id":Uuid::new_v4(),"conversationId":Uuid::new_v4(),"initiatedBy":Uuid::new_v4(),"status":"active","video":false,"roomName":"call","participantIds":[],"startedAt":"2026-12-08T12:00:00Z","endedAt":null});
    let response = call.clone();
    let (origin, log) = serve(Arc::new(move |_| (200, json!({"data":response}).to_string()))).await;
    let be = Backend::new(&origin, Some("token".into())).unwrap();
    let id = Uuid::parse_str(call["id"].as_str().unwrap()).unwrap();
    let mut ringing: kachd_protocol::voice::DmCallInfo = serde_json::from_value(call).unwrap();
    ringing.status = "ringing".into();
    let accepted = actions::run(be.clone(), Action::AnswerCall { call: ringing.clone(), title:"Bo".into(), accept:true }).await;
    assert!(accepted.iter().any(|msg| matches!(msg, Msg::CallStarted { call, .. } if call.status == "active")));
    let rejected = actions::run(be, Action::AnswerCall { call:ringing, title:"Bo".into(), accept:false }).await;
    assert!(rejected.iter().any(|msg| matches!(msg, Msg::CallEnded)));
    let seen = log.lock().unwrap();
    assert_eq!(seen[0].path, format!("/api/v1/dm-calls/{id}/accept"));
    assert_eq!(seen[1].path, format!("/api/v1/dm-calls/{id}/reject"));
    assert!(seen.iter().all(|r| r.method == "POST"));
}
