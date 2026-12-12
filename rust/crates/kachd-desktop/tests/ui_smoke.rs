//! Headless render tests: every screen is drawn through a real `egui::Context` with
//! realistic server payloads (parsed from wire-format JSON), and the painted text is
//! inspected for the honesty rules in the design brief.

use std::sync::Arc;

use eframe::egui::{self, vec2, Pos2, Rect, Shape};
use kachd_desktop::{
    actions::{Action, Intent},
    app::KachdApp,
    crypto::{DmCrypto, MlsDeviceStatus},
    state::{MlsSetup, Msg, Route},
};
use kachd_protocol::{
    auth::{AuthSessionResponse, BootstrapResponse},
    discovery::{InstanceDescriptor, ServerCapabilities},
};
use serde_json::json;
use uuid::Uuid;

const ME: &str = "00000000-0000-0000-0000-00000000000a";
const PEER: &str = "00000000-0000-0000-0000-00000000000b";
const COMMUNITY: &str = "00000000-0000-0000-0000-0000000000c1";
const CHANNEL: &str = "00000000-0000-0000-0000-0000000000d1";
const VOICE: &str = "00000000-0000-0000-0000-0000000000d2";
const CONV_MLS: &str = "00000000-0000-0000-0000-0000000000e1";
const CONV_PENDING: &str = "00000000-0000-0000-0000-0000000000e2";
const CONV_LEGACY: &str = "00000000-0000-0000-0000-0000000000e3";
const NOW: &str = "2026-12-06T12:00:00Z";

fn id(s: &str) -> Uuid {
    s.parse().unwrap()
}

fn user() -> serde_json::Value {
    json!({"id": ME, "username": "ada", "displayName": "Ada Lovelace", "email": "ada@example.com", "avatarUrl": null,
           "bannerUrl": null, "bio": "hi", "status": "online", "customStatus": null, "isInstanceOwner": false, "createdAt": NOW})
}

fn full_caps() -> ServerCapabilities {
    ServerCapabilities::full_self_host(true, true, true, false)
}

fn descriptor() -> InstanceDescriptor {
    serde_json::from_value(json!({
        "product": "kachd", "protocolVersion": 1, "serverVersion": "0.8.0", "instanceName": "Test Server",
        "canonicalOrigin": "http://127.0.0.1:8080", "authMode": "local", "localAuthEnabled": true,
        "registrationMode": "open", "oidcEnabled": true, "privateInstanceNativeLogin": false,
        "websocketPath": "/api/v1/ws", "features": full_caps()
    }))
    .unwrap()
}

struct Harness {
    app: KachdApp,
    ctx: egui::Context,
    width: f32,
    height: f32,
}

impl Harness {
    fn new(width: f32) -> Self {
        let rt = Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
        let ctx = egui::Context::default();
        let app = KachdApp::for_test(ctx.clone(), rt);
        Self { app, ctx, width, height: 800.0 }
    }

    /// Runs frames and returns every piece of text painted in the last one.
    fn frames(&mut self, n: usize) -> String {
        let mut text = String::new();
        for _ in 0..n {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(self.width, self.height))),
                ..Default::default()
            };
            let out = self.ctx.run(input, |ctx| self.app.frame(ctx));
            text.clear();
            for clipped in &out.shapes {
                collect(&clipped.shape, &mut text);
            }
        }
        text
    }

    fn sign_in(&mut self) {
        self.app.handle(Msg::Descriptor(Ok(descriptor())));
        let session: AuthSessionResponse = serde_json::from_value(json!({
            "token": "tok", "sessionId": Uuid::new_v4(), "expiresAt": NOW, "user": user(), "capabilities": full_caps()
        }))
        .unwrap();
        self.app.handle(Msg::AuthSession(Ok(session)));
    }

    fn feed(&mut self, msgs: Vec<Msg>) {
        for m in msgs {
            self.app.handle(m);
        }
    }
}

fn collect(shape: &Shape, out: &mut String) {
    match shape {
        Shape::Text(t) => {
            out.push_str(t.galley.text());
            out.push('\n');
        }
        Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
        _ => {}
    }
}

fn community() -> kachd_protocol::community::CommunitySummary {
    serde_json::from_value(json!({
        "id": COMMUNITY, "slug": "climb", "name": "Weekend Climbers", "description": "We climb", "iconUrl": null, "bannerUrl": null,
        "ownerId": ME, "visibility": "public", "topic": "Sports", "memberCount": 12, "unreadCount": 3, "joined": true,
        "myRole": "owner", "myPermissions": 65535, "createdAt": NOW
    }))
    .unwrap()
}

fn channels() -> Vec<kachd_protocol::community::ChannelInfo> {
    let mk = |cid: &str, name: &str, kind: &str, pos: i32, cat: Option<&str>| {
        serde_json::from_value(json!({
            "id": cid, "communityId": COMMUNITY, "categoryName": cat, "name": name, "topic": "Talk", "kind": kind,
            "position": pos, "nsfw": false, "slowmodeSeconds": 0, "unreadCount": 2, "lastMessageAt": null, "createdAt": NOW
        }))
        .unwrap()
    };
    vec![mk(CHANNEL, "general", "text", 0, None), mk(VOICE, "lounge", "voice", 1, Some("Hangout"))]
}

fn message(content: &str, with_extras: bool) -> kachd_protocol::messaging::MessageItem {
    let mut v = json!({
        "id": Uuid::new_v4(), "channelId": CHANNEL, "threadId": null, "authorId": PEER, "authorUsername": "bo",
        "authorDisplayName": "Bo Peep", "authorAvatarUrl": null, "content": content, "replyToId": null, "pinned": with_extras,
        "editedAt": null, "deletedAt": null, "attachments": [], "reactions": [], "poll": null, "createdAt": NOW
    });
    if with_extras {
        v["attachments"] = json!([{"id": Uuid::new_v4(), "filename": "route-map.pdf", "contentType": "application/pdf", "sizeBytes": 1536000, "downloadUrl": "/api/v1/attachments/x", "width": null, "height": null}]);
        v["reactions"] = json!([{"emoji": "👍", "count": 3, "reactedByMe": true}]);
        v["poll"] = json!({
            "id": Uuid::new_v4(), "channelId": CHANNEL, "messageId": null, "createdBy": PEER, "question": "Where to?", "allowMultiple": false,
            "closed": false, "expiresAt": null, "totalVotes": 4, "createdAt": NOW,
            "options": [{"id": Uuid::new_v4(), "label": "Crag A", "votes": 3, "votedByMe": true}, {"id": Uuid::new_v4(), "label": "Crag B", "votes": 1, "votedByMe": false}]
        });
    }
    serde_json::from_value(v).unwrap()
}

fn conversation(cid: &str, mode: &str, kind: &str) -> kachd_protocol::dm::DmConversationSummary {
    serde_json::from_value(json!({
        "id": cid, "kind": kind, "name": null, "ownerId": null, "mlsGroupId": null, "encryptionMode": mode,
        "unreadCount": 1, "lastMessageAt": NOW, "lastMessagePreview": "hello", "createdAt": NOW,
        "participants": [
            {"userId": ME, "username": "ada", "displayName": "Ada Lovelace", "avatarUrl": null, "status": "online", "customStatus": null},
            {"userId": PEER, "username": "bo", "displayName": "Bo Peep", "avatarUrl": null, "status": "online", "customStatus": null}
        ]
    }))
    .unwrap()
}

fn dm_message(cid: &str, content: &str, cipher: Option<&str>) -> kachd_protocol::dm::DmMessageItem {
    serde_json::from_value(json!({
        "id": Uuid::new_v4(), "conversationId": cid, "senderId": PEER, "senderUsername": "bo", "senderDisplayName": "Bo Peep",
        "senderAvatarUrl": null, "content": content, "ciphertextB64": cipher, "encryptionMode": "openmls-v1", "epoch": null,
        "seq": null, "replyToId": null, "editedAt": null, "deletedAt": null, "attachments": [], "reactions": [], "createdAt": NOW
    }))
    .unwrap()
}

fn populate(h: &mut Harness) {
    h.feed(vec![
        Msg::Communities(Ok(vec![community()])),
        Msg::Channels { community: id(COMMUNITY), res: Ok(channels()) },
        Msg::Messages { channel: id(CHANNEL), res: Ok(vec![message("first https://example.com/x", false), message("with extras", true)]) },
        Msg::Conversations(Ok(vec![
            conversation(CONV_MLS, "openmls-v1", "direct"),
            conversation(CONV_PENDING, "pending-setup", "direct"),
            conversation(CONV_LEGACY, "legacy-archive", "direct"),
        ])),
        Msg::DmMessages { conversation: id(CONV_MLS), res: Ok(vec![dm_message(CONV_MLS, "", Some("AAAA"))]) },
        Msg::DmMessages { conversation: id(CONV_PENDING), res: Ok(vec![dm_message(CONV_PENDING, "plain hello", None)]) },
        Msg::DmMessages { conversation: id(CONV_LEGACY), res: Ok(vec![dm_message(CONV_LEGACY, "old news", None)]) },
        Msg::Home(Ok(serde_json::from_value(json!([{"id": Uuid::new_v4(), "communityId": COMMUNITY, "communityName": "Weekend Climbers",
            "channelId": CHANNEL, "channelName": "general", "authorId": PEER, "authorName": "Bo Peep", "authorAvatarUrl": null,
            "excerpt": "Anyone for Saturday?", "createdAt": NOW}])).unwrap())),
        Msg::VaultFiles(Ok(serde_json::from_value(json!([{
            "id": Uuid::new_v4(), "ownerId": ME, "ownerUsername": "ada", "title": "Route Guide", "description": null,
            "filename": "guide.pdf", "contentType": "application/pdf", "sizeBytes": 2048000, "priceCents": 0, "currency": "usd",
            "status": "approved", "communityId": COMMUNITY, "communityName": "Weekend Climbers", "channelId": null, "channelName": null,
            "downloadCount": 42, "canDownload": true, "canShare": true, "createdAt": NOW}])).unwrap())),
        Msg::Purchases(Ok(vec![])),
        Msg::Sales(Ok(vec![])),
        Msg::Notifications(Ok(serde_json::from_value(json!([
            {"id": Uuid::new_v4(), "kind": "mention", "title": "Bo mentioned you", "body": "in #general", "communityId": COMMUNITY,
             "channelId": CHANNEL, "conversationId": null, "messageId": null, "read": false, "createdAt": NOW},
            {"id": Uuid::new_v4(), "kind": "dm", "title": "New message", "body": "from Bo", "communityId": null,
             "channelId": null, "conversationId": CONV_PENDING, "messageId": null, "read": true, "createdAt": "2026-11-01T09:00:00Z"}
        ])).unwrap())),
        Msg::Settings(Ok(Default::default())),
        Msg::Devices(Ok(serde_json::from_value(json!([{"id": Uuid::new_v4(), "deviceName": "Kachd Desktop (Linux)", "platform": "linux",
            "current": true, "createdAt": NOW, "lastSeenAt": NOW, "expiresAt": NOW}])).unwrap())),
        Msg::Friends(Ok(serde_json::from_value(json!([{"userId": PEER, "username": "bo", "displayName": "Bo Peep", "avatarUrl": null,
            "status": "online", "customStatus": null}])).unwrap())),
        Msg::FriendRequests(Ok(vec![])),
        Msg::Blocks(Ok(vec![])),
    ]);
}

/// A device double: lets tests drive the "not set up" and "ready" worlds without a network.
struct Device(MlsDeviceStatus);

impl DmCrypto for Device {
    fn status(&self) -> MlsDeviceStatus {
        self.0.clone()
    }
    fn can_send_private(&self) -> bool {
        matches!(self.0, MlsDeviceStatus::Ready { .. })
    }
    fn open(&self, m: &kachd_protocol::dm::DmMessageItem) -> Option<String> {
        self.can_send_private().then(|| format!("decrypted {}", m.id.simple().to_string().chars().take(4).collect::<String>()))
    }
}

#[test]
fn sign_in_defaults_to_the_saved_server_and_keeps_it_one_toggle_away() {
    let mut h = Harness::new(1200.0);
    // First frame kicks off the server probe (as in the real app); its answer arrives next.
    h.frames(1);
    h.app.handle(Msg::Descriptor(Ok(descriptor())));
    let text = h.frames(3);
    assert!(!text.contains("Your communities, private messages, and vault."), "{text}");
    // Sign in / Create account are right there, inside the card, with no server form in the way.
    assert!(text.contains("Sign In") && text.contains("Create Account"), "{text}");
    assert!(text.contains("127.0.0.1:8080") && text.contains("Switch"), "{text}");
    assert!(!text.contains("Connect"), "the URL field stays collapsed until asked for:\n{text}");
    assert!(text.contains("Continue with single sign-on"), "OIDC handoff offered when oidc_enabled");
    // Honest, scoped privacy footer.
    assert!(text.contains("OpenMLS E2EE private DMs · Self-hostable Rust servers."), "{text}");
    assert!(!text.contains("all messages are end-to-end encrypted"), "no blanket encryption claim");
}

#[test]
fn an_unreachable_server_opens_the_server_section_automatically() {
    let mut h = Harness::new(1200.0);
    h.frames(1);
    h.app.handle(Msg::Descriptor(Err(kachd_desktop::backend::ApiError::network("down"))));
    let text = h.frames(3);
    assert_eq!(text.matches("Can't reach").count(), 1, "{text}");
    assert!(text.contains("Hide") && !text.contains("address below"), "{text}");
    assert!(text.contains("Connect"), "the URL field is shown so it can be fixed:\n{text}");
}

#[test]
fn home_welcomes_by_username_with_three_quick_actions() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    populate(&mut h);
    h.app.go(Route::Home);
    let text = h.frames(3);
    assert!(text.contains("Welcome back, @ada"), "{text}");
    for card in ["Explore Communities", "Create Community", "New DM"] {
        assert!(text.contains(card), "missing quick action {card}");
    }
    assert!(text.contains("Anyone for Saturday?"), "activity cards render their excerpt");
    // The quick action opens Messages with the new-message dialog.
    h.app.dispatch(Action::Intent(Intent::NewMessage));
    let text = h.frames(3);
    assert!(text.contains("New DM") && text.contains("Choose a friend"), "{text}");
}

#[test]
fn unenrolled_devices_see_setup_not_a_composer_in_private_conversations() {
    let mut h = Harness::new(1280.0);
    h.app.set_crypto(Box::new(Device(MlsDeviceStatus::NotEnrolled)));
    h.sign_in();
    populate(&mut h);
    h.app.dispatch(Action::OpenConversation(id(CONV_MLS)));
    let text = h.frames(3);
    assert!(text.contains("Set Up This Device"), "{text}");
    assert!(text.contains("Private conversation"));
    assert!(!text.contains("Private message\n"), "no private composer while unenrolled:\n{text}");
}

#[test]
fn enrolled_devices_get_the_private_composer_and_read_their_messages() {
    let mut h = Harness::new(1280.0);
    h.app.set_crypto(Box::new(Device(MlsDeviceStatus::Ready { device_id: "d".into() })));
    h.sign_in();
    populate(&mut h);
    h.app.dispatch(Action::OpenConversation(id(CONV_MLS)));
    let text = h.frames(3);
    assert!(text.contains("Encrypted message to @bo…"), "composer hint for private conversations:\n{text}");
    assert!(text.contains("decrypted"), "ciphertext rows are opened by the engine:\n{text}");
    assert!(!text.contains("Set Up This Device\n") || !text.contains("Encrypted message"));
    // Decrypted messages from the engine join the thread and update the row preview.
    let mut m = dm_message(CONV_MLS, "straight from openmls", None);
    m.created_at = chrono::Utc::now();
    h.app.handle(Msg::MlsMessages(vec![m]));
    // (Headless tests have no realtime socket, so every `handle` re-enters the session start.)
    h.app.dispatch(Action::OpenConversation(id(CONV_MLS)));
    let text = h.frames(3);
    assert!(text.contains("straight from openmls"), "{text}");
}

#[test]
fn the_setup_dialog_walks_code_phrase_and_done() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    h.app.handle(Msg::MlsSetup(MlsSetup::Code { realm_id: "r".into(), realm_origin: "http://127.0.0.1:8080".into(), error: None }));
    let text = h.frames(3);
    assert!(text.contains("8-digit code") && text.contains("Continue"), "{text}");
    h.app.handle(Msg::MlsSetup(MlsSetup::Phrase {
        phrase: "amber river stone lantern maple quiet harbor violet ember cobalt meadow thistle".into(),
        positions: vec![2, 7, 9],
        error: None,
    }));
    let text = h.frames(3);
    assert!(text.contains("words 3, 8 and 10"), "{text}");
    assert!(text.contains("lantern") && text.contains("Finish Setup"), "{text}");
    h.app.handle(Msg::MlsSetup(MlsSetup::Done));
    let text = h.frames(3);
    assert!(text.contains("Private messaging is ready on this device"), "{text}");
    assert!(text.contains("not"), "scope disclosure: channels are not E2EE");
    h.app.dispatch(Action::MlsCloseSetup);
    assert_eq!(h.app.state.mls_setup, MlsSetup::Closed);
}

#[test]
fn every_route_renders_in_idle_and_populated_states() {
    for width in [1280.0, 640.0] {
        let mut h = Harness::new(width);
        h.sign_in();
        for route in Route::ALL {
            h.app.go(route);
            h.frames(2);
        }
        populate(&mut h);
        for route in Route::ALL {
            h.app.go(route);
            h.frames(2);
        }
    }
}

#[test]
fn rail_shows_unread_badges_for_messages_and_notifications() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    populate(&mut h);
    h.app.state.unread_dms = 7;
    h.app.state.unread_notifications = 120;
    let text = h.frames(2);
    for label in ["Home", "ACTIVITY", "All activity", "Mentions", "Unread channels"] {
        assert!(text.contains(label), "rail missing {label}");
    }
    assert!(text.contains('7'));
    assert!(text.contains("99+"), "badge counts are capped");
}

#[test]
fn only_mls_conversations_say_private_conversation() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    populate(&mut h);

    h.app.dispatch(Action::OpenConversation(id(CONV_MLS)));
    let mls = h.frames(3);
    assert!(mls.contains("Private conversation"), "MLS thread header/label missing:\n{mls}");
    assert!(mls.contains("Encrypted message"), "ciphertext must stay locked without an engine");
    assert!(mls.contains("can't be opened or sent") || mls.contains("can't open or send") || mls.contains("can't be opened"), "{mls}");

    h.app.dispatch(Action::OpenConversation(id(CONV_PENDING)));
    let pending = h.frames(3);
    assert!(pending.contains("plain hello"));
    // The conversation list still shows the label for the *other* (MLS) row, but the open
    // thread's own banner must be the honest not-yet-private notice.
    assert!(pending.contains("Private setup isn't finished"), "{pending}");

    h.app.dispatch(Action::OpenConversation(id(CONV_LEGACY)));
    let legacy = h.frames(3);
    assert!(legacy.contains("Archived conversation"));
    assert!(legacy.contains("old news"));
}

#[test]
fn community_channels_are_never_labelled_private_or_end_to_end_encrypted() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    populate(&mut h);
    h.app.dispatch(Action::OpenChannel { community: id(COMMUNITY), channel: id(CHANNEL) });
    let text = h.frames(4);
    assert!(text.contains("Weekend Climbers"));
    assert!(text.contains("route-map.pdf"), "attachments render");
    assert!(text.contains("Where to?") && text.contains("Crag A"), "poll card renders");
    assert!(!text.contains("Private conversation"));
    assert!(!text.to_lowercase().contains("end-to-end encrypted"), "channels must not claim E2EE:\n{text}");
}

#[test]
fn communities_dialogs_and_voice_channel_render() {
    let mut h = Harness::new(1280.0);
    h.sign_in();
    populate(&mut h);
    for intent in [Intent::CreateCommunity, Intent::JoinInvite, Intent::Discover] {
        h.app.dispatch(Action::Intent(intent));
        h.frames(2);
    }
    h.app.dispatch(Action::OpenChannel { community: id(COMMUNITY), channel: id(VOICE) });
    let voice = h.frames(3);
    assert!(voice.contains("Join muted") && voice.contains("Join Voice"), "{voice}");
}

#[test]
fn settings_is_honest_about_private_conversations_without_an_engine() {
    let mut h = Harness::new(1280.0);
    h.height = 3000.0; // egui doesn't paint widgets below the fold
    h.sign_in();
    populate(&mut h);
    h.app.go(Route::Settings);
    let text = h.frames(3);
    assert!(text.contains("Unavailable"), "{text}");
    assert!(text.contains("encrypted storage couldn't be opened"), "{text}");
    assert!(text.contains("not end-to-end encrypted"), "community disclosure present");
    assert!(text.contains("Kachd Desktop (Linux)"));
    assert!(text.contains("Sign Out"));
}

#[test]
fn settings_offers_one_tap_setup_when_the_device_is_not_enrolled() {
    let mut h = Harness::new(1280.0);
    h.app.set_crypto(Box::new(Device(MlsDeviceStatus::NotEnrolled)));
    h.height = 3000.0;
    h.sign_in();
    populate(&mut h);
    h.app.go(Route::Settings);
    let text = h.frames(3);
    assert!(text.contains("Not set up"), "{text}");
    assert!(text.contains("Set Up This Device"), "{text}");
}

#[test]
fn bootstrap_and_toasts_render() {
    let mut h = Harness::new(900.0);
    let boot: BootstrapResponse = serde_json::from_value(json!({
        "user": user(), "instanceName": "Test Server", "canonicalOrigin": "http://x", "capabilities": full_caps(),
        "unreadNotifications": 2, "unreadDms": 3
    }))
    .unwrap();
    h.app.handle(Msg::Restored(Ok(boot)));
    h.app.state.push_toast(kachd_desktop::state::ToastKind::Error, "Something broke");
    let text = h.frames(2);
    assert!(text.contains("Something broke"));
}

#[test]
fn incoming_call_and_destructive_confirm_are_reachable_in_the_dock() {
    for width in [1200.0, 700.0] {
        let mut h = Harness::new(width);
        h.sign_in();
        populate(&mut h);
        let mut call: kachd_protocol::voice::DmCallInfo = serde_json::from_value(json!({"id":Uuid::new_v4(),"conversationId":CONV_MLS,"initiatedBy":PEER,"status":"ringing","video":false,"roomName":"call","participantIds":[],"startedAt":NOW,"endedAt":null})).unwrap();
        h.app.handle(Msg::Realtime(kachd_protocol::realtime::WsServerEvent::CallUpdated { call: call.clone() }));
        let text = h.frames(3);
        assert!(text.contains("Incoming call") && text.contains("Answer") && !text.contains("Answer on mobile") && text.contains("Decline"), "{text}");
        assert!(!text.contains("Accept"), "{text}");
        call.status = "active".into();
        h.app.handle(Msg::Realtime(kachd_protocol::realtime::WsServerEvent::CallUpdated { call }));
        let text = h.frames(2);
        assert!(!text.contains("Incoming call") && !text.contains("End Call"), "{text}");
        h.app.dispatch(Action::DeleteMessage { channel: id(CHANNEL), message: Uuid::new_v4() });
        let text = h.frames(2);
        assert!(text.contains("Delete Message") && text.contains("Cancel"), "{text}");
    }
}

#[test]
fn messages_and_communities_choose_content_and_alert_requests_navigate() {
    let mut h = Harness::new(1200.0);
    h.sign_in(); populate(&mut h);
    h.app.go(Route::Messages); h.frames(3);
    assert!(h.app.state.open_conversation.is_some());
    h.app.dispatch(Action::OpenCommunity(id(COMMUNITY))); h.frames(3);
    assert_eq!(h.app.state.open_channel, Some(id(CHANNEL)));
    h.app.dispatch(Action::OpenRequests);
    let text = h.frames(3);
    assert_eq!(h.app.route, Route::Messages);
    assert!(text.contains("Requests"), "{text}");
    assert_eq!(h.app.state.open_conversation, None);
}

#[test]
fn transfer_is_for_enrolled_private_conversations_only() {
    let mut h = Harness::new(1280.0);
    h.app.set_crypto(Box::new(Device(MlsDeviceStatus::NotEnrolled)));
    h.sign_in();
    populate(&mut h);
    h.app.dispatch(Action::OpenConversation(id(CONV_MLS)));
    assert!(!h.frames(3).contains("Transfer history"));
    h.app.set_crypto(Box::new(Device(MlsDeviceStatus::Ready { device_id: "d".into() })));
    assert!(h.frames(3).contains("Transfer history"));
    h.app.dispatch(Action::OpenHistory(id(CONV_MLS)));
    let text = h.frames(3);
    assert!(text.contains("Save encrypted file") && text.contains("Restore from file"), "{text}");
    assert!(text.contains("does not enable future messages"));
    assert!(text.contains("Conversation devices"));
    h.app.go(Route::Home);
    assert!(!h.frames(3).contains("Restore from file"));
}

#[test]
fn a_restored_device_can_page_back_but_not_send_before_admission() {
    struct HistoryOnly;
    impl DmCrypto for HistoryOnly {
        fn status(&self) -> MlsDeviceStatus { MlsDeviceStatus::Ready { device_id: "new".into() } }
        fn can_send_private(&self) -> bool { true }
        fn missing_membership(&self, _: Uuid) -> bool { true }
        fn open(&self, _: &kachd_protocol::dm::DmMessageItem) -> Option<String> { None }
    }
    let mut h = Harness::new(1280.0);
    h.app.set_crypto(Box::new(HistoryOnly));
    h.sign_in();
    populate(&mut h);
    let conversation = id(CONV_MLS);
    h.app.dispatch(Action::OpenConversation(conversation));
    let rows: Vec<_> = (0..50).map(|_| dm_message(CONV_MLS, "restored", None)).collect();
    let before = rows[0].id;
    h.app.state.apply(Msg::DmMessages { conversation, res: Ok(rows) });
    let text = h.frames(3);
    assert!(text.contains("History only.") && text.contains("Transfer history"), "{text}");
    assert!(!text.contains("Encrypted message to"));
    h.app.dispatch(Action::OlderPrivate { conversation, before });
    let mut earlier = dm_message(CONV_MLS, "earlier page", None);
    earlier.created_at -= chrono::Duration::days(1);
    h.app.state.apply(Msg::OlderPrivate { conversation, before, res: Ok((vec![earlier.clone(), earlier], false)) });
    let all = h.app.state.conversation_messages(conversation).unwrap();
    assert_eq!(all.len(), 51);
    assert_eq!(all[0].content, "earlier page");
    assert_eq!(h.app.state.private_pages[&conversation].data(), Some(&false));
}
