//! Authenticated WebSocket client for `GET /api/v1/ws`.
//!
//! Reconnects with exponential backoff and replays the current subscription set after
//! every reconnect. The bearer token travels in the `Authorization` header of the
//! upgrade request, never in the URL.

use std::{collections::BTreeSet, time::Duration};

use futures_util::{SinkExt, StreamExt};
use kachd_protocol::realtime::{WsClientFrame, WsServerEvent};
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue, Message};
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RtStatus {
    #[default]
    Offline,
    Connecting,
    Live,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum RtEvent {
    Status(RtStatus),
    Event(WsServerEvent),
}

/// Accumulated subscriptions, replayed on reconnect.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Subscriptions {
    pub channels: BTreeSet<Uuid>,
    pub conversations: BTreeSet<Uuid>,
    pub communities: BTreeSet<Uuid>,
}

impl Subscriptions {
    pub fn apply(&mut self, frame: &WsClientFrame) {
        match frame {
            WsClientFrame::Subscribe { channel_ids, conversation_ids, community_ids } => {
                self.channels.extend(channel_ids);
                self.conversations.extend(conversation_ids);
                self.communities.extend(community_ids);
            }
            WsClientFrame::Unsubscribe { channel_ids, conversation_ids, community_ids } => {
                for id in channel_ids {
                    self.channels.remove(id);
                }
                for id in conversation_ids {
                    self.conversations.remove(id);
                }
                for id in community_ids {
                    self.communities.remove(id);
                }
            }
            _ => {}
        }
    }

    pub fn replay(&self) -> Option<WsClientFrame> {
        if self.channels.is_empty() && self.conversations.is_empty() && self.communities.is_empty() {
            return None;
        }
        Some(WsClientFrame::Subscribe {
            channel_ids: self.channels.iter().copied().collect(),
            conversation_ids: self.conversations.iter().copied().collect(),
            community_ids: self.communities.iter().copied().collect(),
        })
    }
}

pub struct Realtime {
    tx: mpsc::UnboundedSender<WsClientFrame>,
    task: JoinHandle<()>,
}

impl Realtime {
    pub fn spawn(handle: &tokio::runtime::Handle, url: Url, token: String, sink: impl Fn(RtEvent) + Send + Sync + 'static) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let task = handle.spawn(run(url, token, rx, sink));
        Self { tx, task }
    }

    pub fn send(&self, frame: WsClientFrame) {
        let _ = self.tx.send(frame);
    }

    pub fn subscribe(&self, channels: &[Uuid], conversations: &[Uuid], communities: &[Uuid]) {
        self.send(WsClientFrame::Subscribe {
            channel_ids: channels.to_vec(),
            conversation_ids: conversations.to_vec(),
            community_ids: communities.to_vec(),
        });
    }

    pub fn unsubscribe(&self, channels: &[Uuid], conversations: &[Uuid], communities: &[Uuid]) {
        self.send(WsClientFrame::Unsubscribe {
            channel_ids: channels.to_vec(),
            conversation_ids: conversations.to_vec(),
            community_ids: communities.to_vec(),
        });
    }
}

impl Drop for Realtime {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn parse_event(text: &str) -> Option<WsServerEvent> {
    let normalized = serde_json::from_str::<serde_json::Value>(text).ok().map(|mut value| {
        if matches!(value["type"].as_str(), Some("call_ringing" | "dm_call")) {
            value["type"] = "call_updated".into();
        }
        value
    })?;
    match serde_json::from_value::<WsServerEvent>(normalized) {
        Ok(ev) => Some(ev),
        Err(err) => {
            tracing::debug!(%err, "ignoring unknown realtime frame");
            None
        }
    }
}

async fn run(url: Url, token: String, mut rx: mpsc::UnboundedReceiver<WsClientFrame>, sink: impl Fn(RtEvent) + Send + Sync + 'static) {
    let mut subs = Subscriptions::default();
    let mut backoff = Duration::from_millis(500);
    loop {
        sink(RtEvent::Status(RtStatus::Connecting));
        let connected = match connect(&url, &token).await {
            Ok(ws) => Some(ws),
            Err(err) => {
                tracing::debug!(%err, "realtime connect failed");
                None
            }
        };
        if let Some(ws) = connected {
            backoff = Duration::from_millis(500);
            let (mut write, mut read) = ws.split();
            sink(RtEvent::Status(RtStatus::Live));
            if let Some(frame) = subs.replay() {
                if send_frame(&mut write, &frame).await.is_err() {
                    sink(RtEvent::Status(RtStatus::Offline));
                    continue;
                }
            }
            let mut ping = tokio::time::interval(Duration::from_secs(25));
            ping.tick().await;
            loop {
                tokio::select! {
                    frame = rx.recv() => {
                        let Some(frame) = frame else { return };
                        subs.apply(&frame);
                        if send_frame(&mut write, &frame).await.is_err() { break; }
                    }
                    _ = ping.tick() => {
                        let ts = chrono::Utc::now().timestamp_millis();
                        if send_frame(&mut write, &WsClientFrame::Ping { ts }).await.is_err() { break; }
                    }
                    incoming = read.next() => match incoming {
                        Some(Ok(Message::Text(text))) => {
                            if let Some(ev) = parse_event(text.as_str()) { sink(RtEvent::Event(ev)); }
                        }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
        sink(RtEvent::Status(RtStatus::Offline));
        // Keep absorbing subscription changes while offline so they replay on reconnect.
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                frame = rx.recv() => match frame {
                    Some(f) => subs.apply(&f),
                    None => return,
                },
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(url: &Url, token: &str) -> Result<Ws, String> {
    let mut request = url.as_str().into_client_request().map_err(|e| e.to_string())?;
    let value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| e.to_string())?;
    request.headers_mut().insert("authorization", value);
    let (ws, _) = tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::connect_async(request))
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(ws)
}

async fn send_frame<S>(write: &mut S, frame: &WsClientFrame) -> Result<(), ()>
where
    S: futures_util::Sink<Message> + Unpin,
{
    let text = serde_json::to_string(frame).map_err(|_| ())?;
    write.send(Message::text(text)).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn incoming_call_aliases_decode_without_dropping_first_ring() {
        let call = serde_json::json!({"id":Uuid::new_v4(), "conversationId":Uuid::new_v4(), "initiatedBy":Uuid::new_v4(), "status":"ringing", "video":false, "roomName":"call", "participantIds":[], "startedAt":"2026-12-08T12:00:00Z", "endedAt":null});
        for kind in ["call_ringing", "dm_call", "call_updated"] {
            assert!(matches!(
                parse_event(&serde_json::json!({"type":kind,"call":call}).to_string()),
                Some(WsServerEvent::CallUpdated { .. })
            ));
        }
    }

    #[test]
    fn subscriptions_accumulate_and_replay() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut s = Subscriptions::default();
        assert!(s.replay().is_none());
        s.apply(&WsClientFrame::Subscribe { channel_ids: vec![a, b], conversation_ids: vec![c], community_ids: vec![] });
        s.apply(&WsClientFrame::Unsubscribe { channel_ids: vec![a], conversation_ids: vec![], community_ids: vec![] });
        match s.replay().unwrap() {
            WsClientFrame::Subscribe { channel_ids, conversation_ids, .. } => {
                assert_eq!(channel_ids, vec![b]);
                assert_eq!(conversation_ids, vec![c]);
            }
            _ => panic!("expected subscribe"),
        }
    }

    #[test]
    fn server_events_parse_and_unknown_frames_are_ignored() {
        let ev = parse_event(r#"{"type":"unread_updated","unread_notifications":3,"unread_dms":1}"#).unwrap();
        assert!(matches!(ev, WsServerEvent::UnreadUpdated { unread_notifications: 3, unread_dms: 1 }));
        assert!(parse_event(r#"{"type":"from_the_future"}"#).is_none());
        assert!(parse_event("not json").is_none());
    }

    #[test]
    fn client_frames_serialize_with_type_tag() {
        let json = serde_json::to_value(WsClientFrame::Ping { ts: 7 }).unwrap();
        assert_eq!(json, serde_json::json!({"type":"ping","ts":7}));
    }

    #[tokio::test]
    async fn connects_with_bearer_header_replays_subscriptions_and_delivers_events() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_auth = Arc::new(Mutex::new(None::<String>));
        let seen = seen_auth.clone();
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let cb = move |req: &Request, resp: Response| {
                *seen.lock().unwrap() = req.headers().get("authorization").and_then(|v| v.to_str().ok()).map(String::from);
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, cb).await.unwrap();
            ws.send(Message::text(r#"{"type":"pong","ts":9}"#)).await.unwrap();
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let _ = frame_tx.send(t.to_string());
            }
        });

        let events = Arc::new(Mutex::new(Vec::<RtEvent>::new()));
        let sink_events = events.clone();
        let channel = Uuid::new_v4();
        let url = Url::parse(&format!("ws://127.0.0.1:{port}/api/v1/ws")).unwrap();
        let rt =
            Realtime::spawn(&tokio::runtime::Handle::current(), url, "secret-token".into(), move |e| sink_events.lock().unwrap().push(e));
        rt.subscribe(&[channel], &[], &[]);

        let frame = tokio::time::timeout(Duration::from_secs(5), frame_rx.recv()).await.unwrap().unwrap();
        assert!(frame.contains(&channel.to_string()), "{frame}");
        assert_eq!(seen_auth.lock().unwrap().as_deref(), Some("Bearer secret-token"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = events.lock().unwrap().clone();
        assert!(got.iter().any(|e| matches!(e, RtEvent::Status(RtStatus::Live))));
        assert!(got.iter().any(|e| matches!(e, RtEvent::Event(WsServerEvent::Pong { ts: 9 }))));
    }
}
