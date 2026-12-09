//! Authenticated realtime transport with reconnect and bounded buffering.

use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use kachd_protocol::realtime::{WsClientFrame, WsServerEvent};
use parking_lot::Mutex;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{self, Instant},
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, HeaderValue},
        protocol::{Message, WebSocketConfig},
        Error,
    },
    MaybeTlsStream, WebSocketStream,
};
use uuid::Uuid;

use crate::{
    api::{authorization, Origin},
    ClientError, Result,
};

const EVENT_CAPACITY: usize = 256;
const FRAME_CAPACITY: usize = 64;
const MAX_FRAME_BYTES: usize = 256 * 1024;
const SUBSCRIPTION_CAPACITY: usize = 1024;
const MIN_RECONNECT: Duration = Duration::from_millis(250);
const MAX_RECONNECT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(20);

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type EventQueue = Arc<Mutex<VecDeque<WsServerEvent>>>;

pub struct Realtime {
    worker: JoinHandle<()>,
    frames: mpsc::Sender<WsClientFrame>,
    events: EventQueue,
}

impl Realtime {
    pub fn connect(origin: &Origin, token: &str) -> Result<Self> {
        let uri = origin.websocket_url().to_string();
        let auth = authorization(token)?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| ClientError::Realtime)?;
        let events = Arc::new(Mutex::new(VecDeque::with_capacity(EVENT_CAPACITY)));
        let (frames, receiver) = mpsc::channel(FRAME_CAPACITY);
        let worker = runtime.spawn(run(uri, auth, receiver, Arc::clone(&events)));
        Ok(Self {
            worker,
            frames,
            events,
        })
    }

    pub fn is_running(&self) -> bool {
        !self.worker.is_finished()
    }

    pub fn send(&self, frame: WsClientFrame) -> Result<()> {
        if serde_json::to_vec(&frame)?.len() > MAX_FRAME_BYTES {
            return Err(ClientError::Input("Realtime frame exceeded the size limit"));
        }
        self.frames
            .try_send(frame)
            .map_err(|_| ClientError::Realtime)
    }

    pub fn drain_events(&self) -> Vec<WsServerEvent> {
        self.events.lock().drain(..).collect()
    }
}

impl Drop for Realtime {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

#[derive(Default)]
struct Subscriptions {
    channels: BTreeSet<Uuid>,
    conversations: BTreeSet<Uuid>,
    communities: BTreeSet<Uuid>,
}

impl Subscriptions {
    fn observe(&mut self, frame: &WsClientFrame) -> bool {
        match frame {
            WsClientFrame::Subscribe {
                channel_ids,
                conversation_ids,
                community_ids,
            } => {
                let count = self.channels.len()
                    + self.conversations.len()
                    + self.communities.len()
                    + channel_ids
                        .iter()
                        .filter(|id| !self.channels.contains(id))
                        .count()
                    + conversation_ids
                        .iter()
                        .filter(|id| !self.conversations.contains(id))
                        .count()
                    + community_ids
                        .iter()
                        .filter(|id| !self.communities.contains(id))
                        .count();
                if count > SUBSCRIPTION_CAPACITY {
                    return false;
                }
                self.channels.extend(channel_ids);
                self.conversations.extend(conversation_ids);
                self.communities.extend(community_ids);
            }
            WsClientFrame::Unsubscribe {
                channel_ids,
                conversation_ids,
                community_ids,
            } => {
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
        true
    }

    fn frame(&self) -> Option<WsClientFrame> {
        if self.channels.is_empty() && self.conversations.is_empty() && self.communities.is_empty()
        {
            return None;
        }
        Some(WsClientFrame::Subscribe {
            channel_ids: self.channels.iter().copied().collect(),
            conversation_ids: self.conversations.iter().copied().collect(),
            community_ids: self.communities.iter().copied().collect(),
        })
    }
}

async fn run(
    uri: String,
    auth: HeaderValue,
    mut frames: mpsc::Receiver<WsClientFrame>,
    events: EventQueue,
) {
    let mut delay = MIN_RECONNECT;
    let mut subscriptions = Subscriptions::default();
    loop {
        let request = uri.as_str().into_client_request();
        let Ok(mut request) = request else {
            return;
        };
        request.headers_mut().insert(AUTHORIZATION, auth.clone());
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES))
            .max_write_buffer_size(512 * 1024);
        let connection = time::timeout(
            WRITE_TIMEOUT,
            connect_async_with_config(request, Some(config), false),
        )
        .await;
        match connection {
            Ok(Ok((mut socket, _))) => {
                let connected_at = Instant::now();
                if run_socket(&mut socket, &mut frames, &events, &mut subscriptions).await {
                    return;
                }
                if connected_at.elapsed() >= PING_INTERVAL {
                    delay = MIN_RECONNECT;
                }
            }
            Ok(Err(Error::Http(response))) if matches!(response.status().as_u16(), 401 | 403) => {
                push_event(
                    &events,
                    WsServerEvent::Error {
                        code: "realtime_unauthorized".into(),
                        message: "Sign in again to connect to realtime".into(),
                    },
                );
                return;
            }
            _ => {}
        }
        let jitter = Duration::from_millis(rand::random::<u64>() % 125);
        time::sleep((delay + jitter).min(MAX_RECONNECT)).await;
        delay = (delay * 2).min(MAX_RECONNECT);
    }
}

/// Returns true when the client explicitly ended the stream.
async fn run_socket(
    socket: &mut Socket,
    frames: &mut mpsc::Receiver<WsClientFrame>,
    events: &EventQueue,
    subscriptions: &mut Subscriptions,
) -> bool {
    if let Some(frame) = subscriptions.frame() {
        if !send_frame(socket, &frame).await {
            return false;
        }
    }
    let mut ping = time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    ping.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let mut last_received = Instant::now();
    loop {
        tokio::select! {
            frame = frames.recv() => {
                let Some(frame) = frame else { return true; };
                if !subscriptions.observe(&frame) {
                    push_event(events, WsServerEvent::Error { code: "subscription_limit".into(), message: "Too many realtime subscriptions".into() });
                    continue;
                }
                if !send_frame(socket, &frame).await { return false; }
            }
            message = socket.next() => {
                last_received = Instant::now();
                match message {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(event) = serde_json::from_str(&text) { push_event(events, event); }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Ok(event) = serde_json::from_slice(&bytes) { push_event(events, event); }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        if !matches!(time::timeout(WRITE_TIMEOUT, socket.flush()).await, Ok(Ok(()))) { return false; }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return false,
                    _ => {}
                }
            }
            _ = ping.tick() => {
                if last_received.elapsed() > PING_INTERVAL * 3 { return false; }
                let frame = WsClientFrame::Ping { ts: chrono::Utc::now().timestamp_millis() };
                if !send_frame(socket, &frame).await { return false; }
            }
        }
    }
}

async fn send_frame(socket: &mut Socket, frame: &WsClientFrame) -> bool {
    let Ok(text) = serde_json::to_string(frame) else {
        return false;
    };
    matches!(
        time::timeout(WRITE_TIMEOUT, socket.send(Message::text(text))).await,
        Ok(Ok(()))
    )
}

fn push_event(events: &EventQueue, event: WsServerEvent) {
    let mut events = events.lock();
    if events.len() == EVENT_CAPACITY {
        events.pop_front();
    }
    events.push_back(event);
}
