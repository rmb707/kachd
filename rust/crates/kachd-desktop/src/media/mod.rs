//! One call owns one LiveKit connection, capture pipeline and set of subscriptions.
//! API signalling never drives a local camera or microphone on its own.
mod capture;
mod panel;
#[cfg(test)]
mod tests;
mod video;

use crate::backend::Backend;
use capture::Input;
use eframe::egui::Context;
use futures_util::{stream::FuturesUnordered, StreamExt};
use kachd_protocol::voice::{
    DmCallInfo, LiveKitTokenRequest, StartDmCallRequest, VoiceJoinRequest,
};
use livekit::{prelude::*, webrtc::video_stream::native::NativeVideoStream};
pub(crate) use panel::Panel;
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{interval, timeout},
};
use uuid::Uuid;
use video::{Tile, Video};

#[derive(Debug, Clone)]
pub enum Request {
    Join {
        channel: Uuid,
        name: String,
    },
    Dial {
        conversation: Uuid,
        name: String,
        video: bool,
    },
    Answer {
        call: DmCallInfo,
        name: String,
    },
}
impl Request {
    fn name(&self) -> &str {
        match self {
            Self::Join { name, .. } | Self::Dial { name, .. } | Self::Answer { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Phase {
    #[default]
    Connecting,
    Ringing,
    Live,
    Reconnecting,
    Closing,
    Ended,
}
#[derive(Clone, Default)]
struct State {
    phase: Phase,
    since: Option<Instant>,
    can_publish: bool,
    mic: bool,
    deaf: bool,
    camera: bool,
    screen: bool,
    tiles: BTreeMap<String, Tile>,
    people: Vec<String>,
    error: Option<&'static str>,
    choices: Option<Vec<(String, Input)>>,
    #[cfg(test)]
    audio: HashMap<String, std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}
enum Command {
    Mic(bool),
    Deafen(bool),
    Camera(bool),
    Choices,
    Share(Option<Input>),
    Dismiss,
    Call(DmCallInfo),
}
struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Copy, Default)]
struct Devices {
    #[cfg(test)]
    synthetic: bool,
}
impl Devices {
    fn audio(self) -> Result<Option<PlatformAudio>, &'static str> {
        #[cfg(test)]
        if self.synthetic {
            return Ok(None);
        }
        PlatformAudio::new()
            .map(Some)
            .map_err(|_| "Audio output unavailable. Check your sound devices and retry.")
    }
    fn camera(self) -> Input {
        #[cfg(test)]
        if self.synthetic {
            return Input::Pattern(false);
        }
        Input::Camera
    }
}

struct Session {
    commands: mpsc::UnboundedSender<Command>,
    state: watch::Receiver<State>,
    stop: Option<oneshot::Sender<()>>,
    job: JoinHandle<()>,
}
impl Session {
    fn start(
        rt: &tokio::runtime::Handle,
        ctx: Context,
        backend: Backend,
        request: Request,
        devices: Devices,
    ) -> Self {
        let (commands, rx) = mpsc::unbounded_channel();
        let (tx, state) = watch::channel(State::default());
        let (stop, mut cancel) = oneshot::channel();
        let job = rt.spawn(async move {
            let mut worker = Worker {
                ctx,
                backend,
                devices,
                tx,
                call: None,
                channel: None,
                state: State::default(),
                rx,
            };
            // Finish creating a ring before cancellation so we always have its ID to cancel it.
            let result = worker.prepare(&request).await;
            let mut room = None;
            let result = match result {
                Ok(()) => tokio::select! {biased;
                    _=&mut cancel=>Ok(()),
                    r=worker.connect(&request,&mut room)=>r,
                },
                err => err,
            };
            worker.state = State {
                phase: Phase::Closing,
                error: result.err(),
                ..Default::default()
            };
            worker.refresh();
            let close = async {
                if let Some(room) = room {
                    let _ = room.close().await;
                }
            };
            let (_, cleanup) = tokio::join!(
                timeout(Duration::from_secs(4), close),
                timeout(Duration::from_secs(6), worker.finish())
            );
            if !matches!(cleanup, Ok(true)) && worker.state.error.is_none() {
                worker.state.error =
                    Some("Media stopped. Could not confirm departure with the server.");
            }
            worker.state.phase = Phase::Ended;
            worker.refresh();
        });
        Self {
            commands,
            state,
            stop: Some(stop),
            job,
        }
    }
    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Worker {
    ctx: Context,
    backend: Backend,
    devices: Devices,
    tx: watch::Sender<State>,
    state: State,
    rx: mpsc::UnboundedReceiver<Command>,
    call: Option<DmCallInfo>,
    channel: Option<Uuid>,
}

type Outcome = Result<(), &'static str>;
const NO_ROOM: &str = "Could not connect to the media server. Check your connection and retry.";
const ENDED: &str = "Call ended or was declined.";
fn media_url(raw: &str) -> Result<String, &'static str> {
    let mut url = url::Url::parse(raw).map_err(|_| NO_ROOM)?;
    let scheme = match url.scheme() {
        "https" | "wss" => "wss",
        "http" | "ws"
            if url
                .host()
                .is_some_and(|host| crate::config::is_local_host(&host)) =>
        {
            "ws"
        }
        _ => return Err(NO_ROOM),
    };
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(NO_ROOM);
    }
    url.set_scheme(scheme).map_err(|_| NO_ROOM)?;
    Ok(url.to_string())
}
impl Worker {
    fn refresh(&self) {
        self.tx.send_replace(self.state.clone());
        self.ctx.request_repaint();
    }
    async fn prepare(&mut self, request: &Request) -> Outcome {
        if let Request::Dial {
            conversation,
            video,
            ..
        } = request
        {
            self.call = Some(
                self.backend
                    .start_dm_call(&StartDmCallRequest {
                        conversation_id: *conversation,
                        video: Some(*video),
                    })
                    .await
                    .map_err(|_| {
                        "Cannot start this call. Check for an existing call and try again."
                    })?,
            );
        }
        Ok(())
    }
    async fn finish(&self) -> bool {
        if let Some(id) = self.channel {
            return self.backend.leave_voice(id).await.is_ok();
        }
        if let Some(call) = &self.call {
            return self
                .backend
                .end_dm_call(call.id)
                .await
                .map_or_else(|e| e.status == 409, |_| true);
        }
        true
    }
    async fn connect(&mut self, request: &Request, connected: &mut Option<Room>) -> Outcome {
        let (kind, id, expected) = match request {
            Request::Join { channel, .. } => ("channel", *channel, format!("kachd-ch-{channel}")),
            _ => {
                let call = match request {
                    Request::Answer { call, .. } => call,
                    _ => self.call.as_ref().ok_or(ENDED)?,
                };
                ("dm_call", call.id, call.room_name.clone())
            }
        };
        let token = self
            .backend
            .room_token(&LiveKitTokenRequest {
                room_kind: kind.into(),
                target_id: id,
            })
            .await
            .map_err(|_| "Room unavailable. Check your access or try again.")?;
        if token.room_name != expected {
            return Err(NO_ROOM);
        }
        let url = media_url(&token.url)?;
        let audio = self.devices.audio()?;
        let (room, mut events) = timeout(
            Duration::from_secs(18),
            Room::connect(&url, &token.token, RoomOptions::default()),
        )
        .await
        .map_err(|_| NO_ROOM)?
        .map_err(|_| NO_ROOM)?;
        let room = connected.insert(room);
        if room.name() != expected
            || room.local_participant().identity().to_string() != token.identity
        {
            return Err(NO_ROOM);
        }
        match request {
            Request::Join { channel, .. } => {
                self.channel = Some(*channel);
                Self::flags(self.backend.clone(), *channel, self.state.flags()).await?;
            }
            Request::Answer { call, .. } => {
                // Once accept is on the wire, cancellation must end the call even
                // if the server transitions to active before its reply arrives.
                self.call = Some(call.clone());
                self.call = Some(self.backend.accept_dm_call(id).await.map_err(|_| ENDED)?);
            }
            Request::Dial { .. } => {}
        }
        self.state.can_publish = room
            .local_participant()
            .permission()
            .is_some_and(|p| p.can_publish);
        let mut tracks = Tracks::new(audio);
        let mut video_request = matches!(request, Request::Dial { video: true, .. });
        let mut tick = interval(Duration::from_millis(33));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut check = interval(Duration::from_secs(5));
        let mut signal: Option<JoinHandle<Result<Vec<DmCallInfo>, crate::backend::ApiError>>> =
            None;
        let mut last_ok = Instant::now();
        let mut reconnecting = false;
        // Only one presence write at a time. Coalesce changes while the API is
        // slow without blocking frame delivery or the user's stop controls.
        let mut presence = FuturesUnordered::new();
        let mut sent = self.state.flags();
        loop {
            let ringing = self.call.as_ref().is_some_and(|c| c.status == "ringing");
            self.state.phase = if reconnecting {
                Phase::Reconnecting
            } else if ringing {
                Phase::Ringing
            } else {
                Phase::Live
            };
            if self.state.phase == Phase::Live {
                self.state.since.get_or_insert_with(Instant::now);
                if video_request && self.state.can_publish {
                    tracks.video[0] = Some(Video::start(self.devices.camera()));
                    video_request = false;
                }
            }
            self.state.people = room
                .remote_participants()
                .values()
                .map(|p| p.name())
                .collect();
            self.state.people.sort();
            self.state.camera = tracks.video[0].is_some();
            self.state.screen = tracks.video[1].is_some();
            self.state.mic = tracks.mic.is_some();
            self.refresh();
            if let Some(channel) = self.channel {
                if presence.is_empty() && sent != self.state.flags() {
                    sent = self.state.flags();
                    presence.push(Self::flags(self.backend.clone(), channel, sent));
                }
            }
            loop {
                tokio::select! {
                    Some(result) = presence.next(), if !presence.is_empty() => result?,
                    event = events.recv() => match event {
                        None | Some(RoomEvent::Disconnected { .. }) => return Err("Media connection closed."),
                        Some(RoomEvent::Reconnecting) => reconnecting = true,
                        Some(RoomEvent::Reconnected) => reconnecting = false,
                        Some(RoomEvent::TrackSubscriptionFailed { .. }) => {
                            self.state.error = Some("A participant's track could not be received.");
                        }
                        Some(RoomEvent::TrackSubscribed { track, participant, publication }) => {
                            tracks.subscribe(&mut self.state, &self.ctx, track, participant.name(), publication);
                        }
                        Some(RoomEvent::TrackUnsubscribed { publication, .. })
                        | Some(RoomEvent::TrackUnpublished { publication, .. }) => {
                            tracks.remove(&mut self.state, &publication.sid().to_string());
                        }
                        Some(RoomEvent::TrackMuted { publication, .. }) => {
                            tracks.remove(&mut self.state, &publication.sid().to_string());
                        }
                        Some(RoomEvent::TrackUnmuted {
                            participant: Participant::Remote(p),
                            publication: TrackPublication::Remote(publication),
                        }) => {
                            if let Some(track) = publication.track() {
                                tracks.subscribe(&mut self.state, &self.ctx, track, p.name(), publication);
                            }
                        }
                        _ => {}
                    },
                    cmd = self.rx.recv() => match cmd {
                        None => return Ok(()),
                        Some(Command::Call(call)) => self.update_call(call)?,
                        Some(cmd) => tracks.command(room, cmd, &mut self.state, self.devices).await,
                    },
                    _ = tick.tick(), if tracks.video.iter().any(Option::is_some) => {
                        if !tracks.pump(room, &self.ctx, &mut self.state).await {
                            continue;
                        }
                    },
                    _ = check.tick(), if self.call.is_some() => {
                        if last_ok.elapsed() > Duration::from_secs(35) {
                            return Err("Lost contact with the call server.");
                        }
                        if signal.is_none() {
                            let be = self.backend.clone();
                            signal = Some(tokio::spawn(async move { be.dm_calls().await }));
                        }
                    },
                    result = async { signal.as_mut().unwrap().await }, if signal.is_some() => {
                        signal = None;
                        if let Ok(Ok(list)) = result {
                            last_ok = Instant::now();
                            let call = list.into_iter().find(|c| c.id == id).ok_or(ENDED)?;
                            self.update_call(call)?;
                        }
                    }
                }
                break;
            }
        }
    }
    fn update_call(&mut self, call: DmCallInfo) -> Outcome {
        if let Some(c) = &mut self.call {
            if c.id == call.id {
                if !matches!(call.status.as_str(), "active" | "ringing") {
                    self.call = None;
                    return Err(ENDED);
                }
                if call.status == "active" {
                    *c = call;
                }
            }
        }
        Ok(())
    }
    async fn flags(
        backend: Backend,
        channel: Uuid,
        (muted, deafened, video): (bool, bool, bool),
    ) -> Outcome {
        let flags = VoiceJoinRequest {
            muted: Some(muted),
            deafened: Some(deafened),
            video_enabled: Some(video),
        };
        timeout(Duration::from_secs(5), backend.join_voice(channel, &flags))
            .await
            .map_err(|_| NO_ROOM)?
            .map_err(|_| "Unable to update voice presence.")?;
        Ok(())
    }
}
impl State {
    fn flags(&self) -> (bool, bool, bool) {
        (!self.mic, self.deaf, self.tiles.contains_key("camera"))
    }
}

struct Tracks {
    audio: Option<PlatformAudio>,
    mic: Option<LocalAudioTrack>,
    video: [Option<Video>; 2],
    speakers: HashMap<String, RemoteTrackPublication>,
    readers: HashMap<String, Task>,
    #[cfg(test)]
    tone: Option<Task>,
}
impl Drop for Tracks {
    fn drop(&mut self) {
        if let Some(t) = self.mic.take() {
            t.mute();
        }
        if let Some(a) = self.audio.take() {
            let _ = a.stop_recording();
        }
        for track in self.speakers.values() {
            track.set_enabled(false);
        }
    }
}
impl Tracks {
    fn new(audio: Option<PlatformAudio>) -> Self {
        Self {
            audio,
            mic: None,
            video: [None, None],
            speakers: HashMap::new(),
            readers: HashMap::new(),
            #[cfg(test)]
            tone: None,
        }
    }
    fn subscribe(
        &mut self,
        state: &mut State,
        ctx: &Context,
        track: RemoteTrack,
        name: String,
        publication: RemoteTrackPublication,
    ) {
        let sid = track.sid().to_string();
        match track {
            RemoteTrack::Audio(_audio) => {
                publication.set_enabled(!state.deaf);
                #[cfg(test)]
                if self.audio.is_none() {
                    let (count, task) = tests::listen(&_audio);
                    state.audio.insert(sid.clone(), count);
                    self.readers.insert(sid.clone(), task);
                }
                self.speakers.insert(sid, publication);
            }
            RemoteTrack::Video(track) if !track.is_muted() => {
                let (tile, task) = video::subscribe(
                    ctx.clone(),
                    name,
                    publication.source() == TrackSource::Screenshare,
                    NativeVideoStream::new(track.rtc_track()),
                );
                self.readers.insert(sid.clone(), task);
                state.tiles.insert(sid, tile);
            }
            _ => {}
        }
    }
    fn remove(&mut self, state: &mut State, key: &str) {
        self.speakers.remove(key);
        self.readers.remove(key);
        state.tiles.remove(key);
        #[cfg(test)]
        state.audio.remove(key);
    }
    async fn microphone(&mut self, room: &Room, on: bool) -> Result<(), ()> {
        if !on {
            if let Some(mic) = self.mic.take() {
                mic.mute();
                if let Some(audio) = &self.audio {
                    let _ = audio.stop_recording();
                }
                #[cfg(test)]
                {
                    self.tone = None;
                }
                room.local_participant()
                    .unpublish_track(&mic.sid())
                    .await
                    .map_err(|_| ())?;
            }
        } else if self.mic.is_none() {
            let source = match &self.audio {
                Some(audio) => {
                    audio.start_recording().map_err(|_| ())?;
                    audio.rtc_source()
                }
                #[cfg(test)]
                None => {
                    let (source, task) = tests::tone();
                    self.tone = Some(task);
                    source
                }
                #[cfg(not(test))]
                None => return Err(()),
            };
            let track = LocalAudioTrack::create_audio_track("Microphone", source);
            let options = TrackPublishOptions {
                source: TrackSource::Microphone,
                ..Default::default()
            };
            if room
                .local_participant()
                .publish_track(LocalTrack::Audio(track.clone()), options)
                .await
                .is_err()
            {
                track.mute();
                if let Some(audio) = &self.audio {
                    let _ = audio.stop_recording();
                }
                #[cfg(test)]
                {
                    self.tone = None;
                }
                return Err(());
            }
            self.mic = Some(track);
        }
        Ok(())
    }
    async fn command(&mut self, room: &Room, cmd: Command, state: &mut State, devices: Devices) {
        let publishing = state.can_publish && state.phase == Phase::Live;
        state.error = None;
        match cmd {
            Command::Mic(on) if !on || (publishing && !state.deaf) => {
                if self.microphone(room, on).await.is_err() {
                    state.error =
                        Some("Microphone unavailable. Check system permission and retry.");
                }
            }
            Command::Deafen(deaf) => {
                state.deaf = deaf;
                for speaker in self.speakers.values() {
                    speaker.set_enabled(!deaf);
                }
                if deaf {
                    let _ = self.microphone(room, false).await;
                }
            }
            Command::Choices if publishing => state.choices = Some(capture::choices()),
            Command::Camera(true) if publishing && self.video[0].is_none() => {
                self.video[0] = Some(Video::start(devices.camera()))
            }
            Command::Share(Some(source)) if publishing && self.video[1].is_none() => {
                state.choices = None;
                self.video[1] = Some(Video::start(source));
            }
            Command::Camera(false) => self.stop_video(room, state, 0).await,
            Command::Share(None) => self.stop_video(room, state, 1).await,
            Command::Dismiss => state.choices = None,
            _ => {}
        }
    }
    async fn stop_video(&mut self, room: &Room, state: &mut State, i: usize) {
        if let Some(v) = self.video[i].take() {
            v.stop(room).await;
        }
        state.tiles.remove(["camera", "screen"][i]);
    }
    async fn pump(&mut self, room: &Room, ctx: &Context, state: &mut State) -> bool {
        let mut changed = false;
        for i in 0..2 {
            let Some(v) = self.video[i].as_mut() else {
                continue;
            };
            match v.pump(room, i == 1, ctx).await {
                Ok(Some(tile)) => {
                    state
                        .tiles
                        .insert(["camera", "screen"][i].to_string(), tile);
                }
                Ok(None) => continue,
                Err(()) => {
                    self.stop_video(room, state, i).await;
                    state.error = Some(if i == 0 {
                        "Camera stopped. Check your camera and system permission."
                    } else {
                        "Screen sharing stopped. Choose a source to try again."
                    });
                }
            }
            changed = true;
        }
        changed
    }
}
