//! Only test builds can inject tones/patterns. Signalling, transport, codecs,
//! remote readers, tiles, controls and shutdown are the production path.
use super::*;
use futures_util::StreamExt;
use kachd_protocol::{
    auth::RegisterRequest,
    community::{CreateChannelRequest, CreateCommunityRequest},
};
use livekit::webrtc::{
    audio_frame::AudioFrame, audio_source::native::NativeAudioSource,
    audio_stream::native::NativeAudioStream,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

pub(super) fn tone() -> (RtcAudioSource, Task) {
    let src = NativeAudioSource::new(Default::default(), 48000, 1, 50);
    let producer = src.clone();
    let task = Task(tokio::spawn(async move {
        let mut samples = AudioFrame::new(48000, 1, 480);
        for (i, v) in samples.data.to_mut().iter_mut().enumerate() {
            *v = ((std::f32::consts::TAU * i as f32 / 80.).sin() * 10000.) as i16;
        }
        let mut timer = interval(Duration::from_millis(10));
        loop {
            timer.tick().await;
            if producer.capture_frame(&samples).await.is_err() {
                break;
            }
        }
    }));
    (RtcAudioSource::Native(src), task)
}
pub(super) fn listen(track: &RemoteAudioTrack) -> (Arc<AtomicUsize>, Task) {
    let count = Arc::new(AtomicUsize::new(0));
    let measure = count.clone();
    let mut pcm = NativeAudioStream::new(track.rtc_track(), 48000, 1);
    let task = Task(tokio::spawn(async move {
        while let Some(buf) = pcm.next().await {
            if buf.data.iter().filter(|x| x.unsigned_abs() > 1500).count() > 100 {
                measure.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    (count, task)
}
pub(super) fn pattern(tx: mpsc::Sender<capture::Frame>, screen: bool) {
    let (w, h) = if screen { (640, 360) } else { (320, 240) };
    let mut step = 0;
    while !tx.is_closed() {
        let mut bytes = vec![0; w * h * 4];
        for (idx, pixel) in bytes.chunks_exact_mut(4).enumerate() {
            let (x, y) = (idx % w, idx / w);
            let white = (x + step) % w < 16 || (y + step) % h < 10;
            pixel.copy_from_slice(if white {
                &[240, 240, 240, 255]
            } else if screen {
                &[200, 145, 26, 255]
            } else {
                &[184, 46, 90, 255]
            });
        }
        let f = capture::convert(&bytes, w as u32, h as u32, w as u32 * 4, screen).unwrap();
        if tx.blocking_send(f).is_err() {
            break;
        }
        step += 5;
        std::thread::sleep(Duration::from_millis(60));
    }
}
#[test]
fn media_endpoints_and_frames_are_checked() {
    assert_eq!(
        media_url("https://media.example/path").unwrap(),
        "wss://media.example/path"
    );
    for bad in [
        "not a server",
        "ftp://media.example",
        "ws://media.example",
        "http://media.example",
        "https://x:y@media.example",
        "ws://media.example/?param=value",
    ] {
        assert!(media_url(bad).is_err());
    }
    assert!(capture::convert(&[1; 16], 2, 2, 3, false).is_none());
    assert!(capture::convert(&[1; 15], 2, 2, 8, true).is_none());
}

async fn user(api: &str, name: &str) -> (Backend, Uuid) {
    let url = url::Url::parse(api).unwrap();
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    let be = Backend::new(api, None).unwrap();
    let username = format!("{name}{}", &Uuid::new_v4().simple().to_string()[..8]);
    let r = be
        .register(&RegisterRequest {
            email: format!("{username}@example.test"),
            username,
            display_name: Some(name.to_owned()),
            password: format!("Test!8{}", Uuid::new_v4()),
            device_name: None,
            platform: None,
            invite_code: None,
        })
        .await
        .unwrap();
    (be.with_token(Some(r.token)), r.user.id)
}
fn start(be: &Backend, req: Request) -> Session {
    Session::start(
        &tokio::runtime::Handle::current(),
        Context::default(),
        be.clone(),
        req,
        Devices { synthetic: true },
    )
}
async fn wait(s: &Session, description: &str, ok: impl Fn(&State) -> bool) {
    let start = Instant::now();
    loop {
        {
            let state = s.state.borrow();
            if ok(&state) {
                println!(
                    "PASS {description} · {:?}, {} peers, {} tiles, PCM buffers {:?}",
                    state.phase,
                    state.people.len(),
                    state.tiles.len(),
                    state
                        .audio
                        .values()
                        .map(|c| c.load(Ordering::Relaxed))
                        .collect::<Vec<_>>()
                );
                return;
            }
            assert!(
                state.phase != Phase::Ended && start.elapsed() < Duration::from_secs(25),
                "{description} failed: {:?}, error {:?}, can_publish={}, tiles={}, peers={}",
                state.phase,
                state.error,
                state.can_publish,
                state.tiles.len(),
                state.people.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
fn received(state: &State, screen: bool) -> bool {
    state.tiles.iter().any(|(k, t)| {
        k != "screen"
            && k != "camera"
            && t.screen == screen
            && t.image.borrow().as_ref().is_some_and(|img| {
                let ok = img
                    .pixels
                    .iter()
                    .filter(|p| {
                        if screen {
                            p.b() > 150 && p.r() < 85
                        } else {
                            p.r() > 145 && p.b() < 135
                        }
                    })
                    .count();
                ok > img.pixels.len() / 2
            })
    })
}
fn heard(s: &State) -> bool {
    s.audio.values().any(|n| n.load(Ordering::Relaxed) > 25)
}
fn send(s: &Session, c: Command) {
    assert!(s.commands.send(c).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a disposable Kachd and LiveKit server on loopback"]
async fn live_desktop_media() {
    let api = std::env::var("KACHD_MEDIA_TEST_URL").unwrap();
    let (a, _) = user(&api, "Alice").await;
    let (b, bid) = user(&api, "Blair").await;
    let conversation = a.create_dm(bid).await.unwrap().id;
    let mut caller = start(
        &a,
        Request::Dial {
            conversation,
            name: "Blair".into(),
            video: true,
        },
    );
    wait(&caller, "outgoing ring publishes nothing", |s| {
        s.phase == Phase::Ringing && !s.mic && !s.camera
    })
    .await;
    let call = b.dm_calls().await.unwrap().remove(0);
    assert!(call.video);
    let answer = start(
        &b,
        Request::Answer {
            call,
            name: "Alice".into(),
        },
    );
    wait(&answer, "answered with mic and camera off", |s| {
        s.phase == Phase::Live && !s.mic && !s.camera
    })
    .await;
    wait(&caller, "caller received active state", |s| {
        s.phase == Phase::Live && s.people.len() == 1
    })
    .await;
    send(&caller, Command::Mic(true));
    send(&answer, Command::Mic(true));
    send(&answer, Command::Camera(true));
    wait(&answer, "remote audio and camera A to B", |s| {
        heard(s) && received(s, false)
    })
    .await;
    wait(&caller, "remote audio and camera B to A", |s| {
        heard(s) && received(s, false)
    })
    .await;
    send(&caller, Command::Share(Some(Input::Pattern(true))));
    wait(&answer, "simultaneous remote screen and camera", |s| {
        received(s, true) && received(s, false)
    })
    .await;
    if let Ok(out) = std::env::var("KACHD_MEDIA_TEST_CAPTURE") {
        for (key, tile) in &answer.state.borrow().tiles {
            if key == "camera" || key == "screen" {
                continue;
            }
            let image = tile.image.borrow();
            let im = image.as_ref().unwrap();
            let pixels: Vec<u8> = im.pixels.iter().flat_map(|p| p.to_array()).collect();
            let name = if tile.screen { "screen" } else { "camera" };
            image::save_buffer(
                format!("{out}/received-{name}.png"),
                &pixels,
                im.size[0] as u32,
                im.size[1] as u32,
                image::ColorType::Rgba8,
            )
            .unwrap();
        }
    }
    send(&caller, Command::Share(None));
    wait(&answer, "stop share removes remote screen only", |s| {
        !s.tiles.values().any(|t| t.screen) && received(s, false)
    })
    .await;
    send(&caller, Command::Camera(false));
    send(&caller, Command::Mic(false));
    wait(
        &answer,
        "mute and camera off remove both remote tracks",
        |s| s.audio.is_empty() && s.tiles.keys().all(|k| k == "camera"),
    )
    .await;
    send(&caller, Command::Mic(true));
    wait(&answer, "unmute restores decoded audio", heard).await;
    send(&answer, Command::Deafen(true));
    wait(&caller, "deafen unpublishes mic", |s| s.audio.is_empty()).await;
    let pcm = answer.state.borrow().audio.values().next().unwrap().clone();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let muted = pcm.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        pcm.load(Ordering::Relaxed),
        muted,
        "remote audio still audible while deafened"
    );
    println!("PASS deafen silences incoming audio");
    send(&answer, Command::Deafen(false));
    wait(&answer, "undeafen restores incoming audio", |_| {
        pcm.load(Ordering::Relaxed) > muted + 10
    })
    .await;
    wait(&answer, "undeafen keeps mic muted", |s| !s.deaf && !s.mic).await;
    caller.stop();
    wait(&caller, "hang up", |s| {
        s.phase == Phase::Ended && s.error.is_none()
    })
    .await;
    wait(&answer, "peer ends without WebSocket", |s| {
        s.phase == Phase::Ended && s.tiles.is_empty()
    })
    .await;
    assert_eq!(b.dm_calls().await.unwrap()[0].status, "ended");
    let group = a
        .create_community(&CreateCommunityRequest {
            name: "Media QA".into(),
            slug: Some(format!("qa-{}", Uuid::new_v4().simple())),
            description: None,
            visibility: Some("public".into()),
            topic: None,
        })
        .await
        .unwrap();
    let ch = a
        .create_channel(
            group.id,
            &CreateChannelRequest {
                name: "room".into(),
                kind: Some("voice".into()),
                category_name: None,
                topic: None,
                nsfw: None,
                slowmode_seconds: None,
            },
        )
        .await
        .unwrap();
    b.join_community(group.id).await.unwrap();
    let join = Request::Join {
        channel: ch.id,
        name: "Room".into(),
    };
    let mut left = start(&a, join.clone());
    let mut right = start(&b, join.clone());
    wait(&left, "two channel clients", |s| {
        s.phase == Phase::Live && s.people.len() == 1
    })
    .await;
    wait(&right, "channel muted on arrival", |s| {
        s.phase == Phase::Live && !s.mic
    })
    .await;
    send(&left, Command::Mic(true));
    send(&left, Command::Camera(true));
    wait(&right, "channel A/V received", |s| {
        heard(s) && received(s, false)
    })
    .await;
    assert!(a
        .voice_participants(ch.id)
        .await
        .unwrap()
        .iter()
        .any(|p| p.video_enabled && !p.muted));
    left.stop();
    right.stop();
    for s in [&left, &right] {
        wait(s, "channel teardown", |s| {
            s.phase == Phase::Ended && s.error.is_none()
        })
        .await;
    }
    assert!(a.voice_participants(ch.id).await.unwrap().is_empty());
    let mut retry = start(&a, join.clone());
    wait(&retry, "rejoin after leave", |s| {
        s.phase == Phase::Live && !s.mic && !s.camera && !s.screen
    })
    .await;
    retry.stop();
    wait(&retry, "clean rejoin teardown", |s| s.phase == Phase::Ended).await;
    if let Ok(bad) = std::env::var("KACHD_MEDIA_TEST_BAD_URL") {
        assert_eq!(url::Url::parse(&bad).unwrap().host_str(), Some("127.0.0.1"));
        let be = Backend::new(&bad, a.token().map(str::to_owned)).unwrap();
        let failed = start(&be, join);
        wait(&failed, "media offline: failed join", |s| {
            s.phase == Phase::Ended && s.error == Some(NO_ROOM)
        })
        .await;
        assert!(a.voice_participants(ch.id).await.unwrap().is_empty());
        let failed = start(
            &be,
            Request::Dial {
                conversation,
                name: "Blair".into(),
                video: false,
            },
        );
        wait(&failed, "media offline: cancelled ring", |s| {
            s.phase == Phase::Ended && s.error == Some(NO_ROOM)
        })
        .await;
        assert_eq!(b.dm_calls().await.unwrap()[0].status, "ended");
    }
}
