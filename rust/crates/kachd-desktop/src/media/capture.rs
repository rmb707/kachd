//! Capture runs off the network and GUI threads. Never queue raw video behind a slow encoder.
use livekit::webrtc::{
    desktop_capturer::{
        CaptureError, DesktopCaptureSourceType as Kind, DesktopCapturer, DesktopCapturerOptions,
    },
    native::yuv_helper,
    video_frame::{I420Buffer, VideoFrame, VideoRotation},
};
use nokhwa::{
    pixel_format::RgbAFormat,
    utils::{CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType, Resolution},
    Camera,
};
use std::{thread, time::Duration};
use tokio::sync::mpsc;

pub(super) type Frame = VideoFrame<I420Buffer>;
type Output = mpsc::Sender<Frame>;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Input {
    Camera,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Picker,
    Selected {
        kind: Kind,
        id: u64,
        title: String,
    },
    #[cfg(test)]
    Pattern(bool),
}

fn capturer(kind: Kind) -> Option<DesktopCapturer> {
    let mut options = DesktopCapturerOptions::new(kind);
    options.set_include_cursor(true);
    #[cfg(target_os = "macos")]
    options.set_sck_system_picker(kind == Kind::Generic);
    DesktopCapturer::new(options)
}

pub(super) fn choices() -> Vec<(String, Input)> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if cfg!(target_os = "macos") || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return vec![("Choose a window or display…".into(), Input::Picker)];
    }
    let mut result = vec![];
    for kind in [Kind::Window, Kind::Screen] {
        if let Some(cap) = capturer(kind) {
            for (i, source) in cap.get_source_list().into_iter().enumerate() {
                let title = source.title();
                let label = if kind == Kind::Screen {
                    format!("Entire display {} · {title}", i + 1)
                } else if title.trim().is_empty() {
                    continue;
                } else {
                    format!("Window · {title}")
                };
                result.push((
                    label,
                    Input::Selected {
                        kind,
                        id: source.id(),
                        title,
                    },
                ));
            }
        }
    }
    result
}

pub(super) fn start(input: Input) -> mpsc::Receiver<Frame> {
    let (tx, rx) = mpsc::channel(1);
    let _ = thread::Builder::new()
        .name("kachd-capture".into())
        .spawn(move || match input {
            Input::Camera => camera(tx),
            #[cfg(test)]
            Input::Pattern(screen) => super::tests::pattern(tx, screen),
            source => desktop(source, tx),
        });
    rx
}

fn camera(tx: Output) {
    let (permission, result) = std::sync::mpsc::channel();
    nokhwa::nokhwa_initialize(move |ok| {
        let _ = permission.send(ok);
    });
    while !tx.is_closed() {
        match result.recv_timeout(Duration::from_millis(100)) {
            Ok(true) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            _ => return,
        }
    }
    if tx.is_closed() {
        return;
    }
    let Some(mut cam) = [
        RequestedFormatType::HighestResolution(Resolution::new(1280, 720)),
        RequestedFormatType::None,
    ]
    .into_iter()
    .find_map(|request| {
        Camera::new(
            CameraIndex::Index(0),
            RequestedFormat::new::<RgbAFormat>(request),
        )
        .ok()
    }) else {
        return;
    };
    if cam.open_stream().is_err() {
        return;
    }
    while !tx.is_closed() {
        let Ok(raw) = cam.frame() else { break };
        let Ok(slot) = tx.try_reserve() else { continue };
        // Use the existing image decoder rather than linking a second copy of
        // libjpeg alongside WebRTC (duplicate native symbols on desktop).
        let pixels = if raw.source_frame_format() == FrameFormat::MJPEG {
            image::load_from_memory_with_format(raw.buffer(), image::ImageFormat::Jpeg)
                .ok()
                .map(|image| image.into_rgba8())
        } else {
            raw.decode_image::<RgbAFormat>().ok()
        };
        let Some(rgba) = pixels else {
            break;
        };
        let Some(frame) = convert(&rgba, rgba.width(), rgba.height(), rgba.width() * 4, false)
        else {
            break;
        };
        slot.send(frame);
    }
    let _ = cam.stop_stream();
}

fn desktop(input: Input, output: Output) {
    let (mut cap, selection) = match input {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Input::Picker => {
            let Some(cap) = capturer(Kind::Generic) else {
                return;
            };
            (cap, None)
        }
        Input::Selected { kind, id, title } => {
            let Some(cap) = capturer(kind) else { return };
            let Some(source) = cap
                .get_source_list()
                .into_iter()
                .find(|s| s.id() == id && s.title() == title)
            else {
                return;
            };
            (cap, Some(source))
        }
        _ => return,
    };
    let (failed, done) = std::sync::mpsc::channel();
    let tx = output.clone();
    cap.start_capture(selection, move |result| match result {
        Ok(raw) => {
            let Ok(slot) = tx.try_reserve() else { return };
            if let Some(frame) = convert(
                raw.data(),
                raw.width() as u32,
                raw.height() as u32,
                raw.stride(),
                true,
            ) {
                slot.send(frame);
            } else {
                let _ = failed.send(());
            }
        }
        Err(CaptureError::Temporary) => (),
        Err(CaptureError::Permanent) => {
            let _ = failed.send(());
        }
    });
    while !output.is_closed() && done.try_recv().is_err() {
        cap.capture_frame();
        thread::sleep(Duration::from_millis(66));
    }
}

// libyuv names packed formats by register order: BGRA bytes are ARGB, RGBA are ABGR.
pub(super) fn convert(bytes: &[u8], w: u32, h: u32, stride: u32, screen: bool) -> Option<Frame> {
    if !(2..=8192).contains(&w)
        || !(2..=8192).contains(&h)
        || stride < w * 4
        || bytes.len() < stride.checked_mul(h)? as usize
    {
        return None;
    }
    let mut buf = I420Buffer::new(w, h);
    let (sy, su, sv) = buf.strides();
    let (y, u, v) = buf.data_mut();
    let convert = if screen {
        yuv_helper::argb_to_i420
    } else {
        yuv_helper::abgr_to_i420
    };
    convert(bytes, stride, y, sy, u, su, v, sv, w as i32, h as i32);
    let limit = if screen { 1920 } else { 1280 };
    if w.max(h) > limit {
        let size = |n: u32| ((n * limit / w.max(h)) & !1).max(2) as i32;
        buf = buf.scale(size(w), size(h));
    }
    Some(VideoFrame::new(VideoRotation::VideoRotation0, buf))
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
#[ignore = "requires an isolated Xvfb display with a KachdCaptureFixture window"]
async fn isolated_x11_window() {
    use livekit::webrtc::video_frame::VideoBuffer;
    assert_eq!(std::env::var("KACHD_MEDIA_XVFB").as_deref(), Ok("1"));
    let (_, source) = choices().into_iter().find(|(_, source)| {
        matches!(source, Input::Selected {kind: Kind::Window, title, ..} if title == "KachdCaptureFixture")
    }).expect("missing isolated fixture window");
    let mut frames = start(source);
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(5), frames.recv())
            .await
            .expect("capture timed out")
            .expect("capture stopped");
        let (w, h) = (frame.buffer.width(), frame.buffer.height());
        assert!(
            (320..=400).contains(&w) && (180..=260).contains(&h),
            "expected a window, got {w}x{h}"
        );
        let (y, _, _) = frame.buffer.data();
        assert!(
            y.iter().any(|v| *v < 60) && y.iter().any(|v| *v > 190),
            "blank frame"
        );
        println!("PASS selected X11 window {w}x{h} with contrasting content");
    }
}
