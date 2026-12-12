use super::{
    capture::{self, Input},
    Task,
};
use eframe::egui::{ColorImage, Context};
use futures_util::StreamExt;
use livekit::{
    prelude::*,
    webrtc::{
        video_frame::{BoxVideoFrame, VideoBuffer, VideoFormatType, VideoRotation},
        video_source::{native::NativeVideoSource, RtcVideoSource, VideoResolution},
        video_stream::native::NativeVideoStream,
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

#[derive(Clone)]
pub(super) struct Tile {
    pub label: String,
    pub screen: bool,
    pub image: watch::Receiver<Option<Arc<ColorImage>>>,
}

pub(super) fn subscribe(
    ctx: Context,
    label: String,
    screen: bool,
    mut frames: NativeVideoStream,
) -> (Tile, Task) {
    let (tx, image) = watch::channel(None);
    let task = Task(tokio::spawn(async move {
        while let Some(frame) = frames.next().await {
            if let Some(pixels) = render(frame) {
                if tx.send(Some(Arc::new(pixels))).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
        }
    }));
    (
        Tile {
            label,
            screen,
            image,
        },
        task,
    )
}

fn render(frame: BoxVideoFrame) -> Option<ColorImage> {
    let mut buffer = frame.buffer.to_i420();
    let (w, h) = (buffer.width(), buffer.height());
    if w == 0 || h == 0 {
        return None;
    }
    if w.max(h) > 1920 {
        let fit = |n: u32| (n as u64 * 1920 / w.max(h) as u64).max(1) as i32;
        buffer = buffer.scale(fit(w), fit(h));
    }
    let (w, h) = (buffer.width(), buffer.height());
    let mut rgba = vec![0; (w * h * 4) as usize];
    buffer
        .as_ref()
        .to_argb(VideoFormatType::ABGR, &mut rgba, w * 4, w as i32, h as i32);
    if frame.rotation == VideoRotation::VideoRotation0 {
        return Some(ColorImage::from_rgba_unmultiplied(
            [w as usize, h as usize],
            &rgba,
        ));
    }
    let raw = image::RgbaImage::from_raw(w, h, rgba)?;
    let rotated = match frame.rotation {
        VideoRotation::VideoRotation90 => image::imageops::rotate90(&raw),
        VideoRotation::VideoRotation270 => image::imageops::rotate270(&raw),
        _ => image::imageops::rotate180(&raw),
    };
    Some(ColorImage::from_rgba_unmultiplied(
        [rotated.width() as usize, rotated.height() as usize],
        &rotated,
    ))
}

pub(super) struct Video {
    rx: mpsc::Receiver<capture::Frame>,
    last: Instant,
    active: Option<(NativeVideoSource, LocalVideoTrack, Task)>,
}
impl Video {
    pub fn start(input: Input) -> Self {
        Self {
            rx: capture::start(input),
            last: Instant::now(),
            active: None,
        }
    }
    pub fn published(&self) -> bool {
        self.active.is_some()
    }
    // Capture must yield a real frame before publishing. A dismissed picker, denied
    // permission or stopped device must not leave a black or frozen track behind.
    pub async fn pump(
        &mut self,
        room: &Room,
        screen: bool,
        ctx: &Context,
    ) -> Result<Option<Tile>, ()> {
        let frame = match self.rx.try_recv() {
            Ok(f) => f,
            Err(mpsc::error::TryRecvError::Empty)
                if self.last.elapsed()
                    < Duration::from_secs(if self.published() { 8 } else { 60 }) =>
            {
                return Ok(None)
            }
            _ => return Err(()),
        };
        self.last = Instant::now();
        if let Some((source, _, _)) = &self.active {
            source.capture_frame(&frame);
            return Ok(None);
        }
        let resolution = VideoResolution {
            width: frame.buffer.width(),
            height: frame.buffer.height(),
        };
        let source = NativeVideoSource::new(resolution, screen);
        let track = LocalVideoTrack::create_video_track(
            if screen { "Screen" } else { "Camera" },
            RtcVideoSource::Native(source.clone()),
        );
        let opts = TrackPublishOptions {
            source: if screen {
                TrackSource::Screenshare
            } else {
                TrackSource::Camera
            },
            simulcast: false,
            ..Default::default()
        };
        let (tile, task) = subscribe(
            ctx.clone(),
            "You".into(),
            screen,
            NativeVideoStream::new(track.rtc_track()),
        );
        room.local_participant()
            .publish_track(LocalTrack::Video(track.clone()), opts)
            .await
            .map_err(|_| ())?;
        source.capture_frame(&frame);
        self.active = Some((source, track, task));
        Ok(Some(tile))
    }
    pub async fn stop(mut self, room: &Room) {
        self.rx.close();
        if let Some((_, track, _)) = self.active.take() {
            track.disable();
            let _ = room.local_participant().unpublish_track(&track.sid()).await;
        }
    }
}
impl Drop for Video {
    fn drop(&mut self) {
        self.rx.close();
        if let Some((_, track, _)) = &self.active {
            track.disable();
        }
    }
}
