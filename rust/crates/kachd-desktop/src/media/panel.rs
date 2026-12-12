use super::*;
use crate::{theme, widgets};
use eframe::egui::{self, vec2, TextureHandle};

pub(crate) struct Panel {
    session: Session,
    title: String,
    expanded: bool,
    textures: HashMap<String, (std::sync::Arc<egui::ColorImage>, TextureHandle)>,
    focus: Option<String>,
    pub channel: Option<Uuid>,
}
impl Panel {
    pub fn new(rt: &tokio::runtime::Handle, ctx: Context, be: Backend, request: Request) -> Self {
        let title = request.name().to_string();
        let channel = if let Request::Join { channel, .. } = request {
            Some(channel)
        } else {
            None
        };
        let session = Session::start(rt, ctx, be, request, Devices::default());
        Self {
            session,
            title,
            expanded: true,
            textures: HashMap::new(),
            focus: None,
            channel,
        }
    }
    pub fn signal(&self, call: DmCallInfo) {
        self.send(Command::Call(call));
    }
    pub async fn shutdown(mut self) {
        self.session.stop();
        let _ = (&mut self.session.job).await;
    }
    fn send(&self, cmd: Command) {
        let _ = self.session.commands.send(cmd);
    }
    pub fn show(&mut self, ctx: &Context) -> Option<Option<&'static str>> {
        let state = self.session.state.borrow().clone();
        if state.phase == Phase::Ended || self.session.job.is_finished() {
            return Some(state.error);
        }
        let live = state.phase == Phase::Live;
        let publish = live && state.can_publish;
        egui::TopBottomPanel::top("media_controls")
            .frame(egui::Frame::new().fill(theme::SURFACE_2).inner_margin(10))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let status = match state.phase {
                        Phase::Connecting => "Connecting…",
                        Phase::Ringing => "Ringing…",
                        Phase::Reconnecting => "Reconnecting…",
                        Phase::Live if !state.can_publish => "Listening",
                        Phase::Live => "Connected",
                        _ => "Leaving…",
                    };
                    if ui
                        .button(if self.expanded {
                            "Hide call"
                        } else {
                            "Show call"
                        })
                        .clicked()
                    {
                        self.expanded = !self.expanded;
                    }
                    if live {
                        let (dot, _) = ui.allocate_exact_size(vec2(10., 16.), egui::Sense::hover());
                        widgets::status_dot(
                            ui.painter(),
                            dot.center(),
                            3.5,
                            "online",
                            theme::SURFACE_2,
                        );
                    }
                    ui.label(theme::row_title(status))
                        .on_hover_text(&self.title);
                    if let Some(start) = state.since {
                        let t = start.elapsed().as_secs();
                        ui.label(theme::tabular(format!("{:02}:{:02}", t / 60, t % 60)));
                    }
                    if state.since.is_some() {
                        if ui
                            .add_enabled(
                                state.mic || (publish && !state.deaf),
                                egui::Button::new(if state.mic { "Mute" } else { "Unmute" }),
                            )
                            .clicked()
                        {
                            self.send(Command::Mic(!state.mic));
                        }
                        if ui
                            .button(if state.deaf { "Undeafen" } else { "Deafen" })
                            .clicked()
                        {
                            self.send(Command::Deafen(!state.deaf));
                        }
                        let cam = if state.tiles.contains_key("camera") {
                            "Camera off"
                        } else if state.camera {
                            "Cancel camera"
                        } else {
                            "Camera on"
                        };
                        if ui
                            .add_enabled(publish || state.camera, egui::Button::new(cam))
                            .clicked()
                        {
                            self.send(Command::Camera(!state.camera));
                        }
                        if state.screen {
                            if widgets::danger_button(
                                ui,
                                if state.tiles.contains_key("screen") {
                                    "Stop sharing"
                                } else {
                                    "Cancel share"
                                },
                            )
                            .clicked()
                            {
                                self.send(Command::Share(None));
                            }
                        } else if ui
                            .add_enabled(publish, egui::Button::new("Share screen"))
                            .clicked()
                        {
                            self.send(Command::Choices);
                        }
                    }
                    if widgets::danger_button(
                        ui,
                        if self.channel.is_some() {
                            "Leave"
                        } else {
                            "End call"
                        },
                    )
                    .clicked()
                    {
                        self.session.stop();
                    }
                });
                if let Some(error) = state.error {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(theme::muted(error));
                        if ui.button("Dismiss").clicked() {
                            self.send(Command::Dismiss);
                        }
                    });
                }
            });
        if let Some(choices) = &state.choices {
            egui::Window::new("Share a window or display")
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .constrain_to(ctx.available_rect())
                .default_width(400.)
                .show(ctx, |ui| {
                    ui.label(theme::muted(
                        "Everyone in the room can see the selected source. System audio stays off.",
                    ));
                    if choices.is_empty() {
                        ui.label("No shareable sources found. Check screen capture permissions.");
                    }
                    egui::ScrollArea::vertical()
                        .max_height(270.)
                        .show(ui, |ui| {
                            for (label, input) in choices {
                                if ui.button(label).clicked() {
                                    self.send(Command::Share(Some(input.clone())));
                                }
                            }
                        });
                    if ui.button("Cancel").clicked() {
                        self.send(Command::Dismiss);
                    }
                });
        }
        self.textures.retain(|key, _| state.tiles.contains_key(key));
        if self
            .focus
            .as_ref()
            .is_some_and(|key| !state.tiles.contains_key(key))
        {
            self.focus = None;
        }
        if self.expanded {
            let mut open = true;
            egui::Window::new("Call")
                .id(egui::Id::new("live_media"))
                .open(&mut open)
                .collapsible(false)
                .constrain_to(ctx.available_rect())
                .default_size(vec2(660., 360.))
                .default_pos(ctx.available_rect().center() - vec2(350., 208.))
                .min_width(300.)
                .show(ctx, |ui| {
                    ui.add(egui::Label::new(theme::subheading(&self.title)).truncate());
                    let participants = if state.people.is_empty() {
                        "Waiting for others…".into()
                    } else {
                        state.people.join(", ")
                    };
                    ui.add(egui::Label::new(theme::muted(participants)).truncate());
                    if state.tiles.is_empty() {
                        ui.label(theme::faint(
                            "Calls use this server’s LiveKit room, not private message encryption.",
                        ));
                    } else {
                        self.gallery(ui, &state);
                    }
                });
            self.expanded = open;
        }
        None
    }
    fn gallery(&mut self, ui: &mut egui::Ui, state: &State) {
        let mut tiles: Vec<_> = state.tiles.iter().collect();
        tiles.sort_by_key(|(key, t)| (!t.screen, matches!(key.as_str(), "camera" | "screen")));
        if let Some(focus) = &self.focus {
            tiles.retain(|(k, _)| *k == focus);
        }
        let columns = if tiles.len() > 1 && ui.available_width() > 490. {
            2
        } else {
            1
        };
        let width = (ui.available_width() - 10.) / columns as f32;
        let height = ui.available_height().max(180.);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for row in tiles.chunks(columns) {
                    ui.horizontal_top(|ui| {
                        for &(key, tile) in row {
                            ui.allocate_ui_with_layout(
                                vec2(width, 0.),
                                egui::Layout::top_down(egui::Align::Center),
                                |ui| {
                                    let label = format!(
                                        "{} · {}",
                                        tile.label,
                                        if tile.screen { "Screen" } else { "Camera" }
                                    );
                                    ui.add(egui::Label::new(theme::row_title(label)).truncate());
                                    let Some(image) = tile.image.borrow().clone() else {
                                        ui.spinner();
                                        return;
                                    };
                                    let (last, texture) =
                                        self.textures.entry(key.clone()).or_insert_with(|| {
                                            (
                                                image.clone(),
                                                ui.ctx().load_texture(
                                                    key,
                                                    image.clone(),
                                                    egui::TextureOptions::LINEAR,
                                                ),
                                            )
                                        });
                                    if !std::sync::Arc::ptr_eq(last, &image) {
                                        texture.set(image.clone(), egui::TextureOptions::LINEAR);
                                        *last = image;
                                    }
                                    let size = texture.size_vec2();
                                    let scale = (width / size.x).min((height - 35.) / size.y);
                                    if ui
                                        .add(
                                            egui::Image::new((texture.id(), size * scale))
                                                .sense(egui::Sense::click()),
                                        )
                                        .on_hover_text("Click to focus or return to gallery")
                                        .clicked()
                                    {
                                        self.focus = if self.focus.is_none() {
                                            Some(key.clone())
                                        } else {
                                            None
                                        };
                                    }
                                },
                            );
                        }
                    });
                }
            });
    }
}
