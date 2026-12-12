//! Per-conversation desktop transfer. Never place a phrase in an Action, Msg,
//! clipboard, settings, log, or shared task queue. Dismissal drops the result.
use std::{path::Path, sync::Arc, time::Duration};

use eframe::egui::{self, Context};
use kachd_client::mls::{HistoryImport, MAX_HISTORY_BYTES};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::Runtime,
    sync::oneshot,
    task::JoinHandle,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    mls::{ClientMlsCrypto, MlsError},
    theme, widgets,
};

enum Step {
    Choose,
    Devices {
        own: String,
        other: String,
        confirm: bool,
    },
    Approved,
    Unlock {
        file: Vec<u8>,
        words: Zeroizing<String>,
    },
    Exported {
        count: usize,
        words: Zeroizing<String>,
    },
    Restored(HistoryImport),
    Failed(String),
}

struct Job {
    result: oneshot::Receiver<Step>,
    handle: JoinHandle<()>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(crate) struct Dialog {
    pub conversation: Uuid,
    title: String,
    step: Step,
    job: Option<Job>,
}

async fn read_file(path: &Path) -> Result<Vec<u8>, MlsError> {
    let error = || MlsError("Select a Kachd history file up to 16 MiB.".into());
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|_| error())?;
    if !meta.is_file() || meta.len() > MAX_HISTORY_BYTES as u64 {
        return Err(error());
    }
    let file = tokio::fs::File::open(path).await.map_err(|_| error())?;
    let mut data = Vec::new();
    file.take(MAX_HISTORY_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .await
        .map_err(|_| error())?;
    if data.len() > MAX_HISTORY_BYTES || data.is_empty() {
        return Err(error());
    }
    Ok(data)
}

async fn write_file(path: &Path, data: &[u8]) -> Result<(), MlsError> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path).await.map_err(|_| {
        MlsError(
            "Choose a new filename in a writable folder. Existing files are never replaced.".into(),
        )
    })?;
    if file.write_all(data).await.is_err() || file.sync_all().await.is_err() {
        drop(file);
        let _ = tokio::fs::remove_file(path).await;
        return Err(MlsError("Could not finish saving the file.".into()));
    }
    Ok(())
}

fn picker() -> rfd::AsyncFileDialog {
    rfd::AsyncFileDialog::new().add_filter("Kachd encrypted history", &["kachd-history"])
}

impl Dialog {
    pub fn new(conversation: Uuid, title: String) -> Self {
        Self {
            conversation,
            title,
            step: Step::Choose,
            job: None,
        }
    }

    fn run(
        &mut self,
        rt: &Runtime,
        ctx: &Context,
        work: impl std::future::Future<Output = Result<Step, MlsError>> + Send + 'static,
    ) {
        let (tx, result) = oneshot::channel();
        let ctx = ctx.clone();
        let handle = rt.spawn(async move {
            let _ = tx.send(work.await.unwrap_or_else(|e| Step::Failed(e.0)));
            ctx.request_repaint();
        });
        self.job = Some(Job { result, handle });
    }

    pub fn show(
        &mut self,
        ctx: &Context,
        rt: &Runtime,
        engine: Option<&Arc<ClientMlsCrypto>>,
        sync: &mut bool,
    ) -> bool {
        if let Some(job) = &mut self.job {
            match job.result.try_recv() {
                Ok(next) => {
                    *sync |= matches!(next, Step::Restored(_) | Step::Approved);
                    self.step = next;
                    self.job = None;
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100))
                }
                Err(_) => {
                    self.step = Step::Failed("Transfer interrupted. Try again.".into());
                    self.job = None;
                }
            }
        }
        let id = self.conversation;
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "history_transfer", "Transfer history", 456.0, |ui| {
            ui.label(theme::subheading(&self.title));
            ui.add_space(8.0);
            if self.job.is_some() {
                widgets::loading(ui, "Working…");
                return;
            }
            match &mut self.step {
                Step::Choose => {
                    ui.label(theme::muted("Move readable text from this conversation to another device. Sign in to the same account on both devices and keep both enrolled until you finish."));
                    ui.add_space(6.0);
                    ui.label(theme::muted("This does not enable future messages or move device keys. The file and 24 words together can reveal your history. Keep them separate."));
                    ui.add_space(14.0);
                    ui.horizontal_wrapped(|ui| {
                        if widgets::primary_button(ui, "Save encrypted file").clicked() {
                            if let Some(engine) = engine.cloned() {
                                self.run(rt, ctx, async move {
                                    let Some(file) = picker()
                                        .set_file_name("conversation.kachd-history")
                                        .save_file()
                                        .await
                                    else {
                                        return Ok(Step::Choose);
                                    };
                                    let export = engine.export_history(id).await?;
                                    write_file(file.path(), &export.file).await?;
                                    Ok(Step::Exported {
                                        count: export.count,
                                        words: export.words,
                                    })
                                });
                            }
                        }
                        if widgets::secondary_button(ui, "Restore from file").clicked() {
                            self.run(rt, ctx, async move {
                                let Some(file) = picker().pick_file().await else {
                                    return Ok(Step::Choose);
                                };
                                Ok(Step::Unlock {
                                    file: read_file(file.path()).await?,
                                    words: Zeroizing::default(),
                                })
                            });
                        }
                    });
                    ui.add_space(12.0);
                    widgets::separator(ui);
                    ui.label(theme::subheading("Future messages"));
                    if widgets::secondary_button(ui, "Conversation devices").clicked() {
                        if let Some(engine) = engine.cloned() {
                            self.run(rt, ctx, async move {
                                Ok(Step::Devices {
                                    own: engine.device_code().await?,
                                    other: String::new(),
                                    confirm: false,
                                })
                            });
                        }
                    }
                }
                Step::Devices {
                    own,
                    other,
                    confirm,
                } => {
                    if *confirm {
                        ui.label(theme::muted("Allow this device to read and send future messages here? Check the full code against your new device. Earlier messages won’t be shared."));
                        ui.add(
                            egui::Label::new(egui::RichText::new(other.as_str()).monospace())
                                .wrap(),
                        );
                        ui.add_space(10.0);
                        if widgets::secondary_button(ui, "Go back").clicked() {
                            *confirm = false;
                        }
                        if widgets::primary_button(ui, "Approve device").clicked() {
                            if let Some(engine) = engine.cloned() {
                                let code = other.trim().to_owned();
                                self.run(rt, ctx, async move {
                                    engine.approve_device(id, code).await?;
                                    Ok(Step::Approved)
                                });
                            }
                        }
                    } else {
                        ui.label(theme::muted("On the new device, copy this code to a device that already reads this conversation."));
                        ui.add(
                            egui::Label::new(egui::RichText::new(own.as_str()).monospace()).wrap(),
                        );
                        if widgets::secondary_button(ui, "Copy this device’s code").clicked() {
                            ctx.copy_text(own.clone());
                        }
                        ui.add_space(12.0);
                        ui.label(theme::muted(
                            "Only approve a code copied directly from your own device.",
                        ));
                        ui.add(
                            egui::TextEdit::singleline(other)
                                .char_limit(128)
                                .hint_text("Other device’s code")
                                .desired_width(f32::INFINITY),
                        );
                        let can_review = !other.trim().is_empty() && other.trim() != own.as_str();
                        if ui
                            .add_enabled_ui(can_review, |ui| {
                                widgets::primary_button(ui, "Review device")
                            })
                            .inner
                            .clicked()
                        {
                            *confirm = true;
                        }
                    }
                }
                Step::Approved => {
                    ui.label(theme::muted("Device approved for future messages. Open this conversation on your other device to finish joining."));
                    done = widgets::primary_button(ui, "Done").clicked();
                }
                Step::Unlock { words, .. } => {
                    ui.label(theme::muted("Enter the 24 words shown on your other desktop. Only use a file and words you created yourself."));
                    ui.add_space(8.0);
                    let field = egui::TextEdit::singleline(&mut **words)
                        .password(true)
                        .char_limit(512)
                        .desired_width(f32::INFINITY)
                        .show(ui);
                    let mut state = field.state;
                    state.clear_undoer();
                    state.store(ctx, field.response.id);
                    let count = words.split_whitespace().count();
                    ui.label(theme::faint(format!("{count} of 24 words")));
                    if ui
                        .add_enabled_ui(count == 24, |ui| {
                            widgets::primary_button(ui, "Restore history")
                        })
                        .inner
                        .clicked()
                    {
                        if let (Some(engine), Step::Unlock { words, file }) = (
                            engine.cloned(),
                            std::mem::replace(&mut self.step, Step::Choose),
                        ) {
                            self.run(rt, ctx, async move {
                                Ok(Step::Restored(
                                    engine.import_history(id, &file, &words).await?,
                                ))
                            });
                        }
                    }
                }
                Step::Exported { count, words } => {
                    ui.label(theme::muted(format!("Saved {count} text messages. On your other device, open this chat and choose Restore from file in the history transfer menu.")));
                    ui.add_space(10.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(words.as_str()).monospace().size(16.0),
                        )
                        .wrap()
                        .selectable(false),
                    );
                    ui.add_space(10.0);
                    ui.label(theme::muted("These words unlock this file only. They won’t be shown again. Keep them off chat and email."));
                    done = widgets::primary_button(ui, "I’ve saved the words").clicked();
                }
                Step::Restored(result) => {
                    ui.label(theme::muted(format!("Restored {} messages. Skipped {} already readable or unavailable messages.", result.inserted, result.skipped)));
                    ui.label(theme::muted("Your device keys have not changed. Delete the file and words once you verify the history."));
                    done = widgets::primary_button(ui, "Done").clicked();
                }
                Step::Failed(reason) => {
                    ui.label(theme::muted(reason.as_str()));
                    if widgets::secondary_button(ui, "Try again").clicked() {
                        self.step = Step::Choose;
                    }
                }
            }
        });
        done || dismissed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_io_rejects_overwrite_empty_and_oversize() {
        let path = std::env::temp_dir().join(format!("{}.kachd-history", Uuid::new_v4()));
        write_file(&path, b"fixture").await.unwrap();
        assert!(write_file(&path, b"unexpected").await.is_err());
        assert_eq!(read_file(&path).await.unwrap(), b"fixture");
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        for length in [0, MAX_HISTORY_BYTES as u64 + 1] {
            f.set_len(length).unwrap();
            assert!(read_file(&path).await.is_err());
        }
        drop(f);
        std::fs::remove_file(path).unwrap();
    }
}
