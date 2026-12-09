//! OpenMLS device registration, with optional identity-provider verification steps.

use eframe::egui::{self, Margin, RichText, Ui};

use crate::{
    actions::Action,
    state::{AppState, MlsSetup},
    theme,
    views::Cx,
    widgets,
};

pub const SETUP_LABEL: &str = "Set Up This Device";

/// Text fields of the dialog. Cleared whenever the wizard restarts or finishes.
#[derive(Default)]
pub struct SetupForm {
    code: String,
    answers: Vec<String>,
}

/// The one-tap entry point, used wherever a person hits the "not set up" wall.
pub fn setup_button(ui: &mut Ui, cx: &mut Cx) -> bool {
    let clicked = ui
        .add(
            egui::Button::new(RichText::new(SETUP_LABEL).color(theme::ON_PRIMARY).size(12.0))
                .wrap()
                .fill(theme::PRIMARY)
                .corner_radius(theme::radius(theme::R_CONTROL)),
        )
        .clicked();
    if clicked {
        cx.act(Action::MlsBeginSetup);
    }
    clicked
}

/// Zero-based positions to show as one-based word numbers: `[2, 7, 9]` -> `"3, 8 and 10"`.
pub fn word_numbers(positions: &[usize]) -> String {
    let nums: Vec<String> = positions.iter().map(|p| (p + 1).to_string()).collect();
    match nums.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

pub fn is_code(input: &str) -> bool {
    let t = input.trim();
    t.len() == 8 && t.bytes().all(|b| b.is_ascii_digit())
}

pub fn show(ctx: &egui::Context, state: &AppState, form: &mut SetupForm, actions: &mut Vec<Action>) {
    if state.mls_setup == MlsSetup::Closed {
        return;
    }
    let mut close = false;
    let dismissed = widgets::dialog(ctx, "mls_setup", "Set up private messaging", 460.0, |ui| match &state.mls_setup {
        MlsSetup::Closed => {}
        MlsSetup::Working(label) => {
            widgets::loading(ui, label);
        }
        MlsSetup::Code { realm_id, realm_origin, error } => {
            ui.add(
                egui::Label::new(theme::muted(
                    "We emailed an 8-digit code to your account. Enter it to set up private messaging on this device.",
                ))
                .wrap(),
            );
            if !realm_origin.is_empty() {
                ui.label(theme::faint(format!("Server: {}", realm_origin.trim_start_matches("https://").trim_start_matches("http://"))));
            }
            ui.add_space(6.0);
            if let Some(e) = error {
                widgets::error_banner(ui, e, None);
                ui.add_space(4.0);
            }
            let resp = widgets::field(ui, "Code", |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut form.code)
                        .font(theme::tabular_font(18.0))
                        .hint_text("00000000")
                        .char_limit(8)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(12, 10)),
                )
            });
            let ready = is_code(&form.code);
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(6.0);
            if (widgets::primary_wide(ui, "Continue", ready).clicked() || enter) && ready {
                actions.push(Action::MlsVerifyCode { realm_id: realm_id.clone(), code: form.code.trim().to_string() });
                form.code.clear();
            }
        }
        MlsSetup::Phrase { phrase, positions, error } => {
            form.answers.resize(positions.len(), String::new());
            ui.add(
                egui::Label::new(theme::muted(
                    "Write these words down and keep them somewhere safe. They're the only way to recover your private messages if you lose every device.",
                ))
                .wrap(),
            );
            ui.add_space(6.0);
            widgets::monolith_card(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    for (i, word) in phrase.split_whitespace().enumerate() {
                        ui.label(RichText::new(format!("{:>2}", i + 1)).font(theme::tabular_font(12.0)).color(theme::TEXT_FAINT));
                        ui.label(RichText::new(word).font(theme::tabular_font(14.0)).color(theme::TEXT));
                        ui.add_space(6.0);
                    }
                });
            });
            ui.add_space(8.0);
            ui.label(theme::muted(format!("To confirm, type words {}.", word_numbers(positions))));
            if let Some(e) = error {
                widgets::error_banner(ui, e, None);
            }
            for (answer, pos) in form.answers.iter_mut().zip(positions) {
                widgets::field(ui, &format!("Word {}", pos + 1), |ui| widgets::text_input(ui, answer, "word"));
            }
            let ready = form.answers.iter().all(|a| !a.trim().is_empty());
            ui.add_space(6.0);
            if widgets::primary_wide(ui, "Finish Setup", ready).clicked() && ready {
                actions.push(Action::MlsFinishSetup { answers: form.answers.iter().map(|a| a.trim().to_lowercase()).collect() });
                form.answers.clear();
            }
        }
        MlsSetup::Done => {
            ui.label(theme::subheading("Private messaging is ready on this device"));
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(theme::muted(
                    "Conversations labelled \"Private conversation\" are end-to-end encrypted with OpenMLS. Community channels stay on your server and are not.",
                ))
                .wrap(),
            );
            ui.add_space(10.0);
            if widgets::primary_wide(ui, "Done", true).clicked() {
                close = true;
            }
        }
        MlsSetup::Failed(msg) => {
            widgets::error_banner(ui, msg, None);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::primary_button(ui, "Try Again").clicked() {
                    actions.push(Action::MlsBeginSetup);
                }
                if widgets::secondary_button(ui, "Close").clicked() {
                    close = true;
                }
            });
        }
    });
    // A running step can't be cancelled; its result reopens the right screen.
    let working = matches!(state.mls_setup, MlsSetup::Working(_));
    if close || (dismissed && !working) {
        form.code.clear();
        form.answers.clear();
        actions.push(Action::MlsCloseSetup);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_numbers_are_one_based_and_readable() {
        assert_eq!(word_numbers(&[2, 7, 9]), "3, 8 and 10");
        assert_eq!(word_numbers(&[0]), "1");
        assert_eq!(word_numbers(&[]), "");
    }

    #[test]
    fn codes_are_exactly_eight_digits() {
        assert!(is_code("12345678"));
        assert!(is_code(" 12345678 "));
        assert!(!is_code("1234567"));
        assert!(!is_code("1234567a"));
        assert!(!is_code("123456789"));
    }
}
