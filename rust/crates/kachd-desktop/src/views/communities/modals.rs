//! Dialogs for the communities screen. All dialogs are 16 px radius via `widgets::dialog`.

use eframe::egui::{self, Context, RichText, Ui};
use kachd_protocol::{
    community::{CreateChannelRequest, CreateCommunityRequest, CreateInviteRequest, CreateRoleRequest, UpdateRoleRequest},
    messaging::CreatePollRequest,
};

use super::{CommunitiesView, Modal, PERMISSION_NAMES};
use crate::{actions::Action, backend::ModAction, state::Load, theme, views::Cx, widgets};

pub const VISIBILITIES: [(&str, &str); 3] = [("public", "Public"), ("private", "Private"), ("invite_only", "Invite only")];
pub const CHANNEL_KINDS: [(&str, &str); 7] = [
    ("text", "Text"),
    ("announcement", "Announcement"),
    ("file", "File"),
    ("voice", "Voice"),
    ("stage", "Stage"),
    ("forum", "Forum"),
    ("media", "Media"),
];
pub const INVITE_USES: [(Option<i32>, &str); 4] = [(None, "No limit"), (Some(1), "1 use"), (Some(10), "10 uses"), (Some(100), "100 uses")];
pub const INVITE_EXPIRY: [(Option<i64>, &str); 4] =
    [(Some(1800), "30 minutes"), (Some(86_400), "1 day"), (Some(604_800), "7 days"), (None, "Never")];
pub const TIMEOUTS: [(i64, &str); 5] = [(60, "1 minute"), (600, "10 minutes"), (3600, "1 hour"), (86_400, "1 day"), (604_800, "7 days")];
pub const POLL_EXPIRY: [(Option<i64>, &str); 4] =
    [(None, "No end"), (Some(3600), "1 hour"), (Some(86_400), "1 day"), (Some(604_800), "7 days")];

pub struct Forms {
    pub c_name: String,
    pub c_desc: String,
    pub c_topic: String,
    pub c_vis: usize,
    pub ch_name: String,
    pub ch_kind: usize,
    pub ch_category: String,
    pub ch_topic: String,
    pub invite_code: String,
    pub invite_uses: usize,
    pub invite_expiry: usize,
    pub poll_q: String,
    pub poll_opts: Vec<String>,
    pub poll_multi: bool,
    pub poll_expiry: usize,
    pub mod_reason: String,
    pub mod_duration: usize,
    pub role_name: String,
    pub role_perms: u64,
}

impl Default for Forms {
    fn default() -> Self {
        Self {
            c_name: String::new(),
            c_desc: String::new(),
            c_topic: String::new(),
            c_vis: 0,
            ch_name: String::new(),
            ch_kind: 0,
            ch_category: String::new(),
            ch_topic: String::new(),
            invite_code: String::new(),
            invite_uses: 0,
            invite_expiry: 1,
            poll_q: String::new(),
            poll_opts: vec![String::new(), String::new()],
            poll_multi: false,
            poll_expiry: 0,
            mod_reason: String::new(),
            mod_duration: 2,
            role_name: String::new(),
            role_perms: 0,
        }
    }
}

impl Forms {
    pub fn invite_reset(&mut self) {
        self.invite_uses = 0;
        self.invite_expiry = 1;
    }

    pub fn poll_reset(&mut self) {
        self.poll_q.clear();
        self.poll_opts = vec![String::new(), String::new()];
        self.poll_multi = false;
        self.poll_expiry = 0;
    }
}

/// Turns an arbitrary name into a URL slug.
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Channel names are lowercase, dash-separated.
pub fn channel_slug(name: &str) -> String {
    slugify(name)
}

fn choice_row<T: Copy + PartialEq>(ui: &mut Ui, options: &[(T, &str)], selected: &mut usize) {
    ui.horizontal_wrapped(|ui| {
        for (i, (_, label)) in options.iter().enumerate() {
            if widgets::chip(ui, label, *selected == i).clicked() {
                *selected = i;
            }
        }
    });
}

impl CommunitiesView {
    pub(super) fn show_modal(&mut self, ctx: &Context, cx: &mut Cx) {
        let close = match self.modal.clone() {
            Modal::None => return,
            Modal::CreateCommunity => self.create_community(ctx, cx),
            Modal::EditCommunity => self.edit_community(ctx, cx),
            Modal::EditChannel => self.edit_channel(ctx, cx),
            Modal::CreateChannel => self.create_channel(ctx, cx),
            Modal::JoinInvite => self.join_invite(ctx, cx),
            Modal::CreateInvite => self.create_invite(ctx, cx),
            Modal::CreatePoll => self.create_poll(ctx, cx),
            Modal::LeaveCommunity => self.leave_community(ctx, cx),
            Modal::Moderate { member, name, action } => self.moderate(ctx, cx, member, &name, action),
            Modal::EditRole { role } => self.edit_role(ctx, cx, role),
        };
        if close {
            self.modal = Modal::None;
        }
    }

    fn edit_community(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(community) = self.community(cx.state).cloned() else {
            return true;
        };
        let mut done = false;
        let close = widgets::dialog(ctx, "edit_community", "Edit Community", 440.0, |ui| {
            widgets::field(ui, "Name", |ui| widgets::text_input(ui, &mut self.f.c_name, "Community name"));
            widgets::field(ui, "Description", |ui| widgets::text_input(ui, &mut self.f.c_desc, ""));
            widgets::field(ui, "Topic", |ui| widgets::text_input(ui, &mut self.f.c_topic, ""));
            choice_row(ui, &VISIBILITIES, &mut self.f.c_vis);
            ui.horizontal(|ui| {
                if widgets::secondary_button(ui, "Cancel").clicked() {
                    done = true;
                }
                if widgets::primary_button(ui, "Save Changes").clicked() && !self.f.c_name.trim().is_empty() {
                    cx.act(Action::UpdateCommunity {
                        id: community.id,
                        req: kachd_protocol::community::UpdateCommunityRequest {
                            name: Some(self.f.c_name.trim().into()),
                            description: Some(self.f.c_desc.trim().into()),
                            topic: Some(self.f.c_topic.trim().into()),
                            visibility: Some(VISIBILITIES[self.f.c_vis].0.into()),
                            icon_url: None,
                            banner_url: None,
                        },
                    });
                    done = true;
                }
            });
        });
        close || done
    }
    fn edit_channel(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(channel) = self.channel(cx.state).cloned() else {
            return true;
        };
        let mut done = false;
        let close = widgets::dialog(ctx, "edit_channel", "Edit Channel", 440.0, |ui| {
            widgets::field(ui, "Name", |ui| widgets::text_input(ui, &mut self.f.ch_name, "channel-name"));
            widgets::field(ui, "Topic", |ui| widgets::text_input(ui, &mut self.f.ch_topic, ""));
            widgets::field(ui, "Category", |ui| widgets::text_input(ui, &mut self.f.ch_category, ""));
            ui.horizontal(|ui| {
                if widgets::secondary_button(ui, "Cancel").clicked() {
                    done = true;
                }
                if widgets::primary_button(ui, "Save Changes").clicked() && !self.f.ch_name.trim().is_empty() {
                    cx.act(Action::UpdateChannel {
                        community: channel.community_id,
                        id: channel.id,
                        req: kachd_protocol::community::UpdateChannelRequest {
                            name: Some(channel_slug(&self.f.ch_name)),
                            category_name: Some(self.f.ch_category.trim().into()),
                            topic: Some(self.f.ch_topic.trim().into()),
                            position: None,
                            nsfw: None,
                            slowmode_seconds: None,
                        },
                    });
                    done = true;
                }
            });
        });
        close || done
    }

    fn create_community(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "create_community", "Create Community", 460.0, |ui| {
            widgets::field(ui, "Name", |ui| widgets::text_input(ui, &mut self.f.c_name, "Weekend Climbers"));
            widgets::field(ui, "Description (optional)", |ui| {
                widgets::multiline_input(ui, &mut self.f.c_desc, "What is this community about?", 3)
            });
            widgets::field(ui, "Topic (optional)", |ui| widgets::text_input(ui, &mut self.f.c_topic, "Gaming, Music, Technology…"));
            ui.label(theme::muted("Who can join").size(12.5));
            choice_row(ui, &VISIBILITIES, &mut self.f.c_vis);
            ui.add_space(4.0);
            ui.label(theme::faint("Messages in communities are stored on your server. They are not end-to-end encrypted."));
            ui.add_space(8.0);
            if widgets::primary_wide(ui, "Create Community", !self.f.c_name.trim().is_empty()).clicked() {
                let name = self.f.c_name.trim().to_string();
                cx.act(Action::CreateCommunity(CreateCommunityRequest {
                    slug: Some(slugify(&name)).filter(|s| !s.is_empty()),
                    name,
                    description: Some(self.f.c_desc.trim().to_string()).filter(|d| !d.is_empty()),
                    visibility: Some(VISIBILITIES[self.f.c_vis].0.to_string()),
                    topic: Some(self.f.c_topic.trim().to_string()).filter(|t| !t.is_empty()),
                }));
                self.f.c_name.clear();
                self.f.c_desc.clear();
                self.f.c_topic.clear();
                done = true;
            }
        });
        dismissed || done
    }

    fn create_channel(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(community) = self.selected_community else {
            return true;
        };
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "create_channel", "Create Channel", 460.0, |ui| {
            widgets::field(ui, "Name", |ui| widgets::text_input(ui, &mut self.f.ch_name, "general"));
            ui.label(theme::muted("Type").size(12.5));
            ui.horizontal_wrapped(|ui| {
                for (i, (_, label)) in CHANNEL_KINDS.iter().enumerate() {
                    if widgets::chip(ui, label, self.f.ch_kind == i).clicked() {
                        self.f.ch_kind = i;
                    }
                }
            });
            widgets::field(ui, "Category (optional)", |ui| widgets::text_input(ui, &mut self.f.ch_category, "Text channels"));
            widgets::field(ui, "Topic (optional)", |ui| widgets::text_input(ui, &mut self.f.ch_topic, "What belongs here?"));
            ui.add_space(8.0);
            let name = channel_slug(&self.f.ch_name);
            if widgets::primary_wide(ui, "Create Channel", !name.is_empty()).clicked() {
                cx.act(Action::CreateChannel {
                    community,
                    req: CreateChannelRequest {
                        name,
                        kind: Some(CHANNEL_KINDS[self.f.ch_kind].0.to_string()),
                        category_name: Some(self.f.ch_category.trim().to_string()).filter(|c| !c.is_empty()),
                        topic: Some(self.f.ch_topic.trim().to_string()).filter(|t| !t.is_empty()),
                        nsfw: None,
                        slowmode_seconds: None,
                    },
                });
                self.f.ch_name.clear();
                self.f.ch_category.clear();
                self.f.ch_topic.clear();
                done = true;
            }
        });
        dismissed || done
    }

    fn join_invite(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let state = cx.state;
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "join_invite", "Join by Invite", 440.0, |ui| {
            ui.label(theme::muted("Paste an invite code or link."));
            let resp = widgets::text_input(ui, &mut self.f.invite_code, "abcd1234");
            let code = extract_invite_code(&self.f.invite_code);
            ui.horizontal(|ui| {
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (widgets::secondary_button(ui, "Preview").clicked() || enter) && !code.is_empty() {
                    cx.act(Action::PreviewInvite(code.clone()));
                }
            });
            match &state.invite_preview {
                Load::Idle => {}
                Load::Loading => widgets::loading(ui, "Looking up invite"),
                Load::Failed(m) => {
                    widgets::error_banner(ui, m, None);
                }
                Load::Ready(i) => {
                    widgets::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            widgets::avatar_on(ui, &i.community_name, 40.0, None, theme::CARD);
                            ui.vertical(|ui| {
                                ui.label(theme::subheading(&i.community_name));
                                ui.label(theme::faint(crate::format::count_noun(i.member_count, "member")));
                            });
                        });
                        if let Some(d) = &i.community_description {
                            ui.label(theme::muted(d));
                        }
                    });
                    if widgets::primary_wide(ui, "Join Community", true).clicked() {
                        cx.act(Action::RedeemInvite(i.code.clone()));
                        self.f.invite_code.clear();
                        done = true;
                    }
                }
            }
        });
        dismissed || done
    }

    fn create_invite(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(community) = self.selected_community else {
            return true;
        };
        let state = cx.state;
        widgets::dialog(ctx, "create_invite", "Invite People", 440.0, |ui| {
            ui.label(theme::muted("Uses").size(12.5));
            choice_row(ui, &INVITE_USES, &mut self.f.invite_uses);
            ui.label(theme::muted("Expires").size(12.5));
            choice_row(ui, &INVITE_EXPIRY, &mut self.f.invite_expiry);
            ui.add_space(6.0);
            if widgets::primary_wide(ui, "Create Invite", true).clicked() {
                cx.act(Action::CreateInvite {
                    community,
                    req: CreateInviteRequest {
                        max_uses: INVITE_USES[self.f.invite_uses].0,
                        expires_in_seconds: INVITE_EXPIRY[self.f.invite_expiry].0,
                    },
                });
            }
            if let Some(inv) = state.last_invite.as_ref().filter(|i| i.community_id == community) {
                ui.add_space(8.0);
                widgets::card(ui, |ui| {
                    ui.label(theme::section_label("Invite code"));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&inv.code).font(theme::tabular_font(18.0)).color(theme::ACCENT));
                        if widgets::secondary_button(ui, "Copy").clicked() {
                            cx.act(Action::CopyText(inv.code.clone()));
                        }
                    });
                });
            }
        })
    }

    fn create_poll(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(channel) = self.selected_channel else {
            return true;
        };
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "create_poll", "Create Poll", 460.0, |ui| {
            widgets::field(ui, "Question", |ui| widgets::text_input(ui, &mut self.f.poll_q, "Where should we meet?"));
            ui.label(theme::muted("Options").size(12.5));
            let mut remove = None;
            let count = self.f.poll_opts.len();
            for (i, opt) in self.f.poll_opts.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(opt)
                            .hint_text(format!("Option {}", i + 1))
                            .desired_width(ui.available_width() - 40.0)
                            .margin(egui::Margin::symmetric(12, 10)),
                    );
                    if count > 2 && widgets::icon_button(ui, crate::icons::Icon::Close, "Remove option").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                self.f.poll_opts.remove(i);
            }
            if self.f.poll_opts.len() < 10 && widgets::ghost_button(ui, "Add Option").clicked() {
                self.f.poll_opts.push(String::new());
            }
            ui.horizontal(|ui| {
                widgets::toggle_switch(ui, &mut self.f.poll_multi);
                ui.label("Allow choosing more than one");
            });
            ui.label(theme::muted("Ends").size(12.5));
            choice_row(ui, &POLL_EXPIRY, &mut self.f.poll_expiry);
            let options: Vec<String> = self.f.poll_opts.iter().map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).collect();
            ui.add_space(8.0);
            if widgets::primary_wide(ui, "Post Poll", !self.f.poll_q.trim().is_empty() && options.len() >= 2).clicked() {
                cx.act(Action::CreatePoll {
                    channel,
                    req: CreatePollRequest {
                        question: self.f.poll_q.trim().to_string(),
                        options,
                        allow_multiple: Some(self.f.poll_multi),
                        expires_in_seconds: POLL_EXPIRY[self.f.poll_expiry].0,
                    },
                });
                done = true;
            }
        });
        dismissed || done
    }

    fn leave_community(&mut self, ctx: &Context, cx: &mut Cx) -> bool {
        let Some(community) = self.selected_community else {
            return true;
        };
        let name = self.community(cx.state).map(|c| c.name.clone()).unwrap_or_default();
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "leave_community", &format!("Leave {name}?"), 420.0, |ui| {
            ui.label(theme::muted(
                "You'll stop seeing this community's channels and messages. You can rejoin if it's public or someone sends you an invite.",
            ));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::danger_button(ui, "Leave Community").clicked() {
                    cx.act(Action::LeaveCommunity(community));
                    done = true;
                }
                if widgets::secondary_button(ui, "Stay").clicked() {
                    done = true;
                }
            });
        });
        if done {
            // Only clear selection when the user confirmed (not on "Stay"): the action was queued.
            if cx.actions.iter().any(|a| matches!(a, Action::LeaveCommunity(_))) {
                self.selected_community = None;
                self.selected_channel = None;
            }
        }
        dismissed || done
    }

    fn moderate(&mut self, ctx: &Context, cx: &mut Cx, member: uuid::Uuid, name: &str, action: ModAction) -> bool {
        let Some(community) = self.selected_community else {
            return true;
        };
        let (title, verb, consequence) = match action {
            ModAction::Kick => (
                "Remove from Community".to_string(),
                "Remove from Community",
                "They'll be removed from the community and can rejoin with an invite.",
            ),
            ModAction::Ban => (format!("Ban {name}?"), "Ban member", "They'll be removed and can't rejoin until you unban them."),
            ModAction::Timeout => (format!("Time out {name}?"), "Time out", "They won't be able to post or react until the timeout ends."),
            ModAction::Unban => (format!("Unban {name}?"), "Unban", "They'll be able to rejoin."),
        };
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "moderate", &title, 440.0, |ui| {
            ui.label(theme::muted(consequence));
            if action == ModAction::Timeout {
                ui.label(theme::muted("Duration").size(12.5));
                choice_row(ui, &TIMEOUTS, &mut self.f.mod_duration);
            }
            widgets::field(ui, "Reason (recorded in the audit log)", |ui| widgets::text_input(ui, &mut self.f.mod_reason, "Optional"));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::danger_button(ui, verb).clicked() {
                    cx.act(Action::Moderate {
                        community,
                        member,
                        action,
                        reason: Some(self.f.mod_reason.trim().to_string()).filter(|r| !r.is_empty()),
                        duration_seconds: (action == ModAction::Timeout).then(|| TIMEOUTS[self.f.mod_duration].0),
                    });
                    self.f.mod_reason.clear();
                    done = true;
                }
                if widgets::secondary_button(ui, "Cancel").clicked() {
                    done = true;
                }
            });
        });
        dismissed || done
    }

    fn edit_role(&mut self, ctx: &Context, cx: &mut Cx, role: Option<uuid::Uuid>) -> bool {
        let Some(community) = self.selected_community else {
            return true;
        };
        let mut done = false;
        let dismissed = widgets::dialog(ctx, "edit_role", if role.is_some() { "Edit Role" } else { "New Role" }, 460.0, |ui| {
            widgets::field(ui, "Name", |ui| widgets::text_input(ui, &mut self.f.role_name, "Moderator"));
            ui.add_space(4.0);
            ui.label(theme::section_label("Permissions"));
            egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                for (bit, label) in PERMISSION_NAMES {
                    let mut on = self.f.role_perms & bit != 0;
                    ui.horizontal(|ui| {
                        if widgets::toggle_switch(ui, &mut on) {
                            self.f.role_perms = if on { self.f.role_perms | bit } else { self.f.role_perms & !bit };
                        }
                        ui.label(label);
                    });
                }
            });
            ui.add_space(8.0);
            if widgets::primary_wide(ui, "Save Role", !self.f.role_name.trim().is_empty()).clicked() {
                let name = self.f.role_name.trim().to_string();
                match role {
                    Some(role) => cx.act(Action::UpdateRole {
                        community,
                        role,
                        req: UpdateRoleRequest { name: Some(name), color: None, permissions: Some(self.f.role_perms), position: None },
                    }),
                    None => cx.act(Action::CreateRole {
                        community,
                        req: CreateRoleRequest { name, color: None, permissions: self.f.role_perms, position: None },
                    }),
                }
                done = true;
            }
        });
        dismissed || done
    }
}

/// Accepts a bare code or a pasted invite link and returns just the code.
pub fn extract_invite_code(input: &str) -> String {
    let t = input.trim().trim_end_matches('/');
    t.rsplit(['/', '=']).next().unwrap_or("").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Weekend Climbers!"), "weekend-climbers");
        assert_eq!(slugify("  --Hello   World-- "), "hello-world");
        assert_eq!(slugify("***"), "");
        assert_eq!(channel_slug("General Chat"), "general-chat");
    }

    #[test]
    fn invite_codes_come_from_links_or_bare_codes() {
        assert_eq!(extract_invite_code("abcd1234"), "abcd1234");
        assert_eq!(extract_invite_code("https://chat.example.com/invite/abcd1234/"), "abcd1234");
        assert_eq!(extract_invite_code("https://x.example/join?code=zz9"), "zz9");
        assert_eq!(extract_invite_code("   "), "");
    }

    #[test]
    fn option_tables_are_consistent() {
        assert_eq!(VISIBILITIES.len(), 3);
        assert_eq!(CHANNEL_KINDS.map(|k| k.0), ["text", "announcement", "file", "voice", "stage", "forum", "media"]);
        assert!(TIMEOUTS.windows(2).all(|w| w[0].0 < w[1].0));
    }
}
