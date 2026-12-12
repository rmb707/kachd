//! Honest DM encryption policy.
//!
//! Private OpenMLS conversations use end-to-end encryption. [`crate::mls::ClientMlsCrypto`] (backed by
//! `kachd-client`) is the real engine; [`NoEngine`] is the fallback when the encrypted
//! store can't be opened, and the cheap test double. Either way this module guarantees the
//! desktop never sends plaintext into an MLS conversation and never pretends to read one
//! it can't. `DmCrypto` is the seam between the two.

use kachd_protocol::dm::{DmConversationSummary, DmMessageItem};

pub const MODE_MLS: &str = "openmls-v1";
pub const MODE_LEGACY: &str = "legacy-archive";
pub const MODE_PENDING: &str = "pending-setup";

/// Label for conversation rows/headers. Only MLS conversations are "Private".
pub const PRIVATE_LABEL: &str = "Private conversation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsDeviceStatus {
    /// No OpenMLS engine is available (its encrypted store couldn't be opened).
    EngineUnavailable,
    NotEnrolled,
    Ready { device_id: String },
}

pub enum DmBody {
    Text(String),
    Locked,
}

pub trait DmCrypto: Send + Sync {
    fn status(&self) -> MlsDeviceStatus;
    fn can_send_private(&self) -> bool;
    /// Enrollment and historical readability do not imply current MLS membership.
    fn missing_membership(&self, _conversation: uuid::Uuid) -> bool { false }
    /// Decrypts an MLS envelope. `None` when this device cannot open it.
    fn open(&self, message: &DmMessageItem) -> Option<String>;
}

/// Fallback / test double: no OpenMLS engine.
pub struct NoEngine;

impl DmCrypto for NoEngine {
    fn status(&self) -> MlsDeviceStatus {
        MlsDeviceStatus::EngineUnavailable
    }
    fn can_send_private(&self) -> bool {
        false
    }
    fn open(&self, _message: &DmMessageItem) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Composer {
    Enabled,
    /// Sends plaintext the server can read; the UI must say so.
    EnabledNotPrivate,
    Disabled(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmPolicy {
    /// `Some(PRIVATE_LABEL)` only for MLS conversations.
    pub badge: Option<&'static str>,
    pub composer: Composer,
    pub notice: Option<&'static str>,
    /// The only thing standing between the person and sending is enrolling this device.
    pub needs_setup: bool,
}

pub fn policy(conv: &DmConversationSummary, engine: &dyn DmCrypto) -> DmPolicy {
    match conv.encryption_mode.as_str() {
        MODE_MLS if engine.can_send_private() && engine.missing_membership(conv.id) => DmPolicy {
            badge: Some(PRIVATE_LABEL),
            composer: Composer::Disabled("This device has not joined the private conversation."),
            notice: Some("History only. Open Transfer history → Conversation devices, then approve this device from one already in this chat."),
            needs_setup: false,
        },
        MODE_MLS if engine.can_send_private() => {
            DmPolicy { badge: Some(PRIVATE_LABEL), composer: Composer::Enabled, notice: None, needs_setup: false }
        }
        MODE_MLS if engine.status() == MlsDeviceStatus::NotEnrolled => DmPolicy {
            badge: Some(PRIVATE_LABEL),
            composer: Composer::Disabled("Set up this device to reply."),
            notice: Some("Set up this device to read and send private messages."),
            needs_setup: true,
        },
        MODE_MLS => DmPolicy {
            badge: Some(PRIVATE_LABEL),
            composer: Composer::Disabled("Private messaging is unavailable on this device."),
            notice: Some("Private messages can't be opened or sent from this device right now. Use the web or mobile app for this conversation."),
            needs_setup: false,
        },
        MODE_LEGACY => DmPolicy {
            badge: None,
            composer: Composer::Disabled("This archived conversation is read-only."),
            notice: Some("Archived conversation. It is read-only."),
            needs_setup: false,
        },
        MODE_PENDING => DmPolicy {
            badge: None,
            composer: Composer::EnabledNotPrivate,
            notice: Some("Private setup isn't finished for this conversation. Messages are stored on the server until it is."),
            needs_setup: false,
        },
        _ => DmPolicy {
            badge: None,
            composer: Composer::Disabled("Messaging is unavailable for this conversation."),
            notice: None,
            needs_setup: false,
        },
    }
}

/// What to render for a message body.
pub fn display_body(msg: &DmMessageItem, engine: &dyn DmCrypto) -> DmBody {
    if msg.deleted_at.is_some() {
        return DmBody::Text("Message deleted".into());
    }
    if !msg.content.is_empty() {
        return DmBody::Text(msg.content.clone());
    }
    if msg.ciphertext_b64.is_some() {
        return engine.open(msg).map(DmBody::Text).unwrap_or(DmBody::Locked);
    }
    DmBody::Text(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn conv(mode: &str) -> DmConversationSummary {
        DmConversationSummary {
            id: Uuid::new_v4(),
            kind: "direct".into(),
            name: None,
            owner_id: None,
            participants: vec![],
            mls_group_id: None,
            encryption_mode: mode.into(),
            unread_count: 0,
            last_message_preview: None,
            last_message_at: None,
            created_at: Utc::now(),
        }
    }

    fn msg(content: &str, cipher: Option<&str>) -> DmMessageItem {
        DmMessageItem {
            id: Uuid::new_v4(),
            conversation_id: Uuid::new_v4(),
            sender_id: Uuid::new_v4(),
            sender_username: "a".into(),
            sender_display_name: "A".into(),
            sender_avatar_url: None,
            content: content.into(),
            ciphertext_b64: cipher.map(String::from),
            encryption_mode: MODE_MLS.into(),
            epoch: None,
            seq: None,
            reply_to_id: None,
            edited_at: None,
            deleted_at: None,
            attachments: vec![],
            reactions: vec![],
            created_at: Utc::now(),
        }
    }

    #[test]
    fn only_mls_conversations_are_labelled_private() {
        let engine = NoEngine;
        assert_eq!(policy(&conv(MODE_MLS), &engine).badge, Some("Private conversation"));
        assert_eq!(policy(&conv(MODE_PENDING), &engine).badge, None);
        assert_eq!(policy(&conv(MODE_LEGACY), &engine).badge, None);
        assert_eq!(policy(&conv("something-else"), &engine).badge, None);
    }

    #[test]
    fn never_sends_plaintext_into_an_mls_conversation() {
        let p = policy(&conv(MODE_MLS), &NoEngine);
        assert!(matches!(p.composer, Composer::Disabled(_)));
        assert!(matches!(policy(&conv(MODE_PENDING), &NoEngine).composer, Composer::EnabledNotPrivate));
        assert!(matches!(policy(&conv(MODE_LEGACY), &NoEngine).composer, Composer::Disabled(_)));
    }

    #[test]
    fn engine_enables_private_composer() {
        struct Ready;
        impl DmCrypto for Ready {
            fn status(&self) -> MlsDeviceStatus { MlsDeviceStatus::Ready { device_id: "d".into() } }
            fn can_send_private(&self) -> bool { true }
            fn open(&self, _: &DmMessageItem) -> Option<String> { Some("decrypted".into()) }
        }
        assert_eq!(policy(&conv(MODE_MLS), &Ready).composer, Composer::Enabled);
        assert!(matches!(display_body(&msg("", Some("AAAA")), &Ready), DmBody::Text(t) if t == "decrypted"));
    }

    /// A device that isn't enrolled (yet) vs. one that is, without touching the network.
    struct Device(MlsDeviceStatus);
    impl DmCrypto for Device {
        fn status(&self) -> MlsDeviceStatus { self.0.clone() }
        fn can_send_private(&self) -> bool { matches!(self.0, MlsDeviceStatus::Ready { .. }) }
        fn open(&self, _: &DmMessageItem) -> Option<String> { None }
    }

    #[test]
    fn unenrolled_devices_never_get_a_composer_for_private_conversations() {
        let p = policy(&conv(MODE_MLS), &Device(MlsDeviceStatus::NotEnrolled));
        assert!(matches!(p.composer, Composer::Disabled(_)), "no plaintext path into openmls-v1");
        assert!(p.needs_setup);
        assert_eq!(p.badge, Some(PRIVATE_LABEL));
        assert!(!policy(&conv(MODE_MLS), &NoEngine).needs_setup, "no engine means nothing to set up");
    }

    #[test]
    fn enrolling_flips_the_private_composer_on() {
        let ready = Device(MlsDeviceStatus::Ready { device_id: "d".into() });
        let p = policy(&conv(MODE_MLS), &ready);
        assert_eq!(p.composer, Composer::Enabled);
        assert!(!p.needs_setup);
        // Non-MLS conversations are unaffected by enrollment.
        assert!(matches!(policy(&conv(MODE_LEGACY), &ready).composer, Composer::Disabled(_)));
        assert_eq!(policy(&conv(MODE_PENDING), &ready).badge, None);
    }

    #[test]
    fn ciphertext_stays_locked_without_an_engine() {
        assert!(matches!(display_body(&msg("", Some("AAAA")), &NoEngine), DmBody::Locked));
        assert!(matches!(display_body(&msg("hello", None), &NoEngine), DmBody::Text(t) if t == "hello"));
    }
}
