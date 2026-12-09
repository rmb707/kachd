//! Emoji are allowed ONLY in message content and reactions, never in UI chrome.
//! This is the single file where pictographs live; `theme.rs` tests scan every other
//! source file and fail if one appears.

/// Quick-reaction palette offered on each message.
pub const QUICK_REACTIONS: [&str; 6] = ["👍", "❤️", "😂", "🎉", "👀", "🙏"];
