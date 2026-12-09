//! Pure formatting helpers (sizes, times, day grouping, initials).

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, TimeZone, Utc};

/// `1536` -> `"1.5 KB"`. Binary units, one decimal place above bytes.
pub fn human_size(bytes: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes.max(0) as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", value as i64, UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Wall-clock time in `tz`, e.g. `3:07 PM`.
pub fn clock_in<Tz: TimeZone>(ts: DateTime<Utc>, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    ts.with_timezone(tz).format("%-I:%M %p").to_string()
}

/// Message time in the person's own timezone, e.g. `3:07 PM`.
pub fn clock(ts: DateTime<Utc>) -> String {
    clock_in(ts, &Local)
}

/// The calendar day `ts` falls on in `tz` (messages group by the reader's day, not UTC's).
pub fn date_in<Tz: TimeZone>(ts: DateTime<Utc>, tz: &Tz) -> NaiveDate {
    ts.with_timezone(tz).date_naive()
}

/// Compact relative time for list rows.
pub fn relative(ts: DateTime<Utc>, now: DateTime<Utc>) -> String {
    relative_in(ts, now, &Local)
}

pub fn relative_in<Tz: TimeZone>(ts: DateTime<Utc>, now: DateTime<Utc>, tz: &Tz) -> String {
    let delta = now - ts;
    let date = date_in(ts, tz);
    let today = date_in(now, tz);
    if delta < Duration::minutes(1) {
        "now".into()
    } else if delta < Duration::hours(1) {
        format!("{}m", delta.num_minutes())
    } else if date == today {
        format!("{}h", delta.num_hours())
    } else if Some(date) == today.pred_opt() {
        "Yesterday".into()
    } else if today.signed_duration_since(date) < Duration::days(7) {
        date.format("%a").to_string()
    } else {
        day_label(date, today)
    }
}

/// Compact, locale-independent counters shared by member and download rows.
pub fn compact(n: i64) -> String {
    let magnitude = n.unsigned_abs();
    let (scale, suffix) = if magnitude >= 1_000_000_000 {
        (1_000_000_000.0, "b")
    } else if magnitude >= 1_000_000 {
        (1_000_000.0, "m")
    } else if magnitude >= 1_000 {
        (1_000.0, "k")
    } else {
        return n.to_string();
    };
    let value = format!("{:.1}", n as f64 / scale);
    format!("{}{suffix}", value.trim_end_matches(".0"))
}

pub fn local_date(ts: DateTime<Utc>) -> NaiveDate {
    date_in(ts, &Local)
}

/// Day pill used to group notifications and message feeds: `Today`, `Yesterday`, then
/// `MMM d` (with the year once it isn't this year).
pub fn day_label(date: NaiveDate, today: NaiveDate) -> String {
    if date == today {
        "Today".into()
    } else if Some(date) == today.pred_opt() {
        "Yesterday".into()
    } else if date.year() == today.year() {
        date.format("%b %-d").to_string()
    } else {
        date.format("%b %-d, %Y").to_string()
    }
}

/// Up to two initials for avatar pills.
pub fn initials(name: &str) -> String {
    let mut out = String::new();
    for word in name.split_whitespace().take(2) {
        if let Some(c) = word.chars().find(|c| c.is_alphanumeric()) {
            out.extend(c.to_uppercase());
        }
    }
    if out.is_empty() {
        out.push('?');
    }
    out
}

/// `"1 member"` / `"3 members"`.
pub fn count_noun(n: i64, singular: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{} {singular}s", compact(n))
    }
}

/// Unread counts are capped so the pill never grows unbounded.
pub fn badge_count(n: i64) -> String {
    if n > 99 {
        "99+".into()
    } else {
        n.to_string()
    }
}

/// Free-form status strings from the server to a clean label.
pub fn status_label(status: &str) -> &'static str {
    match status {
        "online" => "Online",
        "idle" => "Idle",
        "dnd" => "Do not disturb",
        _ => "Offline",
    }
}

pub fn is_active_status(status: &str) -> bool {
    matches!(status, "online" | "active")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sizes_are_human() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(human_size(-4), "0 B");
    }

    #[test]
    fn relative_time_buckets() {
        let now = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        assert_eq!(relative(now - Duration::seconds(5), now), "now");
        assert_eq!(relative(now - Duration::minutes(7), now), "7m");
        assert_eq!(relative(now - Duration::hours(3), now), "3h");
        assert_eq!(relative_in(now - Duration::days(2), now, &Utc), "Fri");
    }

    #[test]
    fn canonical_relative_dates_and_compact_counts() {
        let now = Utc.with_ymd_and_hms(2026, 3, 9, 12, 0, 0).unwrap();
        for (timestamp, expected) in [
            (now, "now"),
            (now - Duration::minutes(12), "12m"),
            (now - Duration::hours(3), "3h"),
            (now - Duration::days(1), "Yesterday"),
            (now - Duration::days(5), "Wed"),
            (Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap(), "Mar 1"),
            (Utc.with_ymd_and_hms(2025, 3, 4, 12, 0, 0).unwrap(), "Mar 4, 2025"),
        ] {
            assert_eq!(relative_in(timestamp, now, &Utc), expected);
        }
        assert_eq!(compact(1_400), "1.4k");
        assert_eq!(compact(12_000), "12k");
        assert_eq!(compact(1_400_000), "1.4m");
    }

    #[test]
    fn day_labels() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        assert_eq!(day_label(today, today), "Today");
        assert_eq!(day_label(today.pred_opt().unwrap(), today), "Yesterday");
        assert_eq!(day_label(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(), today), "Dec 1");
        assert_eq!(day_label(NaiveDate::from_ymd_opt(2025, 3, 9).unwrap(), today), "Mar 9, 2025");
    }

    #[test]
    fn times_use_the_readers_timezone_and_a_12_hour_clock() {
        use chrono::FixedOffset;
        let utc = Utc.with_ymd_and_hms(2026, 12, 7, 2, 7, 0).unwrap();
        let new_york = FixedOffset::west_opt(5 * 3600).unwrap();
        let tokyo = FixedOffset::east_opt(9 * 3600).unwrap();
        assert_eq!(clock_in(utc, &new_york), "9:07 PM");
        assert_eq!(clock_in(utc, &tokyo), "11:07 AM");
        assert_eq!(clock_in(Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap(), &Utc), "12:00 PM");
        assert_eq!(clock_in(Utc.with_ymd_and_hms(2026, 12, 7, 0, 5, 0).unwrap(), &Utc), "12:05 AM");
        // The same instant is on different calendar days for different readers.
        assert_eq!(date_in(utc, &new_york), NaiveDate::from_ymd_opt(2026, 12, 6).unwrap());
        assert_eq!(date_in(utc, &tokyo), NaiveDate::from_ymd_opt(2026, 12, 7).unwrap());
        // And the day pill follows the reader's "today".
        let today = date_in(utc, &new_york);
        assert_eq!(day_label(date_in(utc, &new_york), today), "Today");
        assert_eq!(day_label(date_in(utc - Duration::days(1), &new_york), today), "Yesterday");
    }

    #[test]
    fn initials_and_counts() {
        assert_eq!(initials("Ada Lovelace"), "AL");
        assert_eq!(initials("  zed "), "Z");
        assert_eq!(initials(""), "?");
        assert_eq!(count_noun(1, "member"), "1 member");
        assert_eq!(count_noun(4, "member"), "4 members");
        assert_eq!(badge_count(120), "99+");
        assert_eq!(badge_count(7), "7");
    }
}
