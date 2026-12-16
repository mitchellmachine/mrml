//! Read-only display of validated Codex-bucket metadata on a direct Plan reply.
use std::time::Instant;

pub(super) const NAMES: [[&str; 3]; 2] = [
    [
        "x-codex-primary-used-percent",
        "x-codex-primary-window-minutes",
        "x-codex-primary-reset-at",
    ],
    [
        "x-codex-secondary-used-percent",
        "x-codex-secondary-window-minutes",
        "x-codex-secondary-reset-at",
    ],
];

#[derive(Debug, PartialEq)]
struct Window {
    used: f64,
    reset: u64,
}

pub(super) type Capture<'a> = Option<(u64, &'a mut Option<Receipt>)>;

struct Snapshot {
    received: u64,
    short: Option<Window>,
    weekly: Option<Window>,
}

pub(super) struct Receipt {
    snapshot: Snapshot,
    expires: u64,
}

impl Receipt {
    pub(super) fn read(
        expires: u64,
        received: u64,
        mut exact: impl FnMut(&str) -> Option<String>,
    ) -> Option<Self> {
        let mut snapshot = Snapshot {
            received,
            short: None,
            weekly: None,
        };
        let mut duplicate = [false; 2];
        for [percent, minutes, reset] in NAMES {
            let Some((duration, window)) =
                window(exact(percent), exact(minutes), exact(reset), received)
            else {
                continue;
            };
            let (bucket, idx) = match duration {
                300 => (&mut snapshot.short, 0),
                10080 => (&mut snapshot.weekly, 1),
                _ => continue,
            };
            duplicate[idx] |= bucket.replace(window).is_some();
        }
        if duplicate[0] {
            snapshot.short = None;
        }
        if duplicate[1] {
            snapshot.weekly = None;
        }
        if snapshot.short.is_none() && snapshot.weekly.is_none() {
            return None;
        }
        Some(Self { snapshot, expires })
    }

    fn label(&self, now: u64) -> Option<String> {
        let age = now.checked_sub(self.snapshot.received)?;
        if now >= self.expires {
            return None;
        }
        let mut parts = Vec::new();
        for (label, window) in [("5h", &self.snapshot.short), ("7d", &self.snapshot.weekly)] {
            if let Some(window) = window.as_ref().filter(|window| now < window.reset) {
                parts.push(format!("{label} {}% used", window.used));
            }
        }
        if parts.is_empty() {
            return None;
        }
        let freshness = if age >= 300 {
            "stale /usage".into()
        } else {
            format!("{age}s ago")
        };
        Some(format!("Codex {} ({freshness})", parts.join(" / ")))
    }
}

fn window(
    percent: Option<String>,
    minutes: Option<String>,
    reset: Option<String>,
    now: u64,
) -> Option<(u64, Window)> {
    let percent = percent?;
    let used: f64 = percent.parse().ok()?;
    if percent.len() > 16
        || !percent.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || !(0.0..=100.0).contains(&used)
    {
        return None;
    }
    let duration = decimal(minutes?)?;
    let reset = decimal(reset?)?;
    if reset <= now || reset.checked_sub(now)? > duration.checked_mul(60)? {
        return None;
    }
    Some((duration, Window { used, reset }))
}

#[cfg(any(not(windows), test))]
pub(super) fn unique<'a>(mut values: impl Iterator<Item = &'a str>) -> Option<String> {
    let value = values.next()?;
    (value.len() <= 16 && values.next().is_none()).then(|| value.to_owned())
}

fn decimal(raw: String) -> Option<u64> {
    if raw.len() > 16 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

#[derive(Default)]
pub(super) struct Display {
    latest: Option<Instant>,
    receipt: Option<Receipt>,
}

impl Display {
    pub(super) fn begin(&mut self, started: Instant) {
        self.latest = Some(started);
        self.receipt = None;
    }

    pub(super) fn finish(&mut self, started: Instant, receipt: Option<Receipt>) {
        if self.latest == Some(started) {
            self.receipt = receipt;
        }
    }

    pub(super) fn label(&self, plan: bool, now: u64) -> String {
        match plan {
            false => "API usage: /usage".into(),
            true => self
                .receipt
                .as_ref()
                .and_then(|r| r.label(now))
                .unwrap_or_else(|| "Weekly limits: /usage".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1800000000;

    fn fixture(primary: [&str; 3], secondary: [&str; 3]) -> Option<Receipt> {
        let headers = NAMES
            .into_iter()
            .flatten()
            .zip(primary.into_iter().chain(secondary));
        Receipt::read(NOW + 900, NOW, |name| {
            unique(
                headers
                    .clone()
                    .filter_map(|(key, value)| (key == name).then_some(value)),
            )
        })
    }

    #[test]
    fn labels_only_recognized_windows_and_ages_locally() {
        let receipt = fixture(
            ["12.5", "10080", "1800001800"],
            ["100", "300", "1800000010"],
        )
        .unwrap();
        assert_eq!(
            receipt.label(NOW).unwrap(),
            "Codex 5h 100% used / 7d 12.5% used (0s ago)"
        );
        assert!(receipt.label(NOW + 1).unwrap().ends_with("(1s ago)"));
        assert!(!receipt.label(NOW + 10).unwrap().contains("5h"));
        assert!(
            receipt
                .label(NOW + 300)
                .unwrap()
                .ends_with("(stale /usage)")
        );
        assert!(receipt.label(NOW + 900).is_none());
        assert!(receipt.label(NOW - 1).is_none());
    }

    #[test]
    fn rejects_ambiguous_or_invalid_metadata() {
        for invalid in ["NaN", "101", "-1", "12, 12", "1e1", "", "00000000000000000"] {
            assert!(fixture([invalid, "300", "1800000100"], ["", "", ""]).is_none());
        }
        for window in ["10", "300, 300", "18446744073709551616"] {
            assert!(fixture(["10", window, "1800000100"], ["", "", ""]).is_none());
        }
        for reset in ["1800020000", "1800000000", "1799999999", "1800000100000"] {
            assert!(fixture(["10", "300", reset], ["", "", ""]).is_none());
        }
        assert!(fixture(["10", "300", "1800000100"], ["20", "300", "1800000200"]).is_none());
        assert!(unique(["10", "10"].into_iter()).is_none());
    }

    #[test]
    fn a_late_plan_reply_cannot_replace_the_latest_request_and_api_hides_it() {
        let start = Instant::now();
        let next = start + std::time::Duration::from_secs(1);
        let receipt = || fixture(["10", "300", "1800000100"], ["", "", ""]);
        let mut display = Display::default();
        display.begin(start);
        display.begin(next);
        display.finish(start, receipt());
        assert_eq!(display.label(true, NOW), "Weekly limits: /usage");
        display.finish(next, receipt());
        assert!(display.label(true, NOW).contains("5h 10% used"));
        assert_eq!(display.label(false, NOW), "API usage: /usage");
        assert_eq!(display.label(true, NOW + 100), "Weekly limits: /usage");
    }
}
