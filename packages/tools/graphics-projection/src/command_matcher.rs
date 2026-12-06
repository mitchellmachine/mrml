//! Inert exact-phrase baseline for read-only accessibility requests.
#[cfg(not(test))]
use core::hint::black_box;
#[cfg(not(test))]
use mrml_runtime::{Instant, mrml_println};
#[cfg(not(test))]
use mrml_tensor::error::{Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Intent {
    ReadFocus,
    RepeatAnnouncement,
    DescribeWindow,
}

const PHRASES: [(&str, Intent); 5] = [
    ("read focus", Intent::ReadFocus),
    ("read the focused item", Intent::ReadFocus),
    ("repeat last announcement", Intent::RepeatAnnouncement),
    ("repeat the last announcement", Intent::RepeatAnnouncement),
    ("describe this window", Intent::DescribeWindow),
];

fn match_intent(input: &str) -> Option<Intent> {
    if input.len() > 64 {
        return None;
    }
    let trimmed = input.trim_matches(' ');
    let phrase = trimmed.strip_suffix('.').unwrap_or(trimmed);
    PHRASES
        .iter()
        .find_map(|(text, intent)| phrase.eq_ignore_ascii_case(text).then_some(*intent))
}

#[cfg(not(test))]
/// Read exactly one finalized transcript from a private pipe, framed by EOF.
pub(super) fn match_final_stdin() -> Result<()> {
    use mrml_runtime::{StdinError, read_stdin_secret_bounded};
    let intent = match read_stdin_secret_bounded(64) {
        Ok(mut bytes) => {
            let intent = core::str::from_utf8(&bytes).ok().and_then(match_intent);
            mrml_crypto::erase_secret_bytes(&mut bytes);
            intent
        }
        Err(StdinError::TooLarge) => None,
        Err(_) => bail!("final transcript pipe read failed"),
    };
    match intent {
        Some(label) => mrml_println!("{label:?}"),
        None => mrml_println!("Abstain"),
    }
    Ok(())
}

const CASES: &[(&str, Option<Intent>)] = &[
    ("read focus", Some(Intent::ReadFocus)),
    ("  READ THE FOCUSED ITEM. ", Some(Intent::ReadFocus)),
    (
        "Repeat last announcement.",
        Some(Intent::RepeatAnnouncement),
    ),
    (
        "repeat the last announcement",
        Some(Intent::RepeatAnnouncement),
    ),
    ("Describe this window.", Some(Intent::DescribeWindow)),
    ("read it", None),
    ("read focus and describe this window", None),
    ("do not read focus", None),
    ("What is the weather?", None),
    ("read focus\n", None),
    ("read focus..", None),
    ("r\u{0435}ad focus", None),
    ("", None),
    (
        "read focus                                                       ",
        None,
    ),
];

#[cfg(not(test))]
pub(super) fn benchmark() -> Result<()> {
    let mut accepted = 0;
    for &(input, expected) in CASES {
        let result = match_intent(input);
        if result != expected {
            bail!("phrase {input:?} returned {result:?}, expected {expected:?}");
        }
        accepted += usize::from(result.is_some());
    }

    const REPEATS: usize = 4096;
    let count = REPEATS * CASES.len();
    let mut samples = [0u128; 9];
    for elapsed in &mut samples {
        let start = Instant::now();
        for _ in 0..REPEATS {
            for &(text, _) in CASES {
                black_box(match_intent(black_box(text)));
            }
        }
        *elapsed = start.elapsed().as_nanos();
    }
    samples.sort_unstable();
    mrml_println!(
        "exact phrase fixtures={} accepted={accepted} rejected={} calls_per_batch={count} median9_batch_ns={} max9_batch_ns={}",
        CASES.len(),
        CASES.len() - accepted,
        samples[4],
        samples[8]
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_phrase_fixtures() {
    for &(input, expected) in CASES {
        assert_eq!(match_intent(input), expected, "{input:?}");
    }
}
