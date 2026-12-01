//! Opt-in hosted test of one explicit push-to-talk release per synthetic recording.
use crate::{Result, label, pcm, recognizer::Recognizer, verified_assets};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const RATE: u32 = 16_000;
const PAUSE: usize = 11_200;
const HOLD: usize = 3_200;
const ASSETS: [(&str, &str); 6] = [
    (
        "command",
        "7633aed243de40898e214722c6a67084faa31f964e55b4d0eaa94d9a2aee1cf4",
    ),
    (
        "negation",
        "b850872a858f29479c31ec616b0d1a2bc10d780a8ade91a384925cf89f5efae3",
    ),
    (
        "window",
        "5ac91399a027bec1b4e3ff1f96c1fab05df78b6a913ac265e433333e90838a4f",
    ),
    (
        "feedback",
        "25da932b9f42d0acabb4a57acd988572e7fe622be4e5a922a17092ddc073ec84",
    ),
    (
        "read",
        "b131813966f7b551636c37c8ff747d2faf7420e02e0a6f757400300e8a9f1d3d",
    ),
    (
        "focus",
        "209be9a8b9ca17331fbc8af6fbb9e6dc155e33c1b914433cdad565cbaad1bfca",
    ),
];
struct Case {
    name: &'static str,
    expected: &'static str,
    audio: Vec<i16>,
    speech_samples: usize,
}
impl Case {
    fn new(
        name: &'static str,
        expected: &'static str,
        first: &[i16],
        next: Option<&[i16]>,
    ) -> Self {
        let mut audio = first.to_vec();
        if let Some(next) = next {
            audio.resize(audio.len() + PAUSE, 0);
            audio.extend_from_slice(next);
        }
        let speech_samples = audio.len();
        audio.resize(speech_samples + HOLD, 0);
        Self {
            name,
            expected,
            audio,
            speech_samples,
        }
    }
}
fn marked(pcm: &[i16]) -> Result<&[i16]> {
    // A fixture annotation, never an online endpoint or a matcher adjustment.
    let active = |sample: &i16| sample.unsigned_abs() >= 32;
    let first = pcm.iter().position(active).ok_or("silent speech fixture")?;
    let last = pcm.iter().rposition(active).unwrap();
    Ok(&pcm[first..=last])
}
fn cases(dir: &Path) -> Result<Vec<Case>> {
    let mut source = Vec::new();
    for (name, digest) in ASSETS {
        let path = dir.join(format!("{name}.wav"));
        crate::verify(&path, digest)?;
        source.push(pcm::load(&path, RATE)?);
    }
    let [command, negation, window, feedback, read, focus] = source.as_slice() else {
        return Err("missing release fixtures".into());
    };
    Ok(vec![
        Case::new("command", "ReadFocus", marked(command)?, None),
        Case::new("negation", "Abstain", marked(negation)?, None),
        Case::new(
            "paused-composite",
            "Abstain",
            marked(command)?,
            Some(marked(window)?),
        ),
        Case::new("feedback", "Abstain", marked(feedback)?, None),
        Case::new(
            "paused-supported",
            "ReadFocus",
            marked(read)?,
            Some(marked(focus)?),
        ),
    ])
}
fn media_time(samples: usize) -> Duration {
    Duration::from_nanos(samples as u64 * 62_500)
}
fn wait_until(deadline: Instant) {
    thread::sleep(deadline.saturating_duration_since(Instant::now()));
}
fn trial(rec: &Recognizer, matcher: &Path, case: &Case, pass: usize) -> Result<()> {
    let stream = rec.stream()?;
    let start = Instant::now();
    let speech_end = start + media_time(case.speech_samples);
    let due = start + media_time(case.audio.len());
    // The release clock runs independently of synchronous decoder work. All
    // captured chunks through the scheduled release are consumed in order.
    let (released, max_late) = thread::scope(|scope| -> Result<_> {
        let timer = scope.spawn(move || {
            wait_until(due);
            Instant::now()
        });
        let mut count = 0;
        let mut max_late = Duration::ZERO;
        for chunk in case.audio.chunks(320) {
            count += chunk.len();
            let arrival = start + media_time(count);
            wait_until(arrival);
            max_late = max_late.max(arrival.elapsed());
            stream.feed_pcm(RATE, chunk)?;
        }
        let released = timer.join().map_err(|_| "release timer failed")?;
        Ok((released, max_late))
    })?;
    let handling = Instant::now();
    let text = stream.finalize(RATE)?;
    let final_at = Instant::now();
    let actual = label(matcher, &text)?;
    let delivered = Instant::now();
    let us = |a: Instant, b: Instant| a.duration_since(b).as_micros();
    println!(
        "trial\t{pass}\t{}\t{}\t{actual}\t{text:?}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        case.name,
        case.expected,
        case.speech_samples,
        us(speech_end, start),
        us(released, start),
        us(handling, released),
        us(final_at, speech_end),
        us(delivered, speech_end),
        us(final_at, released),
        us(delivered, released),
        us(delivered, final_at),
        max_late.as_micros()
    );
    Ok(())
}
pub fn run(model: &Path, lib: &Path, fixtures: &Path) -> Result<()> {
    let cases = cases(fixtures)?;
    let matcher = std::env::current_exe()?.with_file_name("mrml-graphics-projection");
    let start = Instant::now();
    let (provider, paths) = verified_assets(model, lib)?;
    let verified = Instant::now();
    let rec = Recognizer::new(&provider, &paths)?;
    let resident = Instant::now();
    println!(
        "init\tasset_verify_us\t{}\tdlopen_and_recognizer_us\t{}\ttotal_us\t{}",
        (verified - start).as_micros(),
        (resident - verified).as_micros(),
        (resident - start).as_micros()
    );
    println!(
        "kind\tpass\tcase\texpected\tactual\tfinal\tspeech_samples\tspeech_end_us\trelease_us\trelease_to_handling_us\tspeech_end_to_final_us\tspeech_end_to_label_us\trelease_to_final_us\trelease_to_label_us\tfinal_to_label_us\tmax_chunk_lateness_us"
    );
    for pass in 1..=3 {
        for case in &cases {
            trial(&rec, &matcher, case, pass)?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pause_and_release_preserve_sample_boundaries() {
        assert!(marked(&[0, 31, -31]).is_err());
        let speech = marked(&[0, -32, 0, 32, 1]).unwrap();
        assert_eq!(speech, &[-32, 0, 32]);
        let case = Case::new("split", "ReadFocus", speech, Some(&[64]));
        assert_eq!(case.speech_samples, speech.len() + PAUSE + 1);
        assert!(
            case.audio[speech.len()..case.speech_samples - 1]
                .iter()
                .all(|&s| s == 0)
        );
        assert_eq!(case.audio[case.speech_samples - 1], 64);
        assert!(case.audio[case.speech_samples..].iter().all(|&s| s == 0));
        assert_eq!(
            media_time(case.audio.len()) - media_time(case.speech_samples),
            Duration::from_millis(200)
        );
    }
}
