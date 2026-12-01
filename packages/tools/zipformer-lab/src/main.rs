//! Independent, Linux-hosted recorded fixture runner. Only the external MRML
//! matcher classifies final text. The recognizer never receives a command sink.
mod pcm;
mod recognizer;
mod release;
use mrml_crypto::Sha256;
use recognizer::Recognizer;
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const VOICES: [&str; 5] = ["david", "zira", "en-us", "en-gb", "en-gb-scotland"];
const CASES: [(&str, &str); 7] = [
    ("focus", "ReadFocus"),
    ("focused_item", "ReadFocus"),
    ("repeat", "RepeatAnnouncement"),
    ("window", "DescribeWindow"),
    ("paraphrase", "Abstain"),
    ("unrelated", "Abstain"),
    ("compound", "Abstain"),
];
const ASSETS: [(&str, &str); 5] = [
    (
        "encoder-epoch-99-avg-1-chunk-16-left-128.int8.onnx",
        "563fde436d16cf7607cf408cd6b30909819d03162652ef389c2450ced3f45ac1",
    ),
    (
        "decoder-epoch-99-avg-1-chunk-16-left-128.int8.onnx",
        "98da299f471e38bb4e1a8df579b8cc9122d6039576a77e357b3c60f17dd83b02",
    ),
    (
        "joiner-epoch-99-avg-1-chunk-16-left-128.int8.onnx",
        "d944208d660d67c8d72cd2acaeac971fa5ceb8c80e76c1968148846fedd6e297",
    ),
    (
        "tokens.txt",
        "49e3c2646595fd907228b3c6787069658f67b17377c60aeb8619c4551b2316fb",
    ),
    (
        "bpe.model",
        "c53433de083c4a6ad12d034550ef22de68cec62c4f58932a7b6b8b2f1e743fa5",
    ),
];
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|x| format!("{x:02x}")).collect()
}
fn verify(path: &Path, expected: &str) -> Result<()> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if hex(hash.finalize()) != expected {
        return Err(format!("digest mismatch: {}", path.display()).into());
    }
    Ok(())
}
#[derive(Debug, Default)]
struct Score {
    correct: usize,
    missed: usize,
    wrong: usize,
    negative_abstain: usize,
    false_accept: usize,
}
impl Score {
    fn add(&mut self, expected: &str, actual: &str) {
        match (expected, actual) {
            ("Abstain", "Abstain") => self.negative_abstain += 1,
            ("Abstain", _) => self.false_accept += 1,
            (_, "Abstain") => self.missed += 1,
            (a, b) if a == b => self.correct += 1,
            _ => self.wrong += 1,
        }
    }
}
struct Lab {
    recognizer: Recognizer,
    matcher: PathBuf,
    converter: pcm::To16k,
    scores: BTreeMap<(String, String), Score>,
}
fn label(matcher: &Path, text: &str) -> Result<String> {
    let mut child = Command::new(matcher)
        .arg("--match-final-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(text.as_bytes());
    let output = child.wait_with_output()?;
    write?;
    if !output.status.success() {
        return Err("matcher failed".into());
    }
    let label = std::str::from_utf8(&output.stdout)?.trim_end();
    if !matches!(
        label,
        "ReadFocus" | "RepeatAnnouncement" | "DescribeWindow" | "Abstain"
    ) {
        return Err("unknown matcher output".into());
    }
    Ok(label.to_owned())
}
impl Lab {
    fn measure(
        &mut self,
        voice: &str,
        case: &str,
        condition: &str,
        rate: u32,
        samples: &[i16],
        expected: &str,
    ) -> Result<()> {
        let mut previous = None;
        let digest = hex(pcm_digest(samples));
        for pass in 1..=2 {
            let text = self.recognizer.transcribe(rate, samples)?;
            let label = label(&self.matcher, &text)?;
            println!(
                "trial\t{voice}\t{case}\t{condition}\t{rate}\t{}\t{digest}\t{pass}\t{expected}\t{label}\t{text:?}",
                samples.len()
            );
            if let Some((last_text, last_label)) = previous.as_ref() {
                if last_text != &text || last_label != &label {
                    return Err(format!("unstable final: {voice}/{case}/{condition}").into());
                }
            } else {
                self.scores
                    .entry((voice.into(), condition.into()))
                    .or_default()
                    .add(expected, &label);
            }
            previous = Some((text, label));
        }
        Ok(())
    }
    fn pair(&mut self, voice: &str, case: &str, src: &[i16], expected: &str) -> Result<()> {
        self.measure(voice, case, "native", 22050, src, expected)?;
        let normalized = self.converter.convert(src);
        self.measure(voice, case, "normalized", 16000, &normalized, expected)
    }
}
struct Clip {
    voice: &'static str,
    case: &'static str,
    expected: &'static str,
    rate: u32,
    samples: Vec<i16>,
    paired: bool,
}
fn corpus(corpus: &Path, baseline: &Path) -> Result<Vec<Clip>> {
    let mut clips = Vec::new();
    for voice in VOICES {
        for (case, expected) in CASES {
            let source = pcm::load(&corpus.join(format!("{voice}-{case}.wav")), 22050)?;
            clips.push(Clip {
                voice,
                case,
                expected,
                rate: 22050,
                samples: source,
                paired: true,
            });
        }
    }
    for (case, samples) in [("silence", vec![0; 44100]), ("noise", pcm::noise())] {
        clips.push(Clip {
            voice: "control",
            case,
            expected: "Abstain",
            rate: 22050,
            samples,
            paired: true,
        });
    }
    for (voice, prefix, rate) in [
        ("baseline-david", "david-", 16000),
        ("baseline-en-us", "", 22050),
    ] {
        for (case, expected) in CASES
            .into_iter()
            .filter(|(name, _)| *name != "paraphrase")
            .chain([("silence", "Abstain")])
        {
            let samples = pcm::load(&baseline.join(format!("{prefix}{case}.wav")), rate)?;
            clips.push(Clip {
                voice,
                case,
                expected,
                rate,
                samples,
                paired: false,
            });
        }
    }

    let mut hash = Sha256::new();
    for clip in &clips {
        hash.update(&pcm_digest(&clip.samples));
    }
    if hex(hash.finalize()) != "4d509c9f784434d7d25b529e16013e0f561a9488861e686e779ae55ad71faf5c" {
        return Err("synthetic PCM corpus digest mismatch".into());
    }
    Ok(clips)
}
fn pcm_digest(samples: &[i16]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for sample in samples {
        hash.update(&sample.to_le_bytes());
    }
    hash.finalize()
}

fn verified_assets(model: &Path, lib: &Path) -> Result<(PathBuf, [CString; 5])> {
    let lib = lib.canonicalize()?;
    let provider = lib.join("libsherpa-onnx-c-api.so");
    verify(
        &provider,
        "641cea8ebc697d550212f781852d400a58295b51f4f55ee7854e84a82020fb4e",
    )?;
    verify(
        &lib.join("libonnxruntime.so"),
        "4b3607aebd1784b26b6f9b20e4bd974c7ab8287043e4d095cb7d2cb40b5e566e",
    )?;
    let mut paths = Vec::new();
    for (file, sha) in ASSETS {
        let path = model.join(file);
        verify(&path, sha)?;
        paths.push(CString::new(path.as_os_str().as_encoded_bytes())?);
    }
    let paths = paths.try_into().map_err(|_| "wrong number of assets")?;
    Ok((provider, paths))
}
fn run() -> Result<()> {
    let a: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    if let [mode, model, lib, fixtures] = a.as_slice() {
        if mode == Path::new("--release-lab") {
            return release::run(model, lib, fixtures);
        }
    }
    let [model, lib, fixture_dir, baseline] = a.as_slice() else {
        return Err("usage: mrml-zipformer-lab MODEL_DIR WHEEL_LIB CORPUS_DIR BASELINE_DIR | --release-lab MODEL_DIR WHEEL_LIB FIXTURES".into());
    };
    let (provider, paths) = verified_assets(model, lib)?;
    let clips = corpus(fixture_dir, baseline)?;
    let mut lab = Lab {
        recognizer: Recognizer::new(&provider, &paths)?,
        matcher: std::env::current_exe()?.with_file_name("mrml-graphics-projection"),
        converter: pcm::To16k::new(),
        scores: BTreeMap::new(),
    };
    for clip in clips {
        if clip.paired {
            lab.pair(clip.voice, clip.case, &clip.samples, clip.expected)?;
        } else {
            lab.measure(
                clip.voice,
                clip.case,
                "original",
                clip.rate,
                &clip.samples,
                clip.expected,
            )?;
        }
    }
    for ((voice, condition), s) in lab.scores {
        println!("score\t{voice}\t{condition}\t{s:?}")
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("zipformer lab: {e}");
        std::process::exit(1)
    }
}
