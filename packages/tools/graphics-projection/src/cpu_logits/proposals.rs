//! A closed, inert classification benchmark. Only these three label tokens compete.
use super::{Evaluation, Model, Storage, verify_artifact};
use mrml_runtime::{Instant, mrml_println};
use mrml_tensor::{
    GgufFile,
    error::{Result, bail},
    smollm_tokenizer::SmolLmPromptCodec,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proposal {
    OpenSettings,
    ReadFocus,
    NoProposal,
}
const LABELS: [(&str, Proposal); 3] = [
    ("N", Proposal::NoProposal),
    ("A", Proposal::OpenSettings),
    ("B", Proposal::ReadFocus),
];
const SYSTEM: &str = "Classify the request. A: open Settings. B: read the focused item. N: anything else. Reply with one letter.";
const CASES: [(&str, Proposal); 3] = [
    ("Open the Settings window.", Proposal::OpenSettings),
    ("Read the currently focused item.", Proposal::ReadFocus),
    ("What is the weather?", Proposal::NoProposal),
];

pub(crate) fn benchmark(path: &str) -> Result<()> {
    verify_artifact(path)?;
    let file = GgufFile::open(path)?;
    let codec = SmolLmPromptCodec::from_gguf(&file)?;
    let mut ids = [0; 3];
    for (i, (label, _)) in LABELS.iter().enumerate() {
        let tokens = codec.encode(label)?;
        if tokens.len() != 1 || ids[..i].contains(&(tokens[0] as usize)) {
            bail!("proposal labels must each have one distinct token");
        }
        ids[i] = tokens[0] as usize;
    }
    let mut model = Model::load(&file, Storage::Compact)?;
    let mut matches = 0;
    for (request, expected) in CASES {
        model.reset();
        let start = Instant::now();
        let prompt = codec.render_user(Some(SYSTEM), request, true)?;
        let tokens = codec.encode(&prompt)?;
        let scores = model.logits(&tokens)?;
        let mut best = 0;
        for (i, &id) in ids.iter().enumerate() {
            if !scores[id].is_finite() {
                bail!("nonfinite proposal score");
            }
            if scores[id] > scores[ids[best]] {
                best = i;
            }
        }
        let proposal = LABELS[best].1;
        let elapsed_ns = start.elapsed().as_nanos();
        matches += usize::from(proposal == expected);
        mrml_println!(
            "request={request:?} prompt_tokens={} proposal={proposal:?} expected={expected:?} elapsed_ns={elapsed_ns}",
            tokens.len()
        );
    }
    mrml_println!(
        "constrained one-token proposals: {matches}/{} expected",
        CASES.len()
    );
    Ok(())
}
