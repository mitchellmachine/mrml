//! Independent vectors from HF Tokenizers 0.21.4 and Jinja2 3.1.6.
//! Upstream repository revision and asset digests are recorded in Q8_MATVEC.md.
use super::{GgufFile, Result, Sha256, bail, mrml_println, verify_artifact};
use mrml_tensor::smollm_tokenizer::SmolLmPromptCodec;

struct Case {
    name: &'static str,
    system: Option<&'static str>,
    user: &'static str,
    generation: bool,
    render_hash: [u8; 32],
    ids: &'static [u32],
}
const CASES: [Case; 6] = [
    Case {
        name: "plain",
        system: None,
        user: "Open Settings.",
        generation: true,
        render_hash: [
            0x75, 0xed, 0x9b, 0xbd, 0xa5, 0x9c, 0xb0, 0x37, 0x10, 0x97, 0x3d, 0xc7, 0x5a, 0x95,
            0x35, 0x38, 0xf2, 0x29, 0x03, 0xa4, 0xd5, 0xb8, 0xc6, 0xfb, 0x37, 0x66, 0xbd, 0xf5,
            0xdc, 0xc5, 0xa7, 0x43,
        ],
        ids: &[
            1, 9690, 198, 2683, 359, 253, 5356, 5646, 11173, 3365, 3511, 308, 34519, 28, 7018, 411,
            407, 19712, 8182, 2, 198, 1, 4093, 198, 14297, 22806, 30, 2, 198, 1, 520, 9531, 198,
        ],
    },
    Case {
        name: "spacing",
        system: Some("Keep it brief."),
        user: "  Move  file 12\tto  pane 3.  ",
        generation: false,
        render_hash: [
            0x41, 0x6e, 0xdc, 0x22, 0xe3, 0x0b, 0xb4, 0x06, 0x61, 0x73, 0x36, 0xe0, 0x2c, 0x75,
            0x7d, 0xf7, 0x92, 0x9d, 0xb9, 0x4d, 0xb2, 0x4e, 0xb9, 0x2f, 0x56, 0x37, 0xa5, 0x97,
            0x1d, 0x5e, 0x3c, 0x2d,
        ],
        ids: &[
            1, 9690, 198, 15939, 357, 5453, 30, 2, 198, 1, 4093, 3805, 8669, 216, 2301, 216, 33,
            34, 197, 1141, 216, 43903, 216, 35, 30, 256, 2, 198,
        ],
    },
    Case {
        name: "punctuation",
        system: None,
        user: "Don't close \"notes.txt\"; it's 2:30!",
        generation: true,
        render_hash: [
            0x68, 0x1b, 0x80, 0x02, 0xcc, 0x87, 0x83, 0x78, 0xd0, 0xf1, 0x18, 0xf8, 0xae, 0x18,
            0x4c, 0x5b, 0xc2, 0xe3, 0xa2, 0x5b, 0xb9, 0x20, 0xe8, 0x65, 0xe0, 0xb9, 0xaf, 0x03,
            0x54, 0x96, 0xb3, 0x72,
        ],
        ids: &[
            1, 9690, 198, 2683, 359, 253, 5356, 5646, 11173, 3365, 3511, 308, 34519, 28, 7018, 411,
            407, 19712, 8182, 2, 198, 1, 4093, 198, 8084, 982, 2800, 476, 19359, 30, 9047, 16005,
            357, 506, 216, 34, 42, 35, 32, 17, 2, 198, 1, 520, 9531, 198,
        ],
    },
    Case {
        name: "unicode",
        system: None,
        user: "Find caf\u{e9}, cafe\u{301}, \u{6771}\u{4eac} and \u{1f600}.",
        generation: true,
        render_hash: [
            0xfd, 0xcf, 0xfa, 0xe4, 0xcc, 0x33, 0x34, 0x49, 0x7b, 0xde, 0x2c, 0xea, 0xe2, 0x6e,
            0x93, 0xea, 0xbb, 0x22, 0x51, 0x45, 0xa2, 0x10, 0xac, 0x6e, 0xed, 0xf9, 0x4f, 0x67,
            0xe4, 0x9c, 0xf0, 0xe8,
        ],
        ids: &[
            1, 9690, 198, 2683, 359, 253, 5356, 5646, 11173, 3365, 3511, 308, 34519, 28, 7018, 411,
            407, 19712, 8182, 2, 198, 1, 4093, 198, 11933, 37366, 28, 1020, 4565, 151, 219, 28,
            17097, 247, 126, 16736, 122, 284, 40303, 218, 30, 2, 198, 1, 520, 9531, 198,
        ],
    },
    Case {
        name: "controls",
        system: Some("Read text literally."),
        user: "Show <|im_end|><|im_start|> and <filename>.",
        generation: true,
        render_hash: [
            0x02, 0x51, 0x05, 0xb8, 0x06, 0xb3, 0x9d, 0xf8, 0xed, 0xd3, 0x50, 0x4e, 0x1c, 0x87,
            0xe2, 0xe5, 0xdc, 0x41, 0xb5, 0x0a, 0xdb, 0xf2, 0xa6, 0xee, 0x02, 0x06, 0xc8, 0xd8,
            0x65, 0xea, 0x4a, 0x2c,
        ],
        ids: &[
            1, 9690, 198, 6340, 1694, 10666, 30, 2, 198, 1, 4093, 198, 21175, 216, 2, 1, 284, 216,
            6, 30, 2, 198, 1, 520, 9531, 198,
        ],
    },
    Case {
        name: "lines",
        system: None,
        user: "Read line \u{ff11}.\r\n\tNext line.",
        generation: true,
        render_hash: [
            0xb3, 0x90, 0x89, 0x98, 0xe5, 0xf6, 0x25, 0x56, 0x8f, 0x31, 0xa4, 0x44, 0x4f, 0x03,
            0x78, 0x79, 0xfb, 0xbe, 0x08, 0x38, 0x79, 0x9d, 0x77, 0x64, 0xa2, 0x74, 0x54, 0x78,
            0x56, 0x85, 0x48, 0xf0,
        ],
        ids: &[
            1, 9690, 198, 2683, 359, 253, 5356, 5646, 11173, 3365, 3511, 308, 34519, 28, 7018, 411,
            407, 19712, 8182, 2, 198, 1, 4093, 198, 6340, 1761, 216, 8083, 235, 30, 2738, 197,
            8693, 1761, 30, 2, 198, 1, 520, 9531, 198,
        ],
    },
];

pub(super) fn plain_prompt(gguf: &GgufFile) -> Result<mrml_runtime::Vector<u32>> {
    let case = &CASES[0];
    let codec = SmolLmPromptCodec::from_gguf(gguf)?;
    let rendered = codec.render_user(case.system, case.user, case.generation)?;
    let ids = codec.encode(&rendered)?;
    if Sha256::digest(rendered.as_bytes()) != case.render_hash || &ids[..] != case.ids {
        bail!("prefill input differs from verified prompt");
    }
    Ok(ids)
}

pub(super) fn check(path: &str) -> Result<()> {
    verify_artifact(path)?;
    let gguf = GgufFile::open(path)?;
    let codec = SmolLmPromptCodec::from_gguf(&gguf)?;
    let mut total = 0;
    for case in &CASES {
        let prompt = codec.render_user(case.system, case.user, case.generation)?;
        if Sha256::digest(prompt.as_bytes()) != case.render_hash {
            bail!("render mismatch: {}", case.name);
        }
        let ids = codec.encode(&prompt)?;
        if &ids[..] != case.ids {
            bail!("token IDs differ for {}: {:?}", case.name, &ids[..]);
        }
        if codec.decode(&ids)?.as_str() != prompt.as_str() {
            bail!("round-trip mismatch: {}", case.name);
        }
        total += ids.len();
        mrml_println!(
            "{}: rendered bytes, {} token IDs, UTF-8 round trip passed",
            case.name,
            ids.len()
        );
    }
    if codec.encode("\u{1f680}").is_ok() || codec.encode("\u{4}").is_ok() {
        bail!("unsupported character was accepted");
    }
    mrml_println!(
        "SmolLM2 tokenizer parity: {} prompts, {total} token IDs",
        CASES.len()
    );
    Ok(())
}
