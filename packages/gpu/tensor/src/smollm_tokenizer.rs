//! Bounded single-turn prompt codec for the SmolLM2-360M-Instruct GGUF.
//! The caller owns file identity verification. Model metadata never executes.
use crate::{
    GgufFile, GgufValue,
    error::{Result, anyhow, bail},
};
use mrml_runtime::{OrderedMap, Text, Vector};

mod split;
const CONTROL_COUNT: usize = 17;
const VOCAB_SIZE: usize = 49_152;
const MERGE_COUNT: usize = 48_900;
const MAX_BYTES: usize = 4096;
const TEMPLATE: &str = r#"{% for message in messages %}{% if loop.first and messages[0]['role'] != 'system' %}{{ '<|im_start|>system
You are a helpful AI assistant named SmolLM, trained by Hugging Face<|im_end|>
' }}{% endif %}{{'<|im_start|>' + message['role'] + '
' + message['content'] + '<|im_end|>' + '
'}}{% endfor %}{% if add_generation_prompt %}{{ '<|im_start|>assistant
' }}{% endif %}"#;
const DEFAULT_SYSTEM: &str = "You are a helpful AI assistant named SmolLM, trained by Hugging Face";

pub struct SmolLmPromptCodec<'a> {
    pieces: Vector<&'a str>,
    merges: OrderedMap<(u32, u32), (usize, u32)>,
    bytes: [Option<u32>; 256],
    reverse: [Option<u8>; 324],
}

fn entries<K: Ord, V>(mut pairs: Vector<(K, V)>) -> Result<OrderedMap<K, V>> {
    pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if pairs.windows(2).any(|p| p[0].0 == p[1].0) {
        bail!("duplicate tokenizer key");
    }
    Ok(OrderedMap::from_sorted_entries(pairs))
}

impl<'a> SmolLmPromptCodec<'a> {
    /// Requires the supported split/merge metadata, control vocabulary and exact template.
    pub fn from_gguf(gguf: &'a GgufFile) -> Result<Self> {
        for (key, required) in [
            ("general.architecture", "llama"),
            ("tokenizer.ggml.model", "gpt2"),
            ("tokenizer.ggml.pre", "smollm"),
            ("tokenizer.chat_template", TEMPLATE),
        ] {
            if gguf.get_meta(key).and_then(GgufValue::as_str) != Some(required) {
                bail!("unsupported {key}");
            }
        }
        for key in [
            "tokenizer.ggml.add_bos_token",
            "tokenizer.ggml.add_space_prefix",
        ] {
            if !matches!(gguf.get_meta(key), Some(GgufValue::Bool(false))) {
                bail!("unsupported {key}");
            }
        }
        for (key, required) in [
            ("llama.embedding_length", 960),
            ("llama.block_count", 32),
            ("llama.vocab_size", VOCAB_SIZE as u32),
            ("tokenizer.ggml.bos_token_id", 1),
            ("tokenizer.ggml.eos_token_id", 2),
            ("tokenizer.ggml.padding_token_id", 2),
            ("tokenizer.ggml.unknown_token_id", 0),
        ] {
            if gguf.get_meta(key).and_then(GgufValue::as_u32) != Some(required) {
                bail!("unsupported {key}");
            }
        }
        let array = |key| {
            gguf.get_meta(key)
                .and_then(GgufValue::as_array)
                .ok_or_else(|| anyhow!("missing {key}"))
        };
        let tokens = array("tokenizer.ggml.tokens")?;
        let types = array("tokenizer.ggml.token_type")?;
        let rules = array("tokenizer.ggml.merges")?;
        if tokens.len() != VOCAB_SIZE || types.len() != VOCAB_SIZE || rules.len() != MERGE_COUNT {
            bail!("unexpected tokenizer table lengths");
        }
        let mut pieces = Vector::new();
        let mut by_piece = Vector::new();
        for (id, (value, kind)) in tokens.iter().zip(types).enumerate() {
            let piece = value
                .as_str()
                .ok_or_else(|| anyhow!("missing token text"))?;
            if piece.is_empty() || kind.as_u32() != Some(if id < CONTROL_COUNT { 3 } else { 1 }) {
                bail!("unsupported token type or empty piece");
            }
            if id < CONTROL_COUNT && !(piece.starts_with('<') && piece.ends_with('>')) {
                bail!("unsupported added token");
            }
            pieces.push(piece);
            by_piece.push((piece, id as u32));
        }
        if pieces[..3] != ["<|endoftext|>", "<|im_start|>", "<|im_end|>"] {
            bail!("unexpected chat delimiters");
        }
        let by_piece = entries(by_piece)?;
        let id = |text: &str| {
            by_piece
                .get(text)
                .copied()
                .ok_or_else(|| anyhow!("missing BPE symbol"))
        };
        let mut pairs = Vector::new();
        for (rank, rule) in rules.iter().enumerate() {
            let (left, right) = rule
                .as_str()
                .and_then(|s| s.split_once(' '))
                .ok_or_else(|| anyhow!("invalid ranked merge"))?;
            let mut combined = Text::from(left);
            combined.push_str(right);
            pairs.push(((id(left)?, id(right)?), (rank, id(&combined)?)));
        }
        let mut bytes = [None; 256];
        let mut reverse = [None; 324];
        let mut next = 256;
        for byte in 0..=255u8 {
            let code = match byte {
                33..=126 | 161..=172 | 174..=255 => u32::from(byte),
                _ => {
                    let c = next;
                    next += 1;
                    c
                }
            };
            let mut utf8 = [0; 4];
            bytes[usize::from(byte)] = by_piece
                .get(char::from_u32(code).unwrap().encode_utf8(&mut utf8) as &str)
                .copied();
            reverse[code as usize] = Some(byte);
        }
        Ok(Self {
            pieces,
            merges: entries(pairs)?,
            bytes,
            reverse,
        })
    }

    /// Exact template specialization for one user turn, optionally preceded by
    /// an explicit system message. No trimming or escaping is applied.
    pub fn render_user(&self, system: Option<&str>, user: &str, generation: bool) -> Result<Text> {
        let sys = system.unwrap_or(DEFAULT_SYSTEM);
        let prefix = "<|im_start|>system\n";
        let middle = "<|im_end|>\n<|im_start|>user\n";
        let end = "<|im_end|>\n";
        let assistant = if generation {
            "<|im_start|>assistant\n"
        } else {
            ""
        };
        let parts = [prefix, sys, middle, user, end, assistant];
        let size = parts
            .iter()
            .try_fold(0usize, |n, s| n.checked_add(s.len()))
            .filter(|&n| n <= MAX_BYTES)
            .ok_or_else(|| anyhow!("prompt exceeds byte limit"))?;
        let mut result =
            Text::with_capacity(size).map_err(|_| anyhow!("prompt allocation failed"))?;
        for s in parts {
            result.push_str(s);
        }
        Ok(result)
    }

    pub fn encode(&self, text: &str) -> Result<Vector<u32>> {
        if text.len() > MAX_BYTES {
            bail!("prompt exceeds byte limit");
        }
        let mut out = Vector::new();
        let mut plain = 0;
        for (index, _) in text.match_indices('<') {
            if index < plain {
                continue;
            }
            if let Some((id, control)) = self.pieces[..CONTROL_COUNT]
                .iter()
                .enumerate()
                .filter(|(_, s)| text[index..].starts_with(**s))
                .max_by_key(|(_, s)| s.len())
            {
                self.encode_plain(&text[plain..index], &mut out)?;
                out.push(id as u32);
                plain = index + control.len();
            }
        }
        self.encode_plain(&text[plain..], &mut out)?;
        Ok(out)
    }

    fn encode_plain(&self, text: &str, out: &mut Vector<u32>) -> Result<()> {
        split::pieces(text, |piece| {
            let mut symbols = Vector::new();
            for byte in piece.bytes() {
                symbols.push(
                    self.bytes[usize::from(byte)]
                        .ok_or_else(|| anyhow!("input byte absent from vocabulary"))?,
                );
            }
            loop {
                let best = symbols
                    .windows(2)
                    .enumerate()
                    .filter_map(|(pos, ab)| {
                        self.merges
                            .get(&(ab[0], ab[1]))
                            .map(|&(rank, id)| (rank, pos, id))
                    })
                    .min();
                let Some((_, pos, id)) = best else { break };
                symbols[pos] = id;
                symbols.remove(pos + 1);
            }
            for id in symbols {
                out.push(id);
            }
            Ok(())
        })
    }

    /// Decode a bounded sequence including its control tokens; reject partial UTF-8.
    pub fn decode(&self, ids: &[u32]) -> Result<Text> {
        if ids.len() > MAX_BYTES {
            bail!("token sequence exceeds limit");
        }
        let mut bytes = Vector::new();
        for &id in ids {
            let piece = self
                .pieces
                .get(id as usize)
                .ok_or_else(|| anyhow!("invalid token id"))?;
            if id < CONTROL_COUNT as u32 {
                if bytes.len() + piece.len() > MAX_BYTES {
                    bail!("decoded prompt exceeds limit");
                }
                bytes
                    .try_extend_from_slice(piece.as_bytes())
                    .map_err(|_| anyhow!("decode allocation failed"))?;
            } else {
                for ch in piece.chars() {
                    let byte = self
                        .reverse
                        .get(ch as usize)
                        .copied()
                        .flatten()
                        .ok_or_else(|| anyhow!("invalid byte-level symbol"))?;
                    if bytes.len() == MAX_BYTES {
                        bail!("decoded prompt exceeds limit");
                    }
                    bytes.push(byte);
                }
            }
        }
        Ok(Text::from(
            core::str::from_utf8(&bytes).map_err(|_| anyhow!("partial UTF-8 token sequence"))?,
        ))
    }
}
