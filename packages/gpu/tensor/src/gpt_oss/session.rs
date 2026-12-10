//! Hosted GPT-OSS conversation framing and bounded token history.

use super::{Backend, GptOssCpu, GptOssEngine, MAX_POSITIONS, ModelSize};
use crate::{error::{Result, bail}, gpt_oss_harmony::{END, Harmony, visible_text}};
use mrml_runtime::{Instant, Text, Vector};

pub struct TextRun {
    pub answer: Text,
    /// All tokens represented in the prompt, including cached history.
    pub prompt_tokens: usize,
    /// Prompt tokens actually evaluated for this reply.
    pub evaluated_prompt_tokens: usize,
    pub generated_tokens: usize,
    pub dropped_turns: usize,
    pub load_seconds: f64,
    pub first_token_seconds: f64,
    pub decode_seconds: f64,
    pub stop: &'static str,
}

/// A hosted local conversation on an explicitly selected backend. Tools,
/// persistent transcripts and remote fallback are intentionally absent.
pub struct ChatSession {
    engine: GptOssEngine,
    harmony: Harmony,
    system: Vector<u32>,
    turns: Vector<Vector<u32>>,
    max_new: usize,
    limit: usize,
    load_seconds: f64,
}

impl ChatSession {
    pub fn open(path: &str, max_new: usize, backend: Backend) -> Result<Self> {
        Self::open_with_limit(path, max_new, backend, MAX_POSITIONS)
    }

    fn open_with_limit(path: &str, max_new: usize, backend: Backend, limit: usize) -> Result<Self> {
        if !(1..=128).contains(&max_new) {
            bail!("GPT-OSS output budget must be 1-128 tokens");
        }
        let started = Instant::now();
        let mut engine = GptOssCpu::open(path)?;
        let harmony = Harmony::open(core::mem::take(&mut engine.gguf.metadata))?;
        let system = harmony.system();
        engine.prepare_backend(backend)?;
        Ok(Self {
            engine,
            harmony,
            system,
            turns: Vector::new(),
            max_new,
            limit,
            load_seconds: started.elapsed().as_secs_f64(),
        })
    }

    pub fn model_label(&self) -> &'static str {
        match self.engine.size {
            ModelSize::Small => "20B",
            ModelSize::Large => "120B",
        }
    }

    pub fn expert_placement(&self) -> (usize, usize) {
        #[cfg(feature = "cuda")]
        let resident = self.engine.gpu_expert_layers;
        #[cfg(not(feature = "cuda"))]
        let resident = 0;
        (resident, self.engine.size.layers())
    }

    pub fn load_seconds(&self) -> f64 {
        self.load_seconds
    }

    /// Context already accepted (including framing), and the context limit.
    pub fn context(&self) -> (usize, usize) {
        (
            self.system.len() + self.turns.iter().map(|turn| turn.len()).sum::<usize>(),
            self.limit,
        )
    }

    pub fn reset(&mut self) {
        self.turns.clear();
        self.engine.retain_system_prefix(self.system.len());
    }

    pub fn reply(&mut self, user: &str) -> Result<TextRun> {
        let mut next_turn = self.harmony.turn(user)?;
        // Reserve for both reply content and its closing delimiter.
        let remove = expired_turns(
            self.system.len(),
            &self.turns,
            next_turn.len(),
            self.max_new + 1,
            self.limit,
        )?;
        let mut prompt = self.system.clone();
        for turn in &self.turns[remove..] {
            prompt.extend(turn.iter().copied());
        }
        let prefix_len = prompt.len();
        prompt.extend(next_turn.iter().copied());
        if remove != 0 {
            // Only the static system prefix still occupies the same positions.
            self.engine.retain_system_prefix(self.system.len());
        }
        let cached = self.engine.position;
        debug_assert!(cached <= prefix_len);
        let evaluated = &prompt[cached..];
        let response = generate_reply(
            &mut self.engine,
            &self.harmony,
            evaluated,
            &mut next_turn,
            self.max_new,
        );
        let (bytes, generated_tokens, first_token_seconds, decode_seconds, stop) = match response {
            Ok(reply) => reply,
            Err(err) => {
                // No failed turn is committed. The next reply can rebuild the
                // previous transcript from the retained tokens, without a reload.
                self.engine.retain_system_prefix(self.system.len());
                return Err(err);
            }
        };
        next_turn.push(END);
        for _ in 0..remove {
            self.turns.remove(0);
        }
        self.turns.push(next_turn);
        Ok(TextRun {
            answer: visible_text(&bytes),
            prompt_tokens: prompt.len(),
            evaluated_prompt_tokens: evaluated.len(),
            generated_tokens,
            dropped_turns: remove,
            load_seconds: self.load_seconds,
            first_token_seconds,
            decode_seconds,
            stop,
        })
    }
}

type Generated = (Vector<u8>, usize, f64, f64, &'static str);
fn generate_reply(
    engine: &mut GptOssEngine,
    harmony: &Harmony,
    evaluated: &[u32],
    turn: &mut Vector<u32>,
    budget: usize,
) -> Result<Generated> {
    let started = Instant::now();
    let mut next = engine.next_from(evaluated)?;
    let first = started.elapsed().as_secs_f64();
    let decode = Instant::now();
    let mut generated = 0;
    let mut bytes = Vector::new();
    let mut stop = "limit";
    for i in 0..budget {
        if !harmony.piece(next, &mut bytes)? {
            stop = "end";
            break;
        }
        turn.push(next);
        generated += 1;
        if i + 1 < budget {
            next = engine.next_from(&[next])?;
        }
    }
    // The closing token (and on a budget stop, the last response token)
    // remains in the transcript. The next turn evaluates this pending suffix.
    Ok((
        bytes,
        generated,
        first,
        decode.elapsed().as_secs_f64(),
        stop,
    ))
}

pub(super) fn expired_turns(
    system: usize,
    turns: &[Vector<u32>],
    next: usize,
    reserve: usize,
    limit: usize,
) -> Result<usize> {
    let required = system + next + reserve;
    if required > limit {
        bail!(
            "GPT-OSS message and reply budget exceed the context limit; shorten the message or lower the output budget"
        );
    }
    let mut occupied = required + turns.iter().map(|turn| turn.len()).sum::<usize>();
    let mut remove = 0;
    for turn in turns {
        if occupied <= limit {
            break;
        }
        occupied -= turn.len();
        remove += 1;
    }
    Ok(remove)
}

/// A one-shot CPU run with the original context ceiling.
pub fn run_text(path: &str, prompt: &str, max_new: usize) -> Result<TextRun> {
    run_text_with_backend(path, prompt, max_new, Backend::Cpu)
}

pub fn run_text_with_backend(
    path: &str,
    prompt: &str,
    max_new: usize,
    backend: Backend,
) -> Result<TextRun> {
    ChatSession::open_with_limit(path, max_new, backend, 256)?.reply(prompt)
}
