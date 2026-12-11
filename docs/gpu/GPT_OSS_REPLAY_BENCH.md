# Reproducing the GPT-OSS 20B chat replay comparison

The chat replay test compares two backends from the same revision, not accumulated speedups
from successive builds. It uses the checksum-pinned 20B MXFP4 GGUF in the
[model guide](GPT_OSS_CPU.md), an RTX 5070 Ti, and 64 generated tokens per turn.
Each fixture drops the oldest turn and rebuilds retained history once.
The measured turns evaluated 832 or 855 prompt tokens.

## Windows measurement

At revision [7f6d2287](https://github.com/mitchellmachine/mrml/commit/7f6d2287d763ed7381b2a259d2d3261fdb9da954),
there were six order-alternated pairs, three per fixture. Each arm ran as a
fresh process with the same model and fixture. OS file caches were not flushed.

| Rollover metric | Regular CUDA median | Paired CUDA median | Median saving within a pair |
| --- | ---: | ---: | ---: |
| Full reply ready, excluding model load and stdout | 4.693 s | 2.974 s | 1.717 s (36.6%) |
| First generated token inside the engine | 4.287 s | 2.568 s | 1.718 s (40.0%) |

All 60 replies matched byte for byte, and generated counts, stop reasons,
and history drops matched. On the 54 turns that did not rebuild history,
the median full-reply times were 0.763 s and 0.607 s, respectively.
The stock CLI prints only after the full reply
is ready. The first-token field is internal engine time, not streaming
latency. The change primarily reduces prompt processing time; token
generation speed is not materially different.

## Decode throughput against llama.cpp

On December 10, 2026, we tested the packaged Windows MRML CLI from
[0f048ec5](https://github.com/mitchellmachine/mrml/commit/0f048ec50ab64c43184446544fc78fdfa84c6f81)
against `llama-completion` build 13098 (`7b9a6d7ec`, CUDA). Both ran on a
GeForce RTX 5070 Ti (16 GB, driver 621.47) with the same checksum-pinned
GPT-OSS 20B MXFP4 GGUF, a 1,024-token context, FP32 KV cache, and greedy
generation. Three rounds per prompt rotated the three arms across
fresh processes. OS file caches were not flushed.

| Prompt | Input tokens | MRML CUDA | MRML paired CUDA | llama.cpp CUDA |
| --- | ---: | ---: | ---: | ---: |
| Water cycle | 55 | 175.9 | 158.8 | 231.4 |
| Tides | 69 | 175.4 | 175.2 | 234.5 |
| All six rounds | | 175.4 | 175.2 | 234.5 |

All values are median decode tokens/s. Each run generated 128 tokens;
divide the 127 steps after the first token by their measured decode time
(`decode_seconds` in MRML, `eval time` in llama.cpp). Neither prompt
evaluation nor model load is in that rate. The two MRML backends
produced identical reply bytes in these runs. llama.cpp produced
different text, so this is a throughput comparison, not an output
quality or numerical-equivalence test. Vulkan was not remeasured.

Use these two prompt texts, separately:

```text
Explain the water cycle in detail, including each major stage and its role.
Explain clearly how the Moon causes tides on Earth. Compare spring and neap tides, and give a practical example for someone planning a coastal hike.
```

For each `$prompt`, substitute your verified local file for `$model` and
run the following. Save the llama.cpp prompt without a BOM or trailing
newline. Alternate which executable runs first between rounds.

```powershell
mrml-cli gpt-oss $model $prompt 128 --backend cuda
mrml-cli gpt-oss $model $prompt 128 --backend cuda-paired

$frame = "You are ChatGPT, a large language model trained by OpenAI.`nReasoning: low`n`n# Valid channels: analysis, final."
$frame = "<|start|>system<|message|>${frame}<|end|><|start|>user<|message|>${prompt}<|end|><|start|>assistant<|channel|>final<|message|>"
Set-Content -LiteralPath .\gpt-oss-prompt.txt -Value $frame -Encoding ascii -NoNewline
llama-completion --offline -m $model -f .\gpt-oss-prompt.txt --no-conversation `
  --no-display-prompt --verbose-prompt --perf --seed 1 --temp 0 -n 128 --device CUDA0 -ngl all `
  --fit off -c 1024 -np 1 -ctk f32 -ctv f32 --no-warmup --log-colors off
```

## Run it

Follow [Getting Started](../human/GETTING_STARTED.md) to configure Oracle 6
and build the MRML tool. Then run
`.\target\debug\mrml.exe build org.mrml.app.cli --target windows --release`,
which also builds the CUDA tensor library. Save the Rust block below as
`compare-chat.rs`; it uses only MRML's public chat API. Save the fixtures
without line wrapping. Then run the following in PowerShell from the
repository root. Substitute the path to your verified local GGUF.

```powershell
$deps = (Resolve-Path 'target/mrml-native/windows/release').Path
rustc --crate-name compare_gpt20_chat --edition 2024 --target x86_64-pc-windows-gnullvm `
  -C panic=abort -C opt-level=3 -C lto=thin -C codegen-units=1 -D warnings `
  -L "dependency=$deps" --extern "mrml_tensor=$deps/libmrml_tensor__cuda.rlib" `
  -o .\compare-chat.exe .\compare-chat.rs
if ($LASTEXITCODE -ne 0) { throw 'Benchmark runner build failed' }

$model = (Resolve-Path '.\gpt-oss-20b-MXFP4.gguf').Path
foreach ($fixture in 'archive', 'tides') {
  foreach ($pair in 0..2) {
    $order = if (($pair -eq 1) -xor ($fixture -eq 'tides')) {
      @('cuda-paired', 'cuda')
    } else { @('cuda', 'cuda-paired') }
    foreach ($mode in $order) {
      $stem = "$fixture-$pair-$mode"
      $proc = Start-Process -FilePath '.\compare-chat.exe' `
        -ArgumentList ('"'+$model+'" '+$mode) -WindowStyle Hidden -Wait -PassThru `
        -RedirectStandardInput "$fixture.txt" -RedirectStandardOutput "$stem.out" `
        -RedirectStandardError "$stem.metrics"
      if ($proc.ExitCode -ne 0) { throw "Benchmark failed: $stem" }
    }
    $a = (Get-FileHash "$fixture-$pair-cuda.out").Hash
    $b = (Get-FileHash "$fixture-$pair-cuda-paired.out").Hash
    if ($a -ne $b) { throw "Replies differ: $fixture pair $pair" }
  }
}
```

Filter the metrics to each fixture's single `dropped=1` turn. Subtract
the paired time from the ordinary time in each pair, then take the
median of the six differences. Calculate percentages within each pair.
Keep `LOAD` and `decode` separate from the user-facing `full_reply`
measurement; check the output hashes and match the counts and stops too.

### Causal attention tiling

To measure the later attention optimization on its own, use the same
fixtures and CUDA paired backend in both arms, compiling the control at
revision 90c4cde8 and the candidate at the revision under review. Do not
compare it to ordinary CUDA and call the difference an attention-only gain.

One launch now rotates and writes distinct KV positions for the tile;
the next computes separate query rows against their own causal bounds.
Changing when a future key is written does not let an earlier query read
it. This removes 1,488 graph nodes per full 16-token tile and 720 per
8-token tile across 24 layers. The existing per-query math is unchanged.
The focused device test uses distinct values in later rows and checks
both full and 128-token sliding attention, at both tile widths, and
the isolation of each row's numerical error flag. These are measurements
and tests of the hosted CUDA backend, not of the native MRML graphics API.

### Rust runner


```rust
use std::io::{self, BufRead};
use std::time::Instant;
use mrml_tensor::gpt_oss::{Backend, ChatSession};

fn main() {
    let mut args = std::env::args().skip(1);
    let model = args.next().expect("model path");
    let mode = args.next().expect("cuda or cuda-paired");
    let backend = match mode.as_str() {
        "cuda" => Backend::Cuda,
        "cuda-paired" => Backend::CudaPaired,
        _ => panic!("unknown backend"),
    };
    assert!(args.next().is_none(), "expected only model and backend");
    let start = Instant::now();
    let mut chat = ChatSession::open(&model, 64, backend).expect("open cached local model");
    eprintln!("LOAD mode={} open_seconds={:.9}", mode, start.elapsed().as_secs_f64());
    let mut turn = 0;
    for line in io::stdin().lock().lines() {
        let line = line.expect("fixture line");
        match line.trim() {
            "" | "/help" | "/context" => {}
            "/exit" | "/quit" => break,
            "/reset" => chat.reset(),
            prompt => {
                let start = Instant::now();
                let reply = chat.reply(prompt).expect("local fixture reply");
                let full = start.elapsed().as_secs_f64();
                eprintln!(
                    "MATCH mode={} turn={} logical={} evaluated={} generated={} dropped={} engine_first={:.9} full_reply={:.9} decode={:.9} stop={}",
                    mode, turn, reply.prompt_tokens, reply.evaluated_prompt_tokens,
                    reply.generated_tokens, reply.dropped_turns, reply.first_token_seconds,
                    full, reply.decode_seconds, reply.stop
                );
                println!("{}", reply.answer);
                turn += 1;
            }
        }
    }
}
```

### Archive fixture (`archive.txt`)

```text
Give a detailed, 500-word explanation of how an archive can preserve a map and still provide the latest usable edition, with examples.
/context
/reset
Design a library exhibit about how people keep maps and notes useful over many years. Explain the difference between a reference copy, a working copy, and a copy kept off site. Discuss what changes when many volunteers need to update the same file, and give examples suitable for a community group with a small budget. Give a thorough walkthrough in no fewer than six paragraphs.
Now write an exhibit panel about a label that lists the author, source, date, and version of a public trail map. The map may be corrected after a bridge closes or a route changes. Explain why the original issue and the correction both matter, and what information a visitor needs to decide which edition to use. Add a worked example and explain the tradeoffs in at least six paragraphs.
Describe the process of making archive records searchable to visitors who just know the name of a park. Include locally known names, alternate spellings, landmarks, a date range, and a path by which visitors can give the archivist feedback about a missed match. Explain both accessibility and privacy implications of searchable labels and give concrete examples in at least six paragraphs.
Write a chapter on organizing a desk with paper records and digital records. A tool can run out of space, an old link can disappear, and two printed maps can appear to say different things. Keep the proposed system small enough for a volunteer to use for an hour on Saturday. Give a realistic example, explain routine maintenance, and include several pitfalls in at least six paragraphs.
Compare three archive jobs: preserving a scale drawing, keeping a log of changes, and helping a visitor find the most useful recent copy. These tasks need different information and may have different audiences. Describe an example workflow for a small library that lends GPS devices and paper maps, using practical language and at least six paragraphs.
/context
Give a detailed, 500-word explanation of how an archive can preserve a map and still provide the latest usable edition, with examples.
/context
Give a detailed, 500-word explanation of how an archive can preserve a map and still provide the latest usable edition, with examples.
/context
A storage room has a damp atlas, unlabeled slides, and a faded inventory of lanterns. Describe how a small archive could catalog these without losing the original order; explain in two sentences.
/context
/reset
/context
Give a detailed, 500-word explanation of how an archive can preserve a map and still provide the latest usable edition, with examples.
/context
/quit
```

### Tides fixture (`tides.txt`)

```text
Write a detailed, 500-word explanation of how the tides work, with examples and clear transitions.
/context
/reset
We are writing a practical guide for a town on a tidal river. Its harbor has a floating dock, a pedestrian bridge, several ramps, and mudflats at low water. Flooding during storms can close trails and make the ramps slippery. Volunteers need plain, actionable explanations for families and people who have never been near a tidal river. Explain what residents should watch for, with examples, in at least six paragraphs.
For the next guide chapter, imagine a person who checks the high-tide time at the harbor but is walking farther up the estuary. The water level may peak later upstream. Wind, river discharge, narrow channels, and the shape of the shore can matter as well. Fixed schedules are useful but not a promise of local conditions. Explain the difference between the predicted water level, measured water level, and current in at least six paragraphs.
Our field notes describe three mornings in late autumn. On the first morning a strong offshore wind exposed the lower rocks. On the second morning a low pressure system and a persistent onshore wind left waves breaking over the seawall. On the third morning heavy rain made the upstream creek run swiftly. The notes use the same time zone and the same station. Explain which measurements would help separate these effects, with examples, in at least six paragraphs.
The guide will also include an example of how to build a simple observation record. Record the station name, local date, exact time, visible reference point, wind direction, approximate wind strength, rain since yesterday, and a note on whether waves reached the path. Use a stable reference without approaching water or entering tidal mud. Describe an example record and explain how to spot a pattern across several weeks, in at least six paragraphs.
The final chapter will compare a harbor, tidal river, and open beach. Each has a different shoreline, and some places experience one large daily high water while others see two. Our audience wants to understand what changes between a sheltered dock and a surf zone, and how to decide when to turn back. Explain how you would write clear guidance without assuming the reader has nautical experience, in at least six paragraphs.
/context
Write a detailed, 500-word explanation of how the tides work, with examples and clear transitions.
/context
Write a detailed, 500-word explanation of how the tides work, with examples and clear transitions.
/context
Write a detailed, 500-word explanation of how the tides work, with examples and clear transitions.
/context
/reset
/context
Write a detailed, 500-word explanation of how the tides work, with examples and clear transitions.
/context
/quit
```
