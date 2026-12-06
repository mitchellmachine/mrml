use core::fmt::Write as _;
use super::{Args, Command, SessionRequest};

use mrml_agent::client::StreamEvent;
use mrml_agent::{Config, MrmlAgent};
use mrml_error::{Context, Result};
use mrml_json::{Value, object};
use mrml_runtime::{
    Shared, SpinMutex, Text, Vector, mrml_eprintln as eprintln, mrml_format as format,
    mrml_println as println,
};

const RECORD_PREFIX: &str = "MRML_MACHINE_JSON=";

impl Args {
    pub(super) fn parse() -> Self {
        let arguments = mrml_runtime::command_arguments();
        if arguments
            .iter()
            .any(|argument| argument == "--help" || argument == "-h")
        {
            println!(
                "Usage: mrml-machine [OPTIONS] <chat|health|session>\n\n{}",
                Config::help()
            );
            mrml_agent::tools::platform::exit_process(0);
        }
        if arguments
            .iter()
            .any(|argument| argument == "--version" || argument == "-V")
        {
            println!("{}", env!("CARGO_PKG_VERSION"));
            mrml_agent::tools::platform::exit_process(0);
        }
        match Self::try_parse_from(arguments) {
            Ok(args) => args,
            Err(error) => {
                eprintln!("error: {error}\n\nUsage: mrml-machine [OPTIONS] <chat|health|session>");
                mrml_agent::tools::platform::exit_process(2);
            }
        }
    }
}

fn load_agent_with_residency_policy(args: &Args) -> Result<MrmlAgent> {
    let strict = args.require_full_gpu || args.gpu_load_retries > 0;
    for attempt in 0..=args.gpu_load_retries {
        let agent = MrmlAgent::new(args.config.clone());
        match agent.gpu_layer_residency() {
            Some((resident, total)) if resident == total => return Ok(agent),
            Some(_) if !strict => return Ok(agent),
            Some((resident, total)) => {
                let reason =
                    format!("only {resident}/{total} transformer layers are fully GPU-resident");
                if attempt == args.gpu_load_retries {
                    mrml_error::bail!(
                        "GPU residency requirement failed after {} load attempt(s): {reason}. Close other GPU applications or reduce context/cache memory, then retry",
                        attempt + 1
                    );
                }
                eprintln!(
                    "[mrml-machine] Load attempt {} rejected: {reason}; releasing the model and retrying",
                    attempt + 1
                );
            }
            None if !strict => return Ok(agent),
            None => {
                if attempt == args.gpu_load_retries {
                    mrml_error::bail!(
                        "GPU residency requirement failed after {} load attempt(s): no CUDA model engine was loaded. Verify --features cuda, --backend cuda, and the model path",
                        attempt + 1
                    );
                }
                eprintln!(
                    "[mrml-machine] Load attempt {} did not create a CUDA model engine; retrying",
                    attempt + 1
                );
            }
        }
        drop(agent);
        #[cfg(feature = "cuda")]
        mrml_agent::clear_cuda_allocation_pool();
        mrml_agent::tools::platform::sleep_millis(500);
    }
    unreachable!()
}

#[derive(Debug)]
struct ToolEvent {
    name: Text,
    result: Text,
}

#[derive(Debug, Default)]
struct TurnMetrics {
    token_count: Option<usize>,
    generation_seconds: Option<f64>,
    tokens_per_second: Option<f64>,
    wall_seconds: f64,
}

#[derive(Debug, Default)]
struct TurnCapture {
    tools: Vector<ToolEvent>,
    finish_reason: Option<Text>,
    token_count: Option<usize>,
    generation_seconds: Option<f64>,
    tokens_per_second: Option<f64>,
}

fn emit(value: Value) -> Result<()> {
    println!("{RECORD_PREFIX}{}", mrml_json::stringify(&value));
    Ok(())
}

async fn run_chat(agent: &mut MrmlAgent, prompt: &str, id: Option<Value>) -> Result<Value> {
    let capture = Shared::new(SpinMutex::new(TurnCapture::default()));
    let event_capture = capture.clone();
    let started = mrml_agent::tools::platform::monotonic_timestamp_nanos();
    let (content, reasoning) = agent
        .process_user_request_stream(prompt, move |event| {
            let mut state = event_capture.lock();
            match event {
                StreamEvent::ToolExecuted { name, result } => {
                    state.tools.push(ToolEvent {
                        name: name.as_str().into(),
                        result: result.as_str().into(),
                    });
                }
                StreamEvent::Metrics {
                    token_count,
                    elapsed_secs,
                    tokens_per_sec,
                } => {
                    state.token_count = Some(token_count);
                    state.generation_seconds = Some(elapsed_secs);
                    state.tokens_per_second = Some(tokens_per_sec);
                }
                StreamEvent::Finish(reason) => state.finish_reason = Some(reason.as_str().into()),
                StreamEvent::Reasoning(_)
                | StreamEvent::Content(_)
                | StreamEvent::ToolCallAssembled(_) => {}
            }
        })
        .await?;
    let mut state = capture.lock();
    let metrics = TurnMetrics {
        token_count: state.token_count,
        generation_seconds: state.generation_seconds,
        tokens_per_second: state.tokens_per_second,
        wall_seconds: mrml_agent::tools::platform::monotonic_timestamp_nanos()
            .saturating_sub(started) as f64
            / 1_000_000_000.0,
    };

    let tools = core::mem::take(&mut state.tools)
        .into_iter()
        .map(|tool| {
            object([
                ("name", Value::text(tool.name)),
                ("result", Value::text(tool.result)),
            ])
        })
        .collect();
    Ok(object([
        ("schema_version", 1usize.into()),
        ("type", "chat_result".into()),
        ("id", id.into()),
        ("ok", true.into()),
        ("content", Value::text(content)),
        ("reasoning", Value::text(reasoning)),
        ("tool_events", Value::Array(tools)),
        (
            "finish_reason",
            Value::optional_text(state.finish_reason.clone()),
        ),
        (
            "metrics",
            object([
                ("token_count", metrics.token_count.into()),
                ("generation_seconds", metrics.generation_seconds.into()),
                ("tokens_per_second", metrics.tokens_per_second.into()),
                ("wall_seconds", metrics.wall_seconds.into()),
            ]),
        ),
    ]))
}

async fn health(agent: &MrmlAgent, id: Option<Value>) -> Value {
    match agent.health_check().await {
        Ok(message) => object([
            ("schema_version", 1usize.into()),
            ("type", "health_result".into()),
            ("id", id.into()),
            ("ok", true.into()),
            ("message", Value::text(message)),
        ]),
        Err(error) => object([
            ("schema_version", 1usize.into()),
            ("type", "health_result".into()),
            ("id", id.into()),
            ("ok", false.into()),
            ("error", Value::text(text_format!("{error}"))),
        ]),
    }
}

async fn run_session(mut agent: MrmlAgent) -> Result<()> {
    emit(object([
        ("schema_version", 1usize.into()),
        ("type", "ready".into()),
        ("ok", true.into()),
        ("protocol", "mrml-machine-jsonl-v1".into()),
    ]))?;

    while let Some(line) = mrml_runtime::read_stdin_line()
        .map_err(|_| mrml_error::anyhow!("failed reading session input"))?
    {
        if line.trim().is_empty() {
            continue;
        }
        let request = match SessionRequest::parse(&line) {
            Ok(request) => request,
            Err(error) => {
                emit(object([
                    ("schema_version", 1usize.into()),
                    ("type", "error".into()),
                    ("ok", false.into()),
                    ("error", "invalid_request".into()),
                    ("message", Value::text(text_format!("{error}"))),
                ]))?;
                continue;
            }
        };

        let response = match request {
            SessionRequest::Chat { id, prompt } => run_chat(&mut agent, &prompt, id).await,
            SessionRequest::Health { id } => Ok(health(&agent, id).await),
            SessionRequest::Reset { id } => {
                agent.reset_context();
                Ok(object([
                    ("schema_version", 1usize.into()),
                    ("type", "reset_result".into()),
                    ("id", id.into()),
                    ("ok", true.into()),
                ]))
            }
            SessionRequest::Exit { id } => {
                emit(object([
                    ("schema_version", 1usize.into()),
                    ("type", "exit_result".into()),
                    ("id", id.into()),
                    ("ok", true.into()),
                ]))?;
                break;
            }
        };

        match response {
            Ok(value) => emit(value)?,
            Err(error) => emit(object([
                ("schema_version", 1usize.into()),
                ("type", "error".into()),
                ("ok", false.into()),
                ("error", "operation_failed".into()),
                ("message", Value::text(text_format!("{error}"))),
            ]))?,
        }
    }
    Ok(())
}

pub(super) fn application_main() -> Result<()> {
    mrml_tools::block_on(async_main())
}

async fn async_main() -> Result<()> {
    let mut args = Args::parse();
    args.config.prompt = None;
    let mut agent = load_agent_with_residency_policy(&args)?;
    agent.init_mcp_servers().await?;

    match args.command {
        Command::Chat { prompt, stdin } => {
            let prompt = if stdin {
                mrml_runtime::read_stdin_to_end()
                    .map_err(|_| mrml_error::anyhow!("failed reading prompt from stdin"))?
            } else {
                prompt.context("chat requires --prompt or --stdin")?
            };
            emit(run_chat(&mut agent, &prompt, None).await?)
        }
        Command::Health => emit(health(&agent, None).await),
        Command::Session => run_session(agent).await,
    }
}
