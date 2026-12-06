#![no_std]
#![cfg_attr(not(test), no_main)]

use core::fmt::Write as _;
use mrml_agent::Config;
use mrml_json::Value;
use mrml_runtime::{Text, Vector, mrml_format as format};

macro_rules! text_format {
    ($($argument:tt)*) => {{
        let mut output = Text::new();
        write!(output, $($argument)*).expect("MRML text allocation failed");
        output
    }};
}

#[cfg(not(test))]
mod runtime;

mrml_runtime::mrml_entrypoint!(runtime::application_main);

/// Stable, non-interactive MRML interface for ChatGPT and test harnesses.
struct Args {
    config: Config,
    require_full_gpu: bool,
    gpu_load_retries: usize,
    command: Command,
}

impl Args {
    fn try_parse_from<I, S>(arguments: I) -> core::result::Result<Self, Text>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let all = arguments
            .into_iter()
            .map(|argument| Text::from(argument.as_ref()))
            .collect::<Vector<Text>>();
        let program = all
            .first()
            .cloned()
            .unwrap_or_else(|| "mrml-machine".into());
        let command_index = all
            .iter()
            .position(|arg| matches!(arg.as_str(), "chat" | "health" | "session"))
            .ok_or_else(|| Text::from("a chat, health, or session command is required"))?;
        let mut common = Vector::from([program]);
        let mut require_full_gpu = mrml_runtime::environment_variable("MRML_REQUIRE_FULL_GPU")
            .map(|value| {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false);
        let mut gpu_load_retries = mrml_runtime::environment_variable("MRML_GPU_LOAD_RETRIES")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut index = 1;
        while index < command_index {
            match all[index].as_str() {
                "--require-full-gpu" => require_full_gpu = true,
                "--gpu-load-retries" => {
                    index += 1;
                    gpu_load_retries = all
                        .get(index)
                        .ok_or_else(|| Text::from("--gpu-load-retries requires a value"))?
                        .parse()
                        .map_err(|_| Text::from("invalid --gpu-load-retries value"))?;
                }
                value if value.starts_with("--gpu-load-retries=") => {
                    gpu_load_retries = value[19..]
                        .parse()
                        .map_err(|_| Text::from("invalid --gpu-load-retries value"))?;
                }
                _ => common.push(all[index].clone()),
            }
            index += 1;
        }
        let config = Config::try_parse_from(common)?;
        let tail = &all[command_index + 1..];
        let command = match all[command_index].as_str() {
            "health" if tail.is_empty() => Command::Health,
            "session" if tail.is_empty() => Command::Session,
            "chat" => {
                let mut prompt = None;
                let mut stdin = false;
                let mut index = 0;
                while index < tail.len() {
                    match tail[index].as_str() {
                        "--stdin" => stdin = true,
                        "--prompt" => {
                            index += 1;
                            prompt = Some(
                                tail.get(index)
                                    .ok_or_else(|| Text::from("--prompt requires a value"))?
                                    .as_str()
                                    .into(),
                            );
                        }
                        value if value.starts_with("--prompt=") => prompt = Some(value[9..].into()),
                        value => return Err(text_format!("unknown chat argument '{value}'")),
                    }
                    index += 1;
                }
                if stdin && prompt.is_some() {
                    return Err("--stdin conflicts with --prompt".into());
                }
                Command::Chat { prompt, stdin }
            }
            command => return Err(text_format!("unexpected arguments after {command}")),
        };
        Ok(Self {
            config,
            require_full_gpu,
            gpu_load_retries,
            command,
        })
    }
}

#[derive(Debug)]
enum Command {
    /// Run one prompt and emit a single JSON result record.
    Chat {
        /// Prompt text. Use --stdin to read it from standard input instead.
        prompt: Option<Text>,

        /// Read the complete prompt from standard input.
        stdin: bool,
    },

    /// Load the configured inference engine and report its health.
    Health,

    /// Process newline-delimited JSON requests while preserving conversation state.
    Session,
}

#[derive(Debug)]
enum SessionRequest {
    Chat { id: Option<Value>, prompt: Text },
    Health { id: Option<Value> },
    Reset { id: Option<Value> },
    Exit { id: Option<Value> },
}

impl SessionRequest {
    fn parse(source: &str) -> core::result::Result<Self, mrml_json::Error> {
        let value = mrml_json::parse(source)?;
        let operation = value.get("op").and_then(Value::as_str).unwrap_or("");
        let id = value.get("id").cloned().filter(|value| !value.is_null());
        Ok(match operation {
            "chat" => Self::Chat {
                id,
                prompt: value
                    .get("prompt")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        mrml_json::Error::message("chat request requires a string prompt")
                    })?
                    .into(),
            },
            "health" => Self::Health { id },
            "reset" => Self::Reset { id },
            "exit" => Self::Exit { id },
            _ => {
                return Err(mrml_json::Error::message(format!(
                    "unknown session operation '{operation}'"
                )));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_json::object;

    #[test]
    fn parses_session_chat_request() {
        let request = SessionRequest::parse(r#"{"op":"chat","id":7,"prompt":"hi"}"#).unwrap();
        assert!(
            matches!(request, SessionRequest::Chat { id, prompt } if id == Some(7usize.into()) && prompt == "hi")
        );
    }

    #[test]
    fn rejects_unknown_session_operation() {
        assert!(SessionRequest::parse(r#"{"op":"explode"}"#).is_err());
        assert!(SessionRequest::parse(r#"{"op":"chat"}"#).is_err());
    }

    #[test]
    fn local_json_preserves_machine_protocol_values_and_escaping() {
        let value = object([
            ("schema_version", 1usize.into()),
            ("type", "chat_result".into()),
            ("content", "line one\n\"line two\"".into()),
            ("ok", true.into()),
        ]);
        let encoded = mrml_json::stringify(&value);
        assert_eq!(mrml_json::parse(&encoded).unwrap(), value);
        assert!(encoded.contains(r#"line one\n\"line two\""#));
    }

    #[test]
    fn parses_strict_gpu_residency_options() {
        let args = Args::try_parse_from([
            "mrml-machine",
            "--require-full-gpu",
            "--gpu-load-retries",
            "3",
            "health",
        ])
        .unwrap();
        assert!(matches!(args.command, Command::Health));
        assert!(args.config.prompt.is_none());
        assert!(args.require_full_gpu);
        assert_eq!(args.gpu_load_retries, 3);
    }
    #[test]
    fn parses_both_chat_input_modes() {
        let inline = Args::try_parse_from(["mrml-machine", "chat", "--prompt", "hello"]).unwrap();
        assert!(
            matches!(inline.command, Command::Chat { prompt: Some(text), stdin: false } if text == "hello")
        );
        let piped = Args::try_parse_from(["mrml-machine", "chat", "--stdin"]).unwrap();
        assert!(matches!(
            piped.command,
            Command::Chat {
                prompt: None,
                stdin: true
            }
        ));
    }

    #[test]
    fn preserves_ids_on_session_control_requests() {
        assert!(
            matches!(SessionRequest::parse(r#"{"op":"health","id":"probe"}"#).unwrap(), SessionRequest::Health { id } if id == Some("probe".into()))
        );
        assert!(matches!(
            SessionRequest::parse(r#"{"op":"reset","id":null}"#).unwrap(),
            SessionRequest::Reset { id: None }
        ));
        assert!(
            matches!(SessionRequest::parse(r#"{"op":"exit","id":9}"#).unwrap(), SessionRequest::Exit { id } if id == Some(9usize.into()))
        );
    }
}
