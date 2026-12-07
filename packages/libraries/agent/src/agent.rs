use mrml_error::Result;
use mrml_runtime::{
    Text, Vector, mrml_eprintln as eprintln, mrml_format as format, mrml_print as print,
    mrml_println as println,
};
use mrml_terminal_style::Colorize;

use crate::client::{ChatMessage, MrmlClient, StreamEvent};
use crate::config::{AgentMode, Config};
use crate::markdown::print_rich_markdown;
use crate::rules::WorkspaceRules;
use crate::tools::ToolRegistry;
use mrml_tools::Tool as _;

#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionState {
    pub mode: AgentMode,
    pub messages: Vector<ChatMessage>,
}

pub struct MrmlAgent {
    config: Config,
    client: MrmlClient,
    registry: ToolRegistry,
    history: Vector<ChatMessage>,
    workspace_rules: WorkspaceRules,
}

fn requests_live_local_time(input: &str) -> bool {
    let normalized = Text::from(input.trim()).to_ascii_lowercase();
    normalized.contains("what time is it")
        || normalized.contains("what's the time")
        || normalized.contains("current time")
        || normalized.contains("tell me the time")
        || normalized.contains("time right now")
}

fn explicitly_requested_command(input: &str) -> Option<&str> {
    let command = input.strip_prefix("/run ")?.trim();
    (!command.is_empty()).then_some(command)
}

fn model_may_call_tool(name: &str) -> bool {
    matches!(name, "view_file" | "list_dir" | "grep_search")
}

fn system_message(config: &Config) -> ChatMessage {
    ChatMessage::system(
        config
            .system_prompt
            .clone()
            .unwrap_or_else(|| config.get_system_prompt(config.mode)),
    )
}

impl MrmlAgent {
    pub fn new(config: Config) -> Self {
        let client = MrmlClient::with_config(&config);
        let registry = ToolRegistry::new();
        let workspace_rules = WorkspaceRules::discover(&config.workspace_root);

        let history = [system_message(&config)].into_iter().collect();

        crate::tools::media::set_speech_enabled(false);

        Self {
            config,
            client,
            registry,
            history,
            workspace_rules,
        }
    }

    pub fn toggle_speech(&mut self) -> bool {
        let current = crate::tools::media::is_speech_enabled();
        let new_state = !current;
        crate::tools::media::set_speech_enabled(new_state);
        new_state
    }

    pub fn is_speech_enabled(&self) -> bool {
        crate::tools::media::is_speech_enabled()
    }

    pub fn get_mode(&self) -> AgentMode {
        self.config.mode
    }

    pub fn set_mode(&mut self, mode: AgentMode) {
        self.config.mode = mode;
        self.client
            .set_thinking_enabled(crate::client::thinking_enabled_for_mode(mode));
        println!("Switched to mode: {}", format!("{}", mode).cyan());
        self.reset_context();
    }

    pub fn reset_context(&mut self) {
        self.history = [system_message(&self.config)].into_iter().collect();
        println!("{}", "Context cleared.".green());
    }

    async fn dispatch_model_tool(&self, name: &str, args: serde_json::Value) -> Result<Text> {
        if !model_may_call_tool(name) {
            return Err(mrml_tools::tool_error(
                "This tool requires an explicit user action outside model dispatch",
            ));
        }
        let tool = self
            .registry
            .get(name)
            .ok_or_else(|| mrml_tools::tool_error("Unknown tool"))?;
        tool.execute(&self.config.workspace_root, args).await
    }

    async fn execute_user_tool<'a>(&self, request: &'a str) -> Result<(&'a str, Text)> {
        let (name, arguments) = request.split_once(' ').ok_or_else(|| {
            mrml_tools::tool_error("Use /tool followed by a tool name and a JSON object")
        })?;
        let arguments: serde_json::Value = serde_json::from_str(arguments)?;
        let tool = self
            .registry
            .get(name)
            .ok_or_else(|| mrml_tools::tool_error("Unknown tool"))?;
        let result = tool.execute(&self.config.workspace_root, arguments).await?;
        Ok((name, result))
    }

    async fn handle_local_request<'a>(
        &self,
        input: &'a str,
    ) -> Result<Option<(Option<&'a str>, Text)>> {
        if let Some(command) = explicitly_requested_command(input) {
            let args = serde_json::json!({ "command_line": (command) });
            let result = mrml_tools::editor::RunCommandTool::user_authorized()
                .execute(&self.config.workspace_root, args)
                .await?;
            return Ok(Some((Some("run_command"), result)));
        }
        if let Some(request) = input.strip_prefix("/tool ") {
            let (name, result) = self.execute_user_tool(request).await?;
            return Ok(Some((Some(name), result)));
        }
        if requests_live_local_time(input) {
            let timestamp = crate::platform::local_timestamp_string();
            return Ok(Some((
                None,
                format!("The current local time is **{timestamp}**."),
            )));
        }
        Ok(None)
    }

    pub fn get_rules(&self) -> &WorkspaceRules {
        &self.workspace_rules
    }

    pub fn get_client_arc(&self) -> mrml_runtime::Shared<MrmlClient> {
        mrml_runtime::Shared::new(self.client.clone())
    }

    pub fn loaded_rules_count(&self) -> usize {
        self.workspace_rules.rule_sources.len()
    }

    pub async fn health_check(&self) -> Result<mrml_runtime::Text> {
        self.client.health_check().await
    }

    pub async fn init_mcp_servers(&mut self) -> Result<()> {
        for server_cmd in &self.config.mcp_servers {
            let parts: Vector<&str> = server_cmd.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let program = parts[0];
            let args = &parts[1..];
            println!("🔌 Connecting to MCP Server: {}...", server_cmd.cyan());
            match crate::tools::mcp::McpClient::spawn(program, args).await {
                Ok(client) => match crate::tools::mcp::McpClient::list_tools(&client).await {
                    Ok(tools) => {
                        println!(
                            "   Loaded {} MCP tool(s):",
                            format!("{}", tools.len()).bright_green().bold()
                        );
                        for t in tools {
                            println!(
                                "     - {} ({})",
                                t.name().bright_cyan(),
                                t.description().dimmed()
                            );
                            self.registry.register(t);
                        }
                    }
                    Err(e) => eprintln!("   Failed to list MCP tools: {}", e),
                },
                Err(e) => eprintln!("   Failed to spawn MCP client: {}", e),
            }
        }
        Ok(())
    }

    pub fn has_model_loaded(&self) -> bool {
        self.client.has_engine()
    }

    pub fn gpu_layer_residency(&self) -> Option<(usize, usize)> {
        self.client.gpu_layer_residency()
    }

    pub fn get_config(&self) -> &Config {
        &self.config
    }

    pub fn reload_model(&mut self, model_path: &str) -> Result<()> {
        let n_layers = self.config.n_gpu_layers.unwrap_or(-1);
        let backend_str = format!("{}", self.config.backend);
        let engine = mrml_model::ModelEngine::new(
            model_path,
            n_layers,
            self.config.ctx_size,
            &self.config.cache_type_k,
            &self.config.cache_type_v,
            Some(&backend_str),
        )
        .map_err(mrml_error::Error::with_source)?;
        self.client = crate::client::MrmlClient::with_engine(
            mrml_runtime::Shared::new(engine),
            self.config.system_prompt.as_deref().map(Into::into),
            crate::client::thinking_enabled_for_mode(self.config.mode),
        );
        self.config.model = model_path.into();
        Ok(())
    }

    pub async fn load_hf_model<F>(&mut self, spec_str: &str, progress_cb: F) -> Result<()>
    where
        F: FnMut(&str, f32, usize, usize) + Send + 'static,
    {
        let spec = crate::hf::HfModelSpec::parse(spec_str)?;
        let files = crate::hf::resolve_or_fetch_hf_model(&spec, progress_cb).await?;
        self.reload_model(&files.primary_entry_file)?;
        self.config.hf = Some(spec_str.into());
        Ok(())
    }

    pub fn switch_backend(&mut self, backend: crate::config::BackendChoice) -> Result<()> {
        self.config.backend = backend;
        let model_path = if let Some(hf_spec_str) = &self.config.hf {
            crate::client::find_model_file(hf_spec_str)
                .or_else(|| crate::client::find_model_file(&self.config.model))
        } else {
            crate::client::find_model_file(&self.config.model)
        };
        if let Some(path) = model_path {
            self.reload_model(&path)?;
        }
        Ok(())
    }

    pub fn set_generation_settings(&mut self, temperature: Option<f32>, max_tokens: Option<u32>) {
        if let Some(temperature) = temperature {
            self.config.temperature = temperature.clamp(0.0, 2.0);
        }
        if let Some(max_tokens) = max_tokens {
            self.config.max_tokens = max_tokens.clamp(1, 32_768);
        }
    }

    pub fn estimated_tokens(&self) -> usize {
        let mut total_chars = 0;
        for msg in &self.history {
            if let Some(text) = msg.get_text_content() {
                total_chars += text.len();
            }
            if let Some(tool_calls) = &msg.tool_calls {
                for tc in tool_calls {
                    total_chars += tc.function.name.len() + tc.function.arguments.len();
                }
            }
        }
        total_chars / 4
    }

    pub fn estimate_tokens(&self) -> usize {
        self.estimated_tokens()
    }

    pub fn print_status(&self) {
        println!("\n{}", "=== MRML AGENT SYSTEM TELEMETRY ===".bold().cyan());
        println!(
            " Mode           : {}",
            format!("{}", self.config.mode).bright_yellow().bold()
        );
        println!(
            " Speech Output  : {}",
            if self.is_speech_enabled() {
                "Enabled".green()
            } else {
                "Disabled".dimmed()
            }
        );
        println!(
            " Server URL     : {}",
            self.config.server_url.bright_green()
        );
        println!(" Model          : {}", self.config.model.bright_white());
        println!(
            " Workspace Root : {}",
            self.config.workspace_root.bright_cyan()
        );
        println!(
            " Current Tokens : ~{} (max: {})",
            format!("{}", self.estimated_tokens()).bold(),
            self.config.max_context_tokens
        );
        println!(" History Messages: {}", self.history.len());
        println!(" Registered Tools: {}", self.registry.definitions().len());
        println!(" Loaded Rules   : {}", self.loaded_rules_count());
        for src in &self.workspace_rules.rule_sources {
            println!("   - {}", src);
        }
        println!("====================================\n");
    }

    pub async fn compact_context(&mut self, target_threshold: usize) -> Result<()> {
        println!("{}", "Compacting context...".yellow());
        let current_tokens = self.estimated_tokens();
        if current_tokens < target_threshold && self.history.len() <= 4 {
            println!(
                "Context token count (~{}) is below threshold.",
                current_tokens
            );
            return Ok(());
        }

        let system_msg = self.history.first().cloned();
        let recent_msgs: Vector<ChatMessage> =
            self.history.iter().rev().take(4).rev().cloned().collect();

        let mut summary_req_msgs = Vector::new();
        summary_req_msgs.push(ChatMessage::system(
            "Summarize the conversation history concisely, retaining essential context, task goals, decisions, and file paths.",
        ));

        for msg in &self.history[1..self.history.len().saturating_sub(4)] {
            summary_req_msgs.push(msg.clone());
        }

        let req = crate::client::ChatCompletionRequest {
            model: self.config.model.as_str().into(),
            messages: summary_req_msgs.into_iter().collect(),
            tools: None,
            tool_choice: None,
            temperature: Some(0.3),
            max_tokens: Some(1024),
            stream: Some(false),
        };

        match self.client.send_completion(&req).await {
            Ok(resp) => {
                if let Some(choice) = resp.choices.first() {
                    if let Some(summary_text) = choice.message.get_text_content() {
                        let summary_msg = ChatMessage::assistant(
                            Some(format!("[COMPACTED CONTEXT SUMMARY]:\n{}", summary_text)),
                            None,
                        );

                        let mut new_history = Vector::new();
                        if let Some(sys) = system_msg {
                            new_history.push(sys);
                        }
                        new_history.push(summary_msg);
                        new_history.extend(recent_msgs);

                        self.history = new_history.into_iter().collect();
                        println!(
                            "Context compacted successfully! New token count: ~{}",
                            self.estimated_tokens()
                        );
                        return Ok(());
                    }
                }
            }
            Err(e) => {
                println!("{}: {}", "Auto-compaction failed, keeping history".red(), e);
            }
        }
        Ok(())
    }

    pub fn save_session(&self, name: &str) -> Result<mrml_runtime::Text> {
        validate_session_name(name)?;
        let sessions_dir = mrml_runtime::join_path(
            &mrml_runtime::join_path(&self.config.workspace_root, ".mrml"),
            "sessions",
        );
        mrml_runtime::create_dir_all(&sessions_dir)?;
        let file_path = mrml_runtime::join_path(&sessions_dir, &format!("{}.json", name));
        let serialized = serde_json::stringify(&serde_json::Value::Array(
            self.history.iter().map(ChatMessage::to_json).collect(),
        ));
        if serialized.len() > 16 * 1024 * 1024 {
            return Err(mrml_error::anyhow!("Session exceeds the 16 MiB limit"));
        }
        mrml_runtime::write_file(&file_path, serialized.as_bytes())?;
        println!("Session saved to: {}", file_path.cyan());
        Ok(file_path)
    }

    pub fn load_session(&mut self, name: &str) -> Result<mrml_runtime::Text> {
        validate_session_name(name)?;
        let file_path = mrml_runtime::join_path(
            &mrml_runtime::join_path(
                &mrml_runtime::join_path(&self.config.workspace_root, ".mrml"),
                "sessions",
            ),
            &format!("{}.json", name),
        );
        if !mrml_runtime::path_is_file(&file_path) {
            return Err(mrml_error::anyhow!("Session file not found: {}", file_path));
        }
        let content = mrml_runtime::read_file_text_bounded(&file_path, 16 * 1024 * 1024)?;
        let value: serde_json::Value = serde_json::from_str(&content)?;
        let values = value
            .as_array()
            .ok_or_else(|| mrml_error::anyhow!("session history must be a JSON array"))?;
        if values.len() > 4096 {
            return Err(mrml_error::anyhow!("Session contains too many messages"));
        }
        let history = values
            .iter()
            .map(ChatMessage::from_json)
            .collect::<mrml_model::error::Result<Vector<_>>>()
            .map_err(mrml_error::Error::with_source)?;
        self.history = core::iter::once(system_message(&self.config))
            .chain(
                history
                    .into_iter()
                    .filter_map(|message| match message.role.as_str() {
                        "user" | "assistant" | "tool" => {
                            message.get_text_content().map(|content| {
                                ChatMessage::assistant(
                                    Some(format!(
                                        "[Saved conversation, {}]:\n{content}",
                                        message.role
                                    )),
                                    None,
                                )
                            })
                        }
                        _ => None,
                    }),
            )
            .collect();
        println!("Loaded session: {}", name.cyan());
        Ok(file_path)
    }

    pub fn list_sessions(&self) -> Result<Vector<mrml_runtime::Text>> {
        let sessions_dir = mrml_runtime::join_path(
            &mrml_runtime::join_path(&self.config.workspace_root, ".mrml"),
            "sessions",
        );
        if !mrml_runtime::path_is_directory(&sessions_dir) {
            return Ok(Vector::new());
        }

        let mut list = Vector::new();
        for entry in mrml_runtime::read_directory(&sessions_dir)? {
            if !entry.is_directory && entry.name.ends_with(".json") {
                list.push(entry.name[..entry.name.len() - 5].into());
            }
        }
        Ok(list)
    }

    pub async fn process_user_request(&mut self, user_input: &str) -> Result<()> {
        self.run_turn(user_input).await
    }

    pub async fn process_user_request_stream<F>(
        &mut self,
        user_input: &str,
        mut event_sink: F,
    ) -> Result<(mrml_runtime::Text, mrml_runtime::Text)>
    where
        F: FnMut(StreamEvent) + Send + 'static,
    {
        if let Some((name, result)) = self.handle_local_request(user_input).await? {
            if let Some(name) = name {
                event_sink(StreamEvent::ToolExecuted {
                    name: name.into(),
                    result: result.clone(),
                });
            }
            self.history.push(ChatMessage::user(user_input));
            self.history
                .push(ChatMessage::assistant(Some(result.clone()), None));
            event_sink(StreamEvent::Content(result.clone()));
            event_sink(StreamEvent::Finish("stop".into()));
            return Ok((result, Text::new()));
        }
        if self.estimated_tokens() >= self.config.max_context_tokens {
            self.compact_context(self.config.max_context_tokens / 2)
                .await?;
        }

        self.history.push(ChatMessage::user(user_input));
        let tool_defs = self
            .registry
            .definitions()
            .into_iter()
            .filter(|definition| model_may_call_tool(&definition.function.name))
            .collect::<Vector<_>>();

        let mut final_content = mrml_runtime::Text::new();
        let mut final_thought = mrml_runtime::Text::new();
        let mut loop_count = 0;

        loop {
            loop_count += 1;
            if loop_count > 10 {
                break;
            }

            let req = crate::client::ChatCompletionRequest {
                model: self.config.model.as_str().into(),
                messages: self.history.iter().cloned().collect(),
                tools: Some(tool_defs.iter().cloned().collect()),
                tool_choice: None,
                temperature: Some(self.config.temperature),
                max_tokens: Some(self.config.max_tokens),
                stream: Some(true),
            };

            let mut assembled_tool_calls = Vector::new();
            let assistant_msg = self
                .client
                .stream_completion(&req, |e| {
                    if let StreamEvent::ToolCallAssembled(ref tc) = e {
                        assembled_tool_calls.push(tc.clone());
                    }
                    event_sink(e);
                })
                .await?;

            let content: Text = assistant_msg
                .get_text_content()
                .unwrap_or_default()
                .trim()
                .into();
            let thought: Text = assistant_msg
                .reasoning_content
                .clone()
                .unwrap_or_default()
                .trim()
                .into();

            if !content.is_empty() {
                final_content = content.as_str().into();
            }
            if !thought.is_empty() {
                final_thought = thought.as_str().into();
            }

            self.history.push(assistant_msg.clone());

            let tool_calls = assistant_msg
                .tool_calls
                .clone()
                .unwrap_or_else(|| assembled_tool_calls.into_iter().collect());
            if tool_calls.is_empty() {
                break;
            }

            for tool_call in tool_calls {
                let name = &tool_call.function.name;
                let raw_args = &tool_call.function.arguments;

                let parsed_args: serde_json::Value = match serde_json::from_str(raw_args) {
                    Ok(val) => val,
                    Err(e) => {
                        let err_msg = format!("Failed to parse arguments JSON: {}", e);
                        self.history
                            .push(ChatMessage::tool(tool_call.id.clone(), name, err_msg));
                        continue;
                    }
                };

                let tool_result = self.dispatch_model_tool(name, parsed_args).await;

                match tool_result {
                    Ok(output) => {
                        event_sink(StreamEvent::ToolExecuted {
                            name: name.as_str().into(),
                            result: output.as_str().into(),
                        });
                        self.history.push(ChatMessage::tool(
                            tool_call.id.clone(),
                            name,
                            output.clone(),
                        ));
                    }
                    Err(e) => {
                        let err_msg = format!("Tool execution failed: {}", e);
                        event_sink(StreamEvent::ToolExecuted {
                            name: name.as_str().into(),
                            result: err_msg.as_str().into(),
                        });
                        self.history
                            .push(ChatMessage::tool(tool_call.id.clone(), name, err_msg));
                    }
                }
            }
        }

        Ok((final_content, final_thought))
    }

    pub async fn run_turn(&mut self, user_input: &str) -> Result<()> {
        if let Some((_, result)) = self.handle_local_request(user_input).await? {
            self.history.push(ChatMessage::user(user_input));
            self.history
                .push(ChatMessage::assistant(Some(result.clone()), None));
            println!("{result}");
            return Ok(());
        }
        if self.estimated_tokens() >= self.config.max_context_tokens {
            self.compact_context(self.config.max_context_tokens / 2)
                .await?;
        }

        self.history.push(ChatMessage::user(user_input));
        let tool_defs = self
            .registry
            .definitions()
            .into_iter()
            .filter(|definition| model_may_call_tool(&definition.function.name))
            .collect::<Vector<_>>();

        let mut last_model_output: Option<mrml_runtime::Text> = None;
        let mut model_output_repeat_count = 0;

        let mut step_count = 0;
        loop {
            step_count += 1;
            if step_count > 15 {
                println!(
                    "\n{}",
                    "⚠️ Reached maximum autonomous step limit (15). Stopping."
                        .yellow()
                        .bold()
                );
                break;
            }

            let req = crate::client::ChatCompletionRequest {
                model: self.config.model.as_str().into(),
                messages: self.history.iter().cloned().collect(),
                tools: Some(tool_defs.iter().cloned().collect()),
                tool_choice: None,
                temperature: Some(self.config.temperature),
                max_tokens: Some(self.config.max_tokens),
                stream: Some(true),
            };

            let mut reasoning_header_printed = false;
            let mut last_was_reasoning = false;
            let mut content_header_printed = false;
            let mut assembled_tool_calls = Vector::new();
            let mut last_metrics: Option<(usize, f64, f64)> = None;

            let assistant_msg_res = self
                .client
                .stream_completion(&req, |event| match event {
                    StreamEvent::Reasoning(text) => {
                        if !reasoning_header_printed && !text.trim().is_empty() {
                            println!(
                                "\n{}",
                                "🧠 ──────────────── Thought Process ────────────────"
                                    .bright_yellow()
                                    .bold()
                            );
                            reasoning_header_printed = true;
                        }
                        if reasoning_header_printed {
                            print!("{}", text.yellow().dimmed());
                            if text.ends_with(' ') || text.ends_with('\n') {}
                            last_was_reasoning = true;
                        }
                    }
                    StreamEvent::Content(text) => {
                        if last_was_reasoning {
                            println!(
                                "\n{}",
                                "────────────────────────────────────────────────────"
                                    .bright_yellow()
                                    .dimmed()
                            );
                            print!("\n{}: ", "🤖 MRML".bold().green());
                            last_was_reasoning = false;
                            content_header_printed = true;
                        } else if !content_header_printed {
                            print!("\n{}: ", "🤖 MRML".bold().green());
                            content_header_printed = true;
                        }
                        print!("{}", text);
                        if text.ends_with(' ')
                            || text.ends_with('\n')
                            || text.ends_with('?')
                            || text.ends_with('.')
                        {}
                    }
                    StreamEvent::ToolCallAssembled(tc) => {
                        assembled_tool_calls.push(tc);
                    }
                    StreamEvent::ToolExecuted { .. } => {}
                    StreamEvent::Metrics {
                        token_count,
                        elapsed_secs,
                        tokens_per_sec,
                    } => {
                        last_metrics = Some((token_count, elapsed_secs, tokens_per_sec));
                    }
                    StreamEvent::Finish(_) => {}
                })
                .await;

            if reasoning_header_printed && last_was_reasoning {
                println!(
                    "\n{}",
                    "────────────────────────────────────────────────────"
                        .bright_yellow()
                        .dimmed()
                );
            }

            if let Some((tokens, elapsed, tps)) = last_metrics {
                println!(
                    "{}",
                    format!(
                        "⚡ [{} tokens in {:.2}s | {:.1} tk/s]",
                        tokens, elapsed, tps
                    )
                    .bright_black()
                    .italic()
                );
            }

            let assistant_msg = match assistant_msg_res {
                Ok(msg) => msg,
                Err(e) => {
                    println!("\n{}: {}", "Error calling model".red(), e);
                    return Err(e);
                }
            };

            let current_output_text: Text = assistant_msg
                .get_text_content()
                .unwrap_or_default()
                .trim()
                .into();
            if !current_output_text.is_empty() {
                if let Some(ref prev) = last_model_output {
                    if current_output_text == prev.as_str() {
                        model_output_repeat_count += 1;
                    } else {
                        model_output_repeat_count = 1;
                    }
                } else {
                    model_output_repeat_count = 1;
                }
                last_model_output = Some(current_output_text.as_str().into());

                if model_output_repeat_count >= 10 {
                    println!(
                        "\n{}",
                        "⚠️ Model repetition detected: The model produced the exact same output 10 times consecutively. Stopping execution loop."
                            .yellow()
                            .bold()
                    );
                    break;
                }

                println!("\n{}", "─── 🎨 Rich Formatted Output ───".dimmed());
                print_rich_markdown(&current_output_text);
                println!("{}", "────────────────────────────────".dimmed());
            }

            self.history.push(assistant_msg.clone());

            let tool_calls = assistant_msg
                .tool_calls
                .clone()
                .unwrap_or_else(|| assembled_tool_calls.into_iter().collect());
            if tool_calls.is_empty() {
                break;
            }

            for tool_call in tool_calls {
                let name = &tool_call.function.name;
                let raw_args = &tool_call.function.arguments;

                println!(
                    "\n{} Requesting tool {} with args: {}",
                    "🔧 [Tool Call]".bold().yellow(),
                    name.cyan(),
                    raw_args.dimmed()
                );

                let normalized = crate::client::normalize_relaxed_json(raw_args);
                let parsed_args: serde_json::Value = match serde_json::from_str(&normalized) {
                    Ok(val) => val,
                    Err(e) => {
                        let err_msg = format!("Failed to parse arguments JSON: {}", e);
                        self.history
                            .push(ChatMessage::tool(tool_call.id, name, err_msg));
                        continue;
                    }
                };

                let tool_result = self.dispatch_model_tool(name, parsed_args).await;

                match tool_result {
                    Ok(output) => {
                        let display_output = if output.len() > 1000 {
                            format!(
                                "{}... (truncated)",
                                crate::markdown::truncate_utf8(&output, 1000)
                            )
                        } else {
                            Text::from(output.as_str())
                        };
                        println!("📥 Tool Output:\n{}", display_output.dimmed());
                        self.history.push(ChatMessage::tool(
                            tool_call.id.clone(),
                            name,
                            output.clone(),
                        ));
                    }
                    Err(e) => {
                        let err_msg = format!("Tool execution failed: {}", e);
                        println!("{}: {}", "✖".red(), err_msg);
                        self.history
                            .push(ChatMessage::tool(tool_call.id.clone(), name, err_msg));
                    }
                }
            }
        }

        Ok(())
    }
}

fn validate_session_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(mrml_error::anyhow!(
            "Session name must use 1-64 ASCII letters, digits, '-' or '_'"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        explicitly_requested_command, model_may_call_tool, requests_live_local_time,
        validate_session_name,
    };

    #[test]
    fn routes_only_live_clock_questions() {
        assert!(requests_live_local_time("What time is it?"));
        assert!(requests_live_local_time("Tell me the current time please"));
        assert!(!requests_live_local_time(
            "Explain algorithm time complexity"
        ));
        assert!(!requests_live_local_time(
            "What time did the meeting start?"
        ));
    }

    #[test]
    fn extracts_only_explicit_run_commands() {
        assert_eq!(
            explicitly_requested_command("/run Write-Output MRML_TOOL_OK"),
            Some("Write-Output MRML_TOOL_OK")
        );
        assert!(
            explicitly_requested_command("Review this example: /run Write-Output MRML_TOOL_OK")
                .is_none()
        );
        assert!(explicitly_requested_command("Explain what this command does").is_none());
    }

    #[test]
    fn local_clock_and_denied_tool_need_no_inference() {
        let agent = super::MrmlAgent::new(super::Config::default());
        mrml_tools::block_on(async {
            let (tool, answer) = agent
                .handle_local_request("What time is it?")
                .await
                .unwrap()
                .unwrap();
            assert!(tool.is_none());
            assert!(answer.contains("The current local time"));
            assert!(
                agent
                    .dispatch_model_tool("write_file", serde_json::Value::Null)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn model_dispatch_allows_only_workspace_reads() {
        assert!(model_may_call_tool("view_file"));
        assert!(model_may_call_tool("list_dir"));
        for tool in [
            "run_command",
            "write_file",
            "git_rollback",
            "web_fetch",
            "take_screenshot",
            "new_tool",
        ] {
            assert!(!model_may_call_tool(tool));
        }
    }


    #[test]
    fn session_names_cannot_escape_the_session_directory() {
        assert!(validate_session_name("safe-session_1").is_ok());
        assert!(validate_session_name("../outside").is_err());
        assert!(validate_session_name("folder/name").is_err());
        assert!(validate_session_name("").is_err());
    }
}
