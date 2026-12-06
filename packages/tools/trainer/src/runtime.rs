use super::{format_text, train_bigram, write_gguf};
use super::transformer::{CONTEXT, DIM, FFN, HEADS, Transformer};
use mrml_runtime::{Instant, Text, mrml_println};
use mrml_tokenizer::Trainer;
use mrml_wikipedia::{Article, ArticleReader};

struct Args {
    zim: Text,
    output: Text,
    article: usize,
    articles: usize,
    vocab: usize,
    prompt: Text,
    steps: usize,
    learning_rate: f32,
}

pub(super) fn application_main() -> Result<(), Text> {
    run()
}

fn run() -> Result<(), Text> {
    let args = parse_args()?;
    let total_start = Instant::now();

    let extract_start = Instant::now();
    let article = select_articles(&args.zim, args.article, args.articles)?;
    let extract_time = extract_start.elapsed();

    let tokenizer_start = Instant::now();
    let mut trainer = Trainer::new();
    trainer.add_document(&article.text);
    let tokenizer = trainer.train(args.vocab.max(258), 2);
    let tokens = tokenizer.encode(&article.text, true);
    let tokenizer_time = tokenizer_start.elapsed();

    let model_start = Instant::now();
    let transitions = train_bigram(&tokens, tokenizer.vocab_size())?;
    let mut model = Transformer::from_transitions(&transitions, tokenizer.vocab_size());
    let training = model.train_output(&tokens, args.steps, args.learning_rate);
    let model_time = model_start.elapsed();

    let export_start = Instant::now();
    write_gguf(&args.output, &article, &tokenizer, &model)?;
    let export_time = export_start.elapsed();

    let verify_start = Instant::now();
    let gguf = mrml_tensor::GgufFile::open(&args.output)
        .map_err(|error| format_text(format_args!("verify GGUF: {error}")))?;
    gguf.tensors
        .get("output.weight")
        .ok_or_else(|| Text::from("exported GGUF is missing output.weight"))?;
    let parameters: usize = gguf
        .tensors
        .iter()
        .map(|(_, tensor)| tensor.shape.numel())
        .sum();
    let verify_time = verify_start.elapsed();

    let response = model.generate(&tokenizer, &args.prompt, 80);
    mrml_println!("Trained MRML causal transformer");
    mrml_println!("  source  : {}", article.title);
    mrml_println!("  articles: {}", args.articles);
    mrml_println!("  chars   : {}", article.text.chars().count());
    mrml_println!("  tokens  : {}", tokens.len());
    mrml_println!("  vocab   : {}", tokenizer.vocab_size());
    mrml_println!("  model   : 1 layer, {DIM} dim, {HEADS} heads, {FFN} FFN, {CONTEXT} context");
    mrml_println!(
        "  updates : {} contextual cross-entropy steps",
        training.steps
    );
    mrml_println!("  accuracy: {:.2}%", training.accuracy * 100.0);
    mrml_println!(
        "  params  : {} F32 values across {} tensors",
        parameters,
        gguf.tensors.len()
    );
    mrml_println!("  output  : {}", args.output);
    mrml_println!("Benchmark");
    mrml_println!("  extract : {:.6}s", extract_time.as_secs_f64());
    mrml_println!("  tokenize: {:.6}s", tokenizer_time.as_secs_f64());
    mrml_println!("  train   : {:.6}s", model_time.as_secs_f64());
    mrml_println!("  export  : {:.6}s", export_time.as_secs_f64());
    mrml_println!("  verify  : {:.6}s", verify_time.as_secs_f64());
    mrml_println!("  total   : {:.6}s", total_start.elapsed().as_secs_f64());
    mrml_println!("Prompt: {}", args.prompt);
    mrml_println!("Model: {response}");
    Ok(())
}

fn parse_args() -> Result<Args, Text> {
    let all = mrml_runtime::command_arguments();
    if all.iter().any(|value| value == "--help" || value == "-h") {
        mrml_println!(
            "Usage: mrml-trainer --zim <archive.zim> --output <model.gguf> [--article N] [--articles N] [--vocab N] [--steps N] [--learning-rate F] [--prompt TEXT]"
        );
        mrml_runtime::exit_process(0);
    }
    let mut zim = None;
    let mut output = None;
    let mut article = 0usize;
    let mut articles = 1usize;
    let mut vocab = 384usize;
    let mut prompt = Text::from("hello");
    let mut steps = 20_000usize;
    let mut learning_rate = 0.02f32;
    let mut index = 1;
    while index < all.len() {
        let value = all
            .get(index + 1)
            .ok_or_else(|| format_text(format_args!("{} needs a value", all[index])))?;
        match all[index].as_str() {
            "--zim" => zim = Some(value.clone()),
            "--output" => output = Some(value.clone()),
            "--article" => article = value.parse().map_err(|_| Text::from("invalid --article"))?,
            "--articles" => {
                articles = value
                    .parse()
                    .map_err(|_| Text::from("invalid --articles"))?
            }
            "--vocab" => vocab = value.parse().map_err(|_| Text::from("invalid --vocab"))?,
            "--prompt" => prompt = value.clone(),
            "--steps" => steps = value.parse().map_err(|_| Text::from("invalid --steps"))?,
            "--learning-rate" => {
                learning_rate = value
                    .parse()
                    .map_err(|_| Text::from("invalid --learning-rate"))?
            }
            unknown => return Err(format_text(format_args!("unknown argument: {unknown}"))),
        }
        index += 2;
    }
    Ok(Args {
        zim: zim.ok_or_else(|| Text::from("--zim is required"))?,
        output: output.ok_or_else(|| Text::from("--output is required"))?,
        article,
        articles: articles.max(1),
        vocab,
        prompt,
        steps,
        learning_rate,
    })
}

fn select_articles(path: &str, wanted: usize, count: usize) -> Result<Article, Text> {
    let mut reader = ArticleReader::open(path)
        .map_err(|error| format_text(format_args!("open ZIM: {error}")))?;
    reader.set_cluster_cache_capacity(256);
    let mut seen = 0usize;
    let mut selected = 0usize;
    let mut text = Text::new();
    let mut first_title = Text::new();
    while let Some(article) = reader
        .next_article()
        .map_err(|error| format_text(format_args!("read article: {error}")))?
    {
        if article.title.trim().is_empty() || article.text.split_whitespace().count() < 100 {
            continue;
        }
        if seen >= wanted {
            if selected == 0 {
                first_title = article.title.clone();
            }
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&article.text);
            selected += 1;
            if selected == count {
                return Ok(Article {
                    index: article.index,
                    path: Text::new(),
                    title: format_text(format_args!("{first_title} + {} more", selected - 1)),
                    text,
                });
            }
        }
        seen += 1;
    }
    Err(format_text(format_args!(
        "archive contains fewer than {} requested substantive articles",
        wanted + count
    )))
}
