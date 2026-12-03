use super::*;

fn classify(bytes: &[u8]) -> &'static str {
    let (mut lf, mut crlf, mut printable, mut controls) = (0, 0, 0usize, 0usize);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0 => return "-text",
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                crlf += 1;
                i += 1;
            }
            b'\r' => return "-text",
            b'\n' => lf += 1,
            26 if i + 1 == bytes.len() => {}
            8 | 9 | 12 | 27 => printable += 1,
            1..=31 | 127 => controls += 1,
            _ => printable += 1,
        }
        i += 1;
    }
    if controls > printable >> 7 {
        "-text"
    } else {
        match (lf != 0, crlf != 0) {
            (true, true) => "mixed",
            (true, false) => "lf",
            (false, true) => "crlf",
            _ => "none",
        }
    }
}

// The CI pathspec is a basename suffix, including files below the root.
fn matches(pattern: &str, path: &str) -> Result<bool> {
    let basename = path.rsplit('/').next().unwrap_or(path);
    if let Some(suffix) = pattern.strip_prefix('*') {
        if !suffix.contains(['*', '/', '?', '[', '\\']) {
            return Ok(basename.ends_with(suffix));
        }
    }
    if let Some(name) = pattern.strip_prefix("**/") {
        if !name.contains(['*', '/', '?', '[', '\\']) {
            return Ok(basename == name);
        }
    }
    if pattern.contains(['*', '?', '[', '\\', '"', '!']) {
        return Err(anyhow!("unsupported EOL attribute pattern"));
    }
    Ok(if pattern.contains('/') {
        pattern.trim_start_matches('/') == path
    } else {
        basename == pattern
    })
}

fn attributes(
    source: &[u8],
    path: &str,
    text: &mut &'static str,
    eol: &mut &'static str,
) -> Result<()> {
    let source =
        core::str::from_utf8(source).map_err(|_| anyhow!("invalid attributes encoding"))?;
    for line in source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut fields = line.split_ascii_whitespace();
        let pattern = fields.next().unwrap();
        if !matches(pattern, path)? {
            continue;
        }
        for attr in fields {
            match attr {
                "text" => *text = "text",
                "-text" | "binary" => *text = "-text",
                "text=auto" => *text = "text=auto",
                "!text" => *text = "",
                "eol=lf" => *eol = "eol=lf",
                "eol=crlf" => *eol = "eol=crlf",
                "!eol" | "-eol" => *eol = "",
                _ => return Err(anyhow!("unsupported EOL attribute rule")),
            }
        }
    }
    Ok(())
}

fn display_path(path: &str) -> Text {
    if path.is_ascii() && !path.contains('"') {
        return path.into();
    }
    use core::fmt::Write;
    let mut out = Text::from("\"");
    for b in path.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            32..=126 => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{:03o}", b);
            }
        }
    }
    out.push('"');
    out
}

pub(super) fn list(repo: Repository, tail: &[Text]) -> Result<()> {
    let suffix = match tail {
        [flag] if flag == "--eol" || flag == "-z" => "",
        [flag, sep, spec]
            if (flag == "--eol" || flag == "-z")
                && sep == "--"
                && spec.starts_with("*.")
                && !spec[1..].contains(['*', '/', '?', '[', '\\']) =>
        {
            &spec[1..]
        }
        _ => return Err(anyhow!("expected ls-files --eol [-- '*.suffix']")),
    };
    let index = repo.index().map_err(|e| anyhow!("{}", e))?;
    if tail[0] == "-z" {
        for entry in index.entries.iter().filter(|e| e.path.ends_with(suffix)) {
            mrml_runtime::write_stdout(format_args!("{}\0", entry.path))
                .map_err(|_| anyhow!("ls-files output failed"))?;
        }
        return Ok(());
    }
    let attr_file = |path: &str| -> Result<Vector<u8>> {
        if let Some(bytes) = repo
            .read_tracked_worktree_file(path, 1 << 20)
            .map_err(|e| anyhow!("{}", e))?
        {
            return Ok(bytes);
        }
        if let Some(entry) = index
            .entries
            .iter()
            .find(|e| e.path == path && e.stage == 0)
        {
            let obj = repo.read_object(entry.id).map_err(|e| anyhow!("{}", e))?;
            if obj.kind != mrml_git::ObjectKind::Blob || obj.contents.len() > 1 << 20 {
                return Err(anyhow!("invalid attributes blob"));
            }
            return Ok(obj.contents);
        }
        Ok(Vector::new())
    };
    if mrml_runtime::path_exists(&join_path(&repo.git_dir, "info/attributes")) {
        return Err(anyhow!("repository info attributes are unsupported"));
    }
    let root_attrs = attr_file(".gitattributes")?;
    for entry in index.entries.iter().filter(|e| e.path.ends_with(suffix)) {
        if entry.stage != 0 || !matches!(entry.mode, 0o100644 | 0o100755) {
            return Err(anyhow!("unsupported EOL index entry"));
        }
        let path = entry.path.as_str();
        let mut text = "";
        let mut eol = "";
        attributes(&root_attrs, path, &mut text, &mut eol)?;
        for (at, _) in path.match_indices('/') {
            let nested = format!("{}/.gitattributes", &path[..at]);
            attributes(&attr_file(&nested)?, &path[at + 1..], &mut text, &mut eol)?;
        }
        let attr = if eol.is_empty() || text == "-text" {
            Text::from(text)
        } else {
            format!("{} {}", if text.is_empty() { "text" } else { text }, eol)
        };
        let object = repo.read_object(entry.id).map_err(|e| anyhow!("{}", e))?;
        if object.kind != mrml_git::ObjectKind::Blob {
            return Err(anyhow!("invalid indexed blob"));
        }
        let work = repo
            .read_tracked_worktree_file(path, 256 << 20)
            .map_err(|e| anyhow!("{}", e))?;
        println!(
            "i/{:<5} w/{:<5} attr/{:<17}\t{}",
            classify(&object.contents),
            work.as_deref().map(classify).unwrap_or(""),
            attr.as_str(),
            display_path(path)
        );
    }
    Ok(())
}
