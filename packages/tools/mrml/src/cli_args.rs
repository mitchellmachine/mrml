use std::collections::BTreeMap;
use std::env;

pub(super) fn host_family() -> Result<&'static str, String> {
    match env::consts::OS {
        "windows" => Ok("WINDOWS"),
        "linux" => Ok("LINUX"),
        other => Err(format!(
            "UnsupportedHost {{ host: {other}, supported: [windows,linux] }}"
        )),
    }
}

pub(super) fn requested_target(args: &[String]) -> Result<String, String> {
    let value = args
        .windows(2)
        .find(|pair| pair[0] == "--target")
        .map(|pair| pair[1].as_str());
    Ok(match value {
        None | Some("host") => host_family()?.into(),
        Some("native") => "MRML_NATIVE".into(),
        Some("windows") => "WINDOWS".into(),
        Some("linux") => "LINUX".into(),
        Some("uefi-x86_64") => "UEFI".into(),
        Some("cuda-nvidia") => "CUDA".into(),
        Some(other) => return Err(format!("UnsupportedTarget {{ target: {other} }}")),
    })
}

pub(super) fn selector(args: &[String]) -> Option<&str> {
    args.get(1)
        .filter(|arg| !arg.starts_with('-'))
        .map(String::as_str)
}

pub(super) fn requested_option<'a>(
    args: &'a [String],
    name: &str,
) -> Result<Option<&'a str>, String> {
    let mut values = args
        .windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str());
    let value = values.next();
    if value.is_some_and(|value| value.starts_with('-')) || values.next().is_some() {
        return Err(format!("InvalidOption {{ option: {name} }}"));
    }
    if value.is_none() && args.iter().any(|arg| arg == name) {
        return Err(format!("MissingOptionValue {{ option: {name} }}"));
    }
    Ok(value)
}

pub(super) fn requested_compile_env(args: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for pair in args.windows(2).filter(|pair| pair[0] == "--compile-env") {
        let (name, value) = pair[1]
            .split_once('=')
            .ok_or_else(|| "InvalidOption { option: --compile-env }".to_owned())?;
        if name.is_empty()
            || value.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || values.insert(name.to_owned(), value.to_owned()).is_some()
        {
            return Err("InvalidOption { option: --compile-env }".to_owned());
        }
    }
    if args.last().is_some_and(|arg| arg == "--compile-env") {
        return Err("MissingOptionValue { option: --compile-env }".to_owned());
    }
    Ok(values)
}
