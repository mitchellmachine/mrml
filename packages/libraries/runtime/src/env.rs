use crate::{Text, Vector};

/// Check presence without interpreting or allocating the environment value.
pub fn environment_variable_is_set(name: &core::ffi::CStr) -> bool {
    #[cfg(windows)]
    return mrml_windows::environment_variable_is_set(name);
    #[cfg(unix)]
    return mrml_linux::environment_variable_is_set(name);
}

pub fn environment_variable(name: &str) -> Option<Text> {
    if name.as_bytes().contains(&0) {
        return None;
    }
    #[cfg(windows)]
    {
        let mut wide_name = Vector::with_capacity(name.len() + 1).ok()?;
        wide_name.extend(name.encode_utf16());
        wide_name.push(0);
        let mut buffer = Vector::with_capacity(128).ok()?;
        buffer.resize(128, 0);
        let length = match mrml_windows::environment_variable_wide(&wide_name, &mut buffer) {
            Ok(length) => length,
            Err(0) => return None,
            Err(required) => {
                buffer.resize(required, 0);
                mrml_windows::environment_variable_wide(&wide_name, &mut buffer).ok()?
            }
        };
        let mut output = Text::new();
        for character in core::char::decode_utf16(buffer[..length].iter().copied()) {
            output.push(character.ok()?);
        }
        Some(output)
    }
    #[cfg(unix)]
    {
        let mut encoded_name = Vector::with_capacity(name.len() + 1).ok()?;
        encoded_name.try_extend_from_slice(name.as_bytes()).ok()?;
        encoded_name.push(0);
        let name = core::ffi::CStr::from_bytes_with_nul(&encoded_name).ok()?;
        let mut buffer = Vector::with_capacity(128).ok()?;
        buffer.resize(128, 0);
        let length = match mrml_linux::environment_variable_bytes(name, &mut buffer) {
            Ok(length) => length,
            Err(0) => return None,
            Err(required) => {
                buffer.resize(required, 0);
                mrml_linux::environment_variable_bytes(name, &mut buffer).ok()?
            }
        };
        buffer.truncate(length);
        Text::try_from_utf8(buffer).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_environment_into_mrml_text() {
        let path = environment_variable("PATH").expect("PATH should be set");
        assert!(!path.is_empty());
        assert!(environment_variable_is_set(c"PATH"));
        assert!(!environment_variable_is_set(c"MRML_ENV_TEST_DEFINITELY_MISSING"));
        assert_eq!(
            environment_variable("MRML_ENV_TEST_DEFINITELY_MISSING"),
            None
        );
    }
}
