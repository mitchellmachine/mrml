//! Digits(individual=true) followed by ByteLevel(use_regex=true, add_prefix_space=false).
//! Accept a documented subset with unambiguous Unicode categories.
use crate::error::{Result, bail};

#[derive(PartialEq, Eq, Clone, Copy)]
enum Group {
    Letter,
    Number,
    Space,
    Other,
}

fn group(c: char) -> Result<Group> {
    use Group::*;
    Ok(match c {
        'a'..='z'
        | 'A'..='Z'
        | '\u{00c0}'..='\u{00d6}'
        | '\u{00d8}'..='\u{00f6}'
        | '\u{00f8}'..='\u{00ff}'
        | '\u{4e00}'..='\u{9fff}' => Letter,
        '0'..='9' | '\u{ff10}'..='\u{ff19}' => Number,
        ' ' | '\t'..='\r' | '\u{a0}' => Space,
        '\u{0000}'..='\u{007f}'
        | '\u{0300}'..='\u{036f}'
        | '\u{1f600}'..='\u{1f64f}'
        | '\u{2013}'..='\u{2014}'
        | '\u{2018}'..='\u{2019}'
        | '\u{201c}'..='\u{201d}' => Other,
        _ => bail!("unsupported prompt character U+{:04X}", c as u32),
    })
}

pub(super) fn pieces(text: &str, mut emit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut start = 0;
    for (index, c) in text.char_indices() {
        if group(c)? == Group::Number {
            byte_level(&text[start..index], &mut emit)?;
            start = index + c.len_utf8();
            emit(&text[index..start])?;
        }
    }
    byte_level(&text[start..], &mut emit)
}

fn byte_level(mut text: &str, emit: &mut impl FnMut(&str) -> Result<()>) -> Result<()> {
    while !text.is_empty() {
        if let Some(s) = ["'s", "'t", "'re", "'ve", "'m", "'ll", "'d"]
            .into_iter()
            .find(|s| text.starts_with(s))
        {
            emit(&text[..s.len()])?;
            text = &text[s.len()..];
            continue;
        }
        let body = text
            .strip_prefix(' ')
            .filter(|rest| {
                rest.chars()
                    .next()
                    .is_some_and(|c| matches!(group(c), Ok(Group::Letter | Group::Other)))
            })
            .unwrap_or(text);
        let kind = group(body.chars().next().unwrap())?;
        let mut last = 0;
        let mut end = 0;
        for (index, c) in body.char_indices() {
            if group(c)? != kind {
                break;
            }
            last = index;
            end = index + c.len_utf8();
        }
        // The whitespace lookahead retains the final whitespace before a
        // non-space when at least two remain in this pretokenizer segment.
        if kind == Group::Space && end < body.len() && last > 0 {
            end = last;
        }
        let bytes = text.len() - body.len() + end;
        emit(&text[..bytes])?;
        text = &text[bytes..];
    }
    Ok(())
}
