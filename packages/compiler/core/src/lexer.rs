#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenKind {
    Identifier,
    RawIdentifier,
    ReservedKeyword,
    Lifetime,
    RawLifetime,
    Integer,
    String,
    ByteString,
    CString,
    Character,
    ByteCharacter,
    OpenParen,
    CloseParen,
    OpenBrace,
    CloseBrace,
    OpenBracket,
    CloseBracket,
    Semicolon,
    Comma,
    Dot,
    Colon,
    PathSeparator,
    Arrow,
    FatArrow,
    Pound,
    Bang,
    Question,
    Operator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Token<'source> {
    pub kind: TokenKind,
    pub text: &'source str,
    pub span: Span,
}

impl<'source> Token<'source> {
    pub(crate) fn identifier(self) -> Option<Self> {
        match self.kind {
            TokenKind::Identifier => Some(self),
            TokenKind::RawIdentifier => Some(Self {
                kind: TokenKind::Identifier,
                text: self.text.strip_prefix("r#")?,
                span: self.span,
            }),
            _ => None,
        }
    }

    pub(crate) fn value_identifier(self) -> Option<Self> {
        if self.kind == TokenKind::Identifier
            && matches!(
                self.text,
                "as" | "break"
                    | "const"
                    | "continue"
                    | "crate"
                    | "else"
                    | "enum"
                    | "extern"
                    | "false"
                    | "fn"
                    | "for"
                    | "if"
                    | "impl"
                    | "in"
                    | "let"
                    | "loop"
                    | "match"
                    | "mod"
                    | "move"
                    | "mut"
                    | "pub"
                    | "ref"
                    | "return"
                    | "self"
                    | "Self"
                    | "static"
                    | "struct"
                    | "super"
                    | "trait"
                    | "true"
                    | "type"
                    | "unsafe"
                    | "use"
                    | "where"
                    | "while"
                    | "async"
                    | "await"
                    | "dyn"
                    | "abstract"
                    | "become"
                    | "box"
                    | "do"
                    | "final"
                    | "gen"
                    | "macro"
                    | "override"
                    | "priv"
                    | "try"
                    | "typeof"
                    | "unsized"
                    | "virtual"
                    | "yield"
            )
        {
            return None;
        }
        self.identifier()
    }

    pub(crate) fn is_lifetime(self) -> bool {
        matches!(self.kind, TokenKind::Lifetime | TokenKind::RawLifetime)
    }

    pub(crate) fn lifetime_identifier(self) -> Option<&'source str> {
        let name = canonical_lifetime_name(self.text);
        match self.kind {
            TokenKind::RawLifetime => Some(name),
            TokenKind::Lifetime if name != "_" => Self {
                kind: TokenKind::Identifier,
                text: name,
                span: self.span,
            }
            .value_identifier()
            .map(|token| token.text),
            _ => None,
        }
    }

    pub(crate) fn reference_lifetime_name(self) -> Option<&'source str> {
        match (self.kind, self.text) {
            (TokenKind::Lifetime, "'static") => Some("static"),
            (TokenKind::Lifetime, "'_") => Some("_"),
            _ => self.lifetime_identifier(),
        }
    }

    /// Reads the canonical decimal spelling of a tuple field, such as `0` or `12`.
    pub(crate) fn tuple_field_index(self) -> Option<usize> {
        if self.kind != TokenKind::Integer || (self.text.len() > 1 && self.text.starts_with('0')) {
            return None;
        }
        self.text.parse().ok()
    }
}

pub(crate) fn canonical_lifetime_name(spelling: &str) -> &str {
    spelling
        .strip_prefix("'r#")
        .or_else(|| spelling.strip_prefix('\''))
        .unwrap_or(spelling)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LexErrorKind {
    UnterminatedBlockComment,
    UnterminatedCharacter,
    UnterminatedString,
    RawStringDelimiterTooLong,
    InvalidRawIdentifier,
    InvalidRawLifetime,
    UnexpectedByte,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LexError {
    pub kind: LexErrorKind,
    pub span: Span,
}

#[derive(Clone)]
pub struct Lexer<'source> {
    source: &'source str,
    position: usize,
}

impl<'source> Lexer<'source> {
    pub const fn new(source: &'source str) -> Self {
        Self {
            source,
            position: 0,
        }
    }

    pub const fn position(&self) -> usize {
        self.position
    }

    pub(crate) fn source_text(&self, span: Span) -> Option<&'source str> {
        self.source.get(span.start..span.end)
    }

    fn bytes(&self) -> &'source [u8] {
        self.source.as_bytes()
    }

    pub(crate) fn skip_source_header(&mut self) {
        if self.source.starts_with('\u{feff}') {
            self.position = '\u{feff}'.len_utf8();
        }
        let rest = &self.source[self.position..];
        if !rest.starts_with("#!") {
            return;
        }
        let mut after_bang = self.clone();
        after_bang.position += 2;
        // An inner attribute can have ordinary comments and whitespace after `#!`.
        // Doc comments are tokens for this decision.
        if after_bang.skip_trivia(false).is_ok()
            && after_bang.bytes().get(after_bang.position) == Some(&b'[')
        {
            return;
        }
        self.position += rest.find('\n').unwrap_or(rest.len());
    }

    fn skip_trivia(&mut self, include_doc_comments: bool) -> Result<(), LexError> {
        loop {
            while let Some(space) = self.source[self.position..].chars().next().filter(|value| {
                matches!(
                    value,
                    '\t'..='\r'
                        | ' '
                        | '\u{0085}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'
                        | '\u{2029}'
                )
            }) {
                self.position += space.len_utf8();
            }
            if !include_doc_comments {
                let rest = &self.bytes()[self.position..];
                if rest.starts_with(b"//!")
                    || (rest.starts_with(b"///") && !rest.starts_with(b"////"))
                    || rest.starts_with(b"/*!")
                    || (rest.starts_with(b"/**")
                        && !rest.starts_with(b"/***")
                        && !rest.starts_with(b"/**/"))
                {
                    return Ok(());
                }
            }
            if self.bytes().get(self.position..self.position + 2) == Some(b"//") {
                self.position += 2;
                while self
                    .bytes()
                    .get(self.position)
                    .is_some_and(|byte| *byte != b'\n')
                {
                    self.position += 1;
                }
                continue;
            }
            if self.bytes().get(self.position..self.position + 2) == Some(b"/*") {
                let start = self.position;
                self.position += 2;
                let mut depth = 1usize;
                while depth != 0 {
                    match self.bytes().get(self.position..self.position + 2) {
                        Some(b"/*") => {
                            depth = depth.checked_add(1).ok_or(LexError {
                                kind: LexErrorKind::UnterminatedBlockComment,
                                span: Span {
                                    start,
                                    end: self.position,
                                },
                            })?;
                            self.position += 2;
                        }
                        Some(b"*/") => {
                            depth -= 1;
                            self.position += 2;
                        }
                        _ if self.position < self.bytes().len() => self.position += 1,
                        _ => {
                            return Err(LexError {
                                kind: LexErrorKind::UnterminatedBlockComment,
                                span: Span {
                                    start,
                                    end: self.position,
                                },
                            });
                        }
                    }
                }
                continue;
            }
            return Ok(());
        }
    }

    fn finish(&self, start: usize, kind: TokenKind) -> Token<'source> {
        Token {
            kind,
            text: &self.source[start..self.position],
            span: Span {
                start,
                end: self.position,
            },
        }
    }

    fn quoted(
        &mut self,
        start: usize,
        quote: u8,
        kind: TokenKind,
    ) -> Result<Token<'source>, LexError> {
        self.position += 1;
        while let Some(&byte) = self.bytes().get(self.position) {
            if byte == quote {
                self.position += 1;
                return Ok(self.finish(start, kind));
            }
            if byte == b'\\' {
                self.position += 1;
                if self.position == self.bytes().len() {
                    break;
                }
            }
            self.position += 1;
        }
        Err(LexError {
            kind: if quote == b'"' {
                LexErrorKind::UnterminatedString
            } else {
                LexErrorKind::UnterminatedCharacter
            },
            span: Span {
                start,
                end: self.position,
            },
        })
    }

    fn raw_string(
        &mut self,
        start: usize,
        prefix_length: usize,
        kind: TokenKind,
    ) -> Result<Option<Token<'source>>, LexError> {
        let prefix_end = start.checked_add(prefix_length).ok_or(LexError {
            kind: LexErrorKind::UnterminatedString,
            span: Span { start, end: start },
        })?;
        if self.bytes().get(prefix_end - 1) != Some(&b'r') {
            return Ok(None);
        }
        let mut quote = prefix_end;
        while self.bytes().get(quote) == Some(&b'#') {
            quote += 1;
        }
        if self.bytes().get(quote) != Some(&b'"') {
            return Ok(None);
        }
        let hashes = quote - prefix_end;
        if hashes > 255 {
            self.position = quote;
            return Err(LexError {
                kind: LexErrorKind::RawStringDelimiterTooLong,
                span: Span {
                    start,
                    end: self.position,
                },
            });
        }
        self.position = quote + 1;
        while let Some(relative_quote) = self.bytes()[self.position..]
            .iter()
            .position(|byte| *byte == b'"')
        {
            let closing_quote = self.position + relative_quote;
            let closing_end = closing_quote
                .checked_add(1)
                .and_then(|end| end.checked_add(hashes))
                .ok_or(LexError {
                    kind: LexErrorKind::UnterminatedString,
                    span: Span {
                        start,
                        end: closing_quote,
                    },
                })?;
            if self.bytes().get(closing_quote + 1..closing_end)
                == Some(&self.bytes()[prefix_end..quote])
            {
                self.position = closing_end;
                return Ok(Some(self.finish(start, kind)));
            }
            self.position = closing_quote + 1;
        }
        self.position = self.bytes().len();
        Err(LexError {
            kind: LexErrorKind::UnterminatedString,
            span: Span {
                start,
                end: self.position,
            },
        })
    }

    pub fn next_token(&mut self) -> Result<Option<Token<'source>>, LexError> {
        self.skip_trivia(true)?;
        let start = self.position;
        let Some(&byte) = self.bytes().get(start) else {
            return Ok(None);
        };

        if byte == b'b'
            && self.bytes().get(start + 1) == Some(&b'r')
            && let Some(token) = self.raw_string(start, 2, TokenKind::ByteString)?
        {
            return Ok(Some(token));
        }
        if byte == b'c'
            && self.bytes().get(start + 1) == Some(&b'r')
            && let Some(token) = self.raw_string(start, 2, TokenKind::CString)?
        {
            return Ok(Some(token));
        }
        if byte == b'r'
            && let Some(token) = self.raw_string(start, 1, TokenKind::String)?
        {
            return Ok(Some(token));
        }
        if byte == b'b' && self.bytes().get(start + 1) == Some(&b'"') {
            self.position += 1;
            return self.quoted(start, b'"', TokenKind::ByteString).map(Some);
        }
        if byte == b'c' && self.bytes().get(start + 1) == Some(&b'"') {
            self.position += 1;
            return self.quoted(start, b'"', TokenKind::CString).map(Some);
        }
        if byte == b'b' && self.bytes().get(start + 1) == Some(&b'\'') {
            self.position += 1;
            return self
                .quoted(start, b'\'', TokenKind::ByteCharacter)
                .map(Some);
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let raw = self.bytes().get(start..start + 2) == Some(b"r#");
            let name_start = if raw { start + 2 } else { start };
            if raw
                && !self
                    .bytes()
                    .get(name_start)
                    .is_some_and(|value| value.is_ascii_alphabetic() || *value == b'_')
            {
                return Err(LexError {
                    kind: LexErrorKind::InvalidRawIdentifier,
                    span: Span {
                        start,
                        end: name_start,
                    },
                });
            }
            self.position = name_start + 1;
            while self
                .bytes()
                .get(self.position)
                .is_some_and(|value| value.is_ascii_alphanumeric() || *value == b'_')
            {
                self.position += 1;
            }
            let name = &self.source[name_start..self.position];
            let kind = if raw {
                if matches!(name, "_" | "self" | "Self" | "super" | "crate") {
                    return Err(LexError {
                        kind: LexErrorKind::InvalidRawIdentifier,
                        span: Span {
                            start,
                            end: self.position,
                        },
                    });
                }
                TokenKind::RawIdentifier
            } else if name == "gen" {
                TokenKind::ReservedKeyword
            } else {
                TokenKind::Identifier
            };
            return Ok(Some(self.finish(start, kind)));
        }
        if byte.is_ascii_digit() {
            self.position += 1;
            while self
                .bytes()
                .get(self.position)
                .is_some_and(|value| value.is_ascii_alphanumeric() || *value == b'_')
            {
                self.position += 1;
            }
            return Ok(Some(self.finish(start, TokenKind::Integer)));
        }
        if byte == b'"' {
            return self.quoted(start, byte, TokenKind::String).map(Some);
        }
        if byte == b'\'' {
            let raw = self.bytes().get(start..start + 3) == Some(b"'r#");
            let name_start = start + if raw { 3 } else { 1 };
            let valid_start = self
                .bytes()
                .get(name_start)
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
            if !raw && (!valid_start || self.bytes().get(name_start + 1) == Some(&b'\'')) {
                return self.quoted(start, byte, TokenKind::Character).map(Some);
            }
            self.position = name_start;
            if valid_start {
                self.position += 1;
                while self
                    .bytes()
                    .get(self.position)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                {
                    self.position += 1;
                }
            }
            let name = &self.source[name_start..self.position];
            if raw && (!valid_start || matches!(name, "_" | "self" | "Self" | "super" | "crate")) {
                return Err(LexError {
                    kind: LexErrorKind::InvalidRawLifetime,
                    span: Span {
                        start,
                        end: self.position,
                    },
                });
            }
            let kind = if raw {
                TokenKind::RawLifetime
            } else {
                TokenKind::Lifetime
            };
            return Ok(Some(self.finish(start, kind)));
        }

        if matches!(self.bytes().get(start..start + 3), Some(b"<<=" | b">>=")) {
            self.position += 3;
            return Ok(Some(self.finish(start, TokenKind::Operator)));
        }
        let pair = self.bytes().get(start..start + 2);
        let paired_kind = match pair {
            Some(b"::") => Some(TokenKind::PathSeparator),
            Some(b"->") => Some(TokenKind::Arrow),
            Some(b"=>") => Some(TokenKind::FatArrow),
            Some(
                b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||" | b"<<" | b">>" | b"+=" | b"-="
                | b"*=" | b"/=" | b"%=" | b"&=" | b"|=" | b"^=",
            ) => Some(TokenKind::Operator),
            _ => None,
        };
        if let Some(kind) = paired_kind {
            self.position += 2;
            return Ok(Some(self.finish(start, kind)));
        }
        let kind = match byte {
            b'(' => TokenKind::OpenParen,
            b')' => TokenKind::CloseParen,
            b'{' => TokenKind::OpenBrace,
            b'}' => TokenKind::CloseBrace,
            b'[' => TokenKind::OpenBracket,
            b']' => TokenKind::CloseBracket,
            b';' => TokenKind::Semicolon,
            b',' => TokenKind::Comma,
            b'.' => TokenKind::Dot,
            b':' => TokenKind::Colon,
            b'#' => TokenKind::Pound,
            b'!' => TokenKind::Bang,
            b'?' => TokenKind::Question,
            b'+' | b'-' | b'*' | b'/' | b'%' | b'=' | b'<' | b'>' | b'&' | b'|' | b'^' | b'~'
            | b'@' => TokenKind::Operator,
            _ => {
                let width = self.source[start..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                return Err(LexError {
                    kind: LexErrorKind::UnexpectedByte,
                    span: Span {
                        start,
                        end: start + width,
                    },
                });
            }
        };
        self.position += 1;
        Ok(Some(self.finish(start, kind)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_tokens(source: &str, expected: &[(TokenKind, &str)]) {
        let mut lexer = Lexer::new(source);
        for &(kind, text) in expected {
            let token = lexer.next_token().unwrap().expect("missing token");
            assert_eq!((token.kind, token.text), (kind, text));
            assert_eq!(&source[token.span.start..token.span.end], text);
        }
        assert_eq!(lexer.next_token(), Ok(None));
    }

    #[test]
    fn tokenizes_a_minimal_rust_item() {
        assert_tokens(
            "fn main() { let answer = 42_u8; }",
            &[
                (TokenKind::Identifier, "fn"),
                (TokenKind::Identifier, "main"),
                (TokenKind::OpenParen, "("),
                (TokenKind::CloseParen, ")"),
                (TokenKind::OpenBrace, "{"),
                (TokenKind::Identifier, "let"),
                (TokenKind::Identifier, "answer"),
                (TokenKind::Operator, "="),
                (TokenKind::Integer, "42_u8"),
                (TokenKind::Semicolon, ";"),
                (TokenKind::CloseBrace, "}"),
            ],
        );
    }

    #[test]
    fn separates_lifetimes_from_character_literals() {
        assert_tokens(
            "&'input str 'x' '\\n' b'\\xFF'",
            &[
                (TokenKind::Operator, "&"),
                (TokenKind::Lifetime, "'input"),
                (TokenKind::Identifier, "str"),
                (TokenKind::Character, "'x'"),
                (TokenKind::Character, "'\\n'"),
                (TokenKind::ByteCharacter, "b'\\xFF'"),
            ],
        );
    }

    #[test]
    fn skips_nested_comments_and_line_comments() {
        assert_tokens(
            "a /* outer /* inner */ end */ // rest\n b",
            &[(TokenKind::Identifier, "a"), (TokenKind::Identifier, "b")],
        );
    }

    #[test]
    fn recognizes_rust_source_whitespace_and_preserves_utf8_error_spans() {
        assert_tokens(
            "a\t\u{000b}\u{000c}\r\n \u{0085}\u{200e}\u{200f}\u{2028}\u{2029}b",
            &[(TokenKind::Identifier, "a"), (TokenKind::Identifier, "b")],
        );
        let source = "a\u{00a0}b";
        let mut lexer = Lexer::new(source);
        assert_eq!(lexer.next_token().unwrap().unwrap().text, "a");
        let error = lexer.next_token().unwrap_err();
        assert_eq!(error.kind, LexErrorKind::UnexpectedByte);
        assert_eq!(&source[error.span.start..error.span.end], "\u{00a0}");
    }

    #[test]
    fn reports_bounded_unterminated_input() {
        let mut lexer = Lexer::new("/* open");
        assert_eq!(
            lexer.next_token(),
            Err(LexError {
                kind: LexErrorKind::UnterminatedBlockComment,
                span: Span { start: 0, end: 7 },
            })
        );
        let mut lexer = Lexer::new("\"open");
        assert_eq!(
            lexer.next_token().unwrap_err().kind,
            LexErrorKind::UnterminatedString
        );
        let mut lexer = Lexer::new("r##\"open\"#");
        assert_eq!(
            lexer.next_token().unwrap_err().kind,
            LexErrorKind::UnterminatedString
        );
    }

    #[test]
    fn tokenizes_bounded_raw_strings_without_interpreting_contents() {
        assert_tokens(
            "r\"plain\\n\" r##\"embedded \"# and \\u{41}\"## rust",
            &[
                (TokenKind::String, "r\"plain\\n\""),
                (TokenKind::String, "r##\"embedded \"# and \\u{41}\"##"),
                (TokenKind::Identifier, "rust"),
            ],
        );
    }

    #[test]
    fn raw_identifiers_preserve_spelling_and_distinguish_rust_2024_keyword() {
        let source = r##"r#gen gen r#"text"# r#_name r#true"##;
        assert_tokens(
            source,
            &[
                (TokenKind::RawIdentifier, "r#gen"),
                (TokenKind::ReservedKeyword, "gen"),
                (TokenKind::String, r##"r#"text"#"##),
                (TokenKind::RawIdentifier, "r#_name"),
                (TokenKind::RawIdentifier, "r#true"),
            ],
        );
        let token = Lexer::new(source).next_token().unwrap().unwrap();
        assert_eq!(token.identifier().unwrap().text, "gen");
        assert_eq!(token.identifier().unwrap().span, token.span);

        for source in ["r#_", "r#self", "r#Self", "r#super", "r#crate", "r#"] {
            assert_eq!(
                Lexer::new(source).next_token(),
                Err(LexError {
                    kind: LexErrorKind::InvalidRawIdentifier,
                    span: Span {
                        start: 0,
                        end: source.len()
                    },
                }),
            );
        }
    }

    #[test]
    fn distinguishes_cooked_and_raw_byte_strings() {
        assert_tokens(
            "b\"A\\xFF\" br##\"raw\\n\"#text\"##",
            &[
                (TokenKind::ByteString, "b\"A\\xFF\""),
                (TokenKind::ByteString, "br##\"raw\\n\"#text\"##"),
            ],
        );
    }

    #[test]
    fn distinguishes_cooked_and_raw_c_strings() {
        assert_tokens(
            "c\"hello\\n\" cr##\"raw\\n\"#text\"##",
            &[
                (TokenKind::CString, "c\"hello\\n\""),
                (TokenKind::CString, "cr##\"raw\\n\"#text\"##"),
            ],
        );
    }

    #[test]
    fn recognizes_multi_byte_punctuation_before_single_byte_forms() {
        assert_tokens(
            "a::b -> c => d == e",
            &[
                (TokenKind::Identifier, "a"),
                (TokenKind::PathSeparator, "::"),
                (TokenKind::Identifier, "b"),
                (TokenKind::Arrow, "->"),
                (TokenKind::Identifier, "c"),
                (TokenKind::FatArrow, "=>"),
                (TokenKind::Identifier, "d"),
                (TokenKind::Operator, "=="),
                (TokenKind::Identifier, "e"),
            ],
        );
    }
}
