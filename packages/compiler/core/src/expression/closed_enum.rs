#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ClosedEnumName<'source> {
    Local(&'source str),
    External { crate_name: &'source str, enum_name: &'source str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClosedEnumType<'source> {
    pub(crate) name: ClosedEnumName<'source>,
    pub(crate) variants: u16,
}

#[derive(Clone, Copy)]
pub(crate) struct ClosedEnumVariant<'source> {
    pub(crate) ty: ClosedEnumType<'source>,
    pub(crate) index: u16,
    pub(crate) field: Option<ClosedEnumType<'source>>,
}

#[derive(Clone, Copy)]
pub(crate) struct ClosedEnumValue<'source> {
    pub(crate) ty: ClosedEnumType<'source>,
    index: Option<u16>,
    field: Option<u16>,
}

pub(crate) type ClosedEnumBinding<'source> = (&'source str, ClosedEnumValue<'source>);
pub(crate) const MAX_CLOSED_ENUM_BINDINGS: usize = MAX_EXPRESSION_DEPTH;

type ResolveClosedEnumVariant<'source, 'resolver> =
    &'resolver dyn Fn(&'source str, &str) -> Option<ClosedEnumVariant<'source>>;

impl<'source, const MAX_NODES: usize> ExpressionParser<'source, MAX_NODES> {
    fn associated_value_path(&mut self) -> Result<Option<(&'source str, Token<'source>)>, ExpressionError> {
        let Some(first) = self.take()?.filter(|token| {
            matches!(token.text, "self" | "crate") || token.value_identifier().is_some()
        }) else {
            return Ok(None);
        };
        if !self.peek()?.is_some_and(|token| token.kind == TokenKind::PathSeparator) {
            return Ok(None);
        }
        self.take()?;
        let Some(member) = self.take()?.and_then(Token::value_identifier) else {
            return Ok(None);
        };
        let (name, variant) = if matches!(first.text, "self" | "crate") {
            self.expect_layout_token("::")?;
            let variant = self.take()?.and_then(Token::value_identifier);
            let span = Span { start: first.span.start, end: member.span.end };
            (self.lexer.source_text(span), variant)
        } else {
            (Some(first.text), Some(member))
        };
        Ok(name.zip(variant))
    }

    fn closed_enum_variant(
        &mut self,
        resolve: ResolveClosedEnumVariant<'source, '_>,
    ) -> Result<Option<ClosedEnumVariant<'source>>, ExpressionError> {
        Ok(self.associated_value_path()?.and_then(|(name, variant)| resolve(name, variant.text)))
    }

    pub(crate) fn parse_closed_enum_constructor(
        mut self,
        resolve: ResolveClosedEnumVariant<'source, '_>,
    ) -> Result<Option<ClosedEnumValue<'source>>, ExpressionError> {
        let Some(variant) = self.closed_enum_variant(resolve)? else {
            return Ok(None);
        };
        let field = if let Some(ty) = variant.field {
            self.expect_layout_token("(")?;
            let field = self.closed_enum_variant(resolve)?;
            let Some(field) = field.filter(|field| field.ty == ty && field.field.is_none()) else {
                return Err(self.error(ExpressionErrorKind::InvalidClosedEnumConstructor, self.lookahead));
            };
            if self.peek()?.is_some_and(|token| token.kind == TokenKind::Comma) {
                self.take()?;
            }
            self.expect_layout_token(")")?;
            Some(field.index)
        } else {
            None
        };
        if let Some(extra) = self.take()? {
            return Err(self.error(ExpressionErrorKind::InvalidClosedEnumConstructor, Some(extra)));
        }
        Ok(Some(ClosedEnumValue { ty: variant.ty, index: Some(variant.index), field }))
    }

    pub(crate) fn fold_closed_enum_match(
        mut self,
        bindings: &mut [Option<ClosedEnumBinding<'source>>; MAX_CLOSED_ENUM_BINDINGS],
        binding_count: usize,
        resolve: ResolveClosedEnumVariant<'source, '_>,
        result_type: IntegerType,
    ) -> Result<u128, ExpressionError> {
        let value = self.closed_enum_match(bindings, binding_count, resolve, result_type, 0)?;
        if let Some(extra) = self.take()? {
            return Err(self.error(ExpressionErrorKind::TrailingToken, Some(extra)));
        }
        value.ok_or_else(|| self.error(ExpressionErrorKind::ExpectedClosedEnumValue, None))
    }

    fn closed_enum_match(
        &mut self,
        bindings: &mut [Option<ClosedEnumBinding<'source>>; MAX_CLOSED_ENUM_BINDINGS],
        binding_count: usize,
        resolve: ResolveClosedEnumVariant<'source, '_>,
        result_type: IntegerType,
        depth: usize,
    ) -> Result<Option<u128>, ExpressionError> {
        if depth >= MAX_EXPRESSION_DEPTH {
            return Err(self.error(ExpressionErrorKind::NestingLimitExceeded, self.lookahead));
        }
        self.expect_layout_token("match")?;
        let name = self.take()?;
        let value = name.and_then(Token::value_identifier)
            .and_then(|name| bindings[..binding_count].iter().flatten().rev()
                .find(|(binding, _)| *binding == name.text)
                .map(|(_, value)| *value))
            .ok_or_else(|| self.error(ExpressionErrorKind::ExpectedClosedEnumValue, name))?;
        self.expect_layout_token("{")?;
        let mut covered = [false; 1 << u8::BITS];
        let mut count = 0;
        let mut wildcard = false;
        let mut selected = None;
        let close = loop {
            let pattern = self.peek()?;
            if let Some(close) = pattern.filter(|token| token.kind == TokenKind::CloseBrace) {
                self.take()?;
                break close;
            }
            if count == MAX_MATCH_PATTERNS {
                return Err(self.error(ExpressionErrorKind::TooManyMatchPatterns, pattern));
            }
            if wildcard {
                return Err(self.error(ExpressionErrorKind::ExpectedCloseBrace, pattern));
            }
            let mut branch_bindings = binding_count;
            let matches = if pattern.is_some_and(|token| token.text == "_") {
                self.take()?;
                wildcard = true;
                value.index.is_some()
            } else {
                let variant = self.closed_enum_variant(resolve)?
                    .filter(|variant| variant.ty == value.ty)
                    .ok_or_else(|| self.error(ExpressionErrorKind::InvalidClosedEnumPattern, pattern))?;
                covered[usize::from(variant.index)] = true;
                let matches = value.index == Some(variant.index);
                if let Some(field) = variant.field {
                    self.expect_layout_token("(")?;
                    let binding = self.take()?;
                    let binding = binding.and_then(Token::value_identifier).ok_or_else(|| {
                        self.error(ExpressionErrorKind::InvalidClosedEnumPattern, binding)
                    })?;
                    if binding.text != "_" {
                        let Some(slot) = bindings.get_mut(binding_count) else {
                            return Err(self.error(ExpressionErrorKind::NestingLimitExceeded, Some(binding)));
                        };
                        *slot = Some((binding.text, ClosedEnumValue {
                            ty: field,
                            index: value.field.filter(|_| matches),
                            field: None,
                        }));
                        branch_bindings += 1;
                    }
                    if self.peek()?.is_some_and(|token| token.kind == TokenKind::Comma) {
                        self.take()?;
                    }
                    self.expect_layout_token(")")?;
                }
                matches
            };
            self.expect_layout_token("=>")?;
            // Validate even an unselected arm. Its projected payload is
            // unknown, but its type and exhaustiveness are still checked.
            let result = if self.peek()?.is_some_and(|token| token.text == "match") {
                self.closed_enum_match(bindings, branch_bindings, resolve, result_type, depth + 1)?
            } else {
                Some(self.closed_integer_literal(result_type, ExpressionErrorKind::UnsupportedClosedEnumMatchArm)?)
            };
            if matches && selected.is_none() {
                selected = result;
            }
            count += 1;
            if self.peek()?.is_some_and(|token| token.kind == TokenKind::Comma) {
                self.take()?;
            } else if !self.peek()?.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                return Err(self.error(ExpressionErrorKind::ExpectedComma, self.lookahead));
            }
        };
        if !wildcard && !covered[..usize::from(value.ty.variants)].iter().all(|covered| *covered) {
            return Err(self.error(ExpressionErrorKind::NonExhaustiveMatch, Some(close)));
        }
        Ok(selected)
    }

    fn closed_integer_literal(
        &mut self,
        ty: IntegerType,
        kind: ExpressionErrorKind,
    ) -> Result<u128, ExpressionError> {
        let negative = self.peek()?.is_some_and(|token| token.text == "-");
        if negative {
            self.take()?;
        }
        let token = self.take()?;
        let invalid = || self.error(kind, token);
        let literal = decode_integer(token.filter(|token| token.kind == TokenKind::Integer)
            .ok_or_else(invalid)?)?;
        if literal.suffix.is_some_and(|suffix| IntegerType::from_name(suffix) != Some(ty)) {
            return Err(invalid());
        }
        let value = if negative {
            negate_signed_magnitude(literal.value, ty, 64)
        } else if ty.is_signed() && literal.value > i128::MAX as u128 {
            Err(ConstEvalError::Overflow)
        } else {
            ascribe_integer(literal.value, ty, 64)
        };
        value.map_err(|_| invalid())
    }
}
