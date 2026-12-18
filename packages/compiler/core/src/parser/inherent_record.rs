const MAX_INHERENT_RECORD_CONSTANTS: usize = 8;
const MAX_EXTERNAL_RECORD_LIFETIMES: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InherentRecordConstant<'source> {
    pub(crate) name: Token<'source>,
    pub(crate) field: Token<'source>,
    pub(crate) value: bool,
    pub(crate) public: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InherentRecordImpl<'source> {
    pub(crate) owner: TypeRef<'source>,
    pub(crate) constants: [Option<InherentRecordConstant<'source>>; MAX_INHERENT_RECORD_CONSTANTS],
}

impl<'source> Parser<'source> {
    fn inherent_record_owner(&mut self) -> Result<Option<TypeRef<'source>>, ParseError> {
        let mut probe = Self {
            source: self.source,
            lexer: self.lexer.clone(),
            lookahead: self.lookahead,
            configuration_target: self.configuration_target,
            configuration_features: self.configuration_features,
        };
        let Some(first) = probe.peek()? else { return Ok(None) };
        let last = if matches!(first.text, "self" | "crate") {
            probe.take()?;
            if probe.take_text("::")?.is_none() {
                return Ok(None);
            }
            probe.named_identifier()?
        } else if let Some(name) = first.value_identifier().filter(|name| name.text != "_") {
            probe.take()?;
            name
        } else {
            return Ok(None);
        };
        if !probe.peek()?.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
            return Ok(None);
        }
        let span = Span { start: first.span.start, end: last.span.end };
        *self = probe;
        Ok(Some(TypeRef { text: &self.source[span.start..span.end], span }))
    }

    fn inherent_record_impl(
        &mut self,
        owner: TypeRef<'source>,
    ) -> Result<InherentRecordImpl<'source>, ParseError> {
        let invalid = ParseErrorKind::UnsupportedInherentRecordImpl;
        self.expect_kind(TokenKind::OpenBrace, invalid)?;
        let mut constants = [None; MAX_INHERENT_RECORD_CONSTANTS];
        let mut count = 0;
        while self.take_text("}")?.is_none() {
            let public = self.visibility()? == Some(true);
            self.expect_inherent_token("const")?;
            let name = self.named_identifier()?;
            self.expect_kind(TokenKind::Colon, invalid)?;
            self.expect_inherent_token("Self")?;
            self.expect_inherent_token("=")?;
            self.expect_inherent_token("Self")?;
            self.expect_kind(TokenKind::OpenBrace, invalid)?;
            let field = self.named_identifier()?;
            self.expect_kind(TokenKind::Colon, invalid)?;
            let value = self.take()?;
            let value = match value.map(|token| token.text) {
                Some("true") => true,
                Some("false") => false,
                _ => return Err(self.error(invalid, value)),
            };
            self.take_text(",")?;
            self.expect_kind(TokenKind::CloseBrace, invalid)?;
            self.expect_kind(TokenKind::Semicolon, invalid)?;
            let Some(slot) = constants.get_mut(count) else {
                return Err(self.error(ParseErrorKind::TooManyInherentConstants, Some(name)));
            };
            *slot = Some(InherentRecordConstant { name, field, value, public });
            count += 1;
        }
        Ok(InherentRecordImpl { owner, constants })
    }

    fn expect_inherent_token(&mut self, text: &str) -> Result<(), ParseError> {
        let token = self.take()?;
        if !token.is_some_and(|token| token.text == text) {
            return Err(self.error(ParseErrorKind::UnsupportedInherentRecordImpl, token));
        }
        Ok(())
    }
}

impl<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    Module<'source, MAX_ITEMS, MAX_PARAMETERS>
{
    pub(crate) fn local_record(
        &self,
        path: &'source str,
    ) -> Option<&StructDeclaration<'source>> {
        let crate::semantics::ResolvedSourceType::Struct { declaration, .. } =
            crate::semantics::resolve_module_type_name(self, path).ok()?
        else {
            return None;
        };
        Some(declaration)
    }

    fn validate_inherent_records(&self) -> Result<(), ParseError> {
        for (index, item) in self.items().iter().enumerate() {
            let Some(Item::InherentRecordImpl(implementation)) = item else { continue };
            let Some(record) = self.local_record(implementation.owner.text) else {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedInherentRecordOwner,
                    span: implementation.owner.span,
                });
            };
            for (member_index, member) in implementation.constants.iter().enumerate() {
                let Some(member) = member else { break };
                let [Some(field)] = record.fields() else {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnsupportedInherentRecordField,
                        span: member.field.span,
                    });
                };
                if field.name != Some(member.field.text)
                    || !matches!(
                        crate::semantics::resolve_module_type_name(self, field.ty.text),
                        Ok(crate::semantics::ResolvedSourceType::Scalar("bool"))
                    )
                {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnsupportedInherentRecordField,
                        span: member.field.span,
                    });
                }
                let duplicates = |prior: &InherentRecordConstant<'_>| prior.name.text == member.name.text;
                let prior_blocks = self.items()[..index].iter().flatten()
                    .filter_map(|item| match item {
                        Item::InherentRecordImpl(prior)
                            if self.local_record(prior.owner.text)
                                .is_some_and(|owner| owner.name == record.name) =>
                        {
                            Some(&prior.constants)
                        }
                        _ => None,
                    })
                    .flat_map(|constants| constants.iter().flatten());
                if implementation.constants[..member_index].iter().flatten()
                    .chain(prior_blocks).any(duplicates)
                {
                    return Err(ParseError {
                        kind: ParseErrorKind::DuplicateInherentConstant,
                        span: member.name.span,
                    });
                }
            }
        }
        Ok(())
    }
}


#[derive(Clone, Copy)]
struct StandaloneDerives(u8);

impl StandaloneDerives {
    fn has_copy(self) -> bool {
        self.0 & 3 == 3
    }

    fn equality_is_valid(self) -> bool {
        self.0 & 8 == 0 || self.0 & 16 != 0
    }
}

impl<'source> Parser<'source> {
    fn standalone_derives(
        &mut self,
        crate_name: &str,
        invalid: ParseErrorKind,
        allow_default: bool,
    ) -> Result<StandaloneDerives, ParseError> {
        if flat_type_name(crate_name) != Some((crate_name, false)) || crate_name == "core" {
            return Err(self.error(invalid, None));
        }
        self.lexer.skip_source_header();
        let mut derives = 0u8;
        while self.take_text("#")?.is_some() {
            self.expect_kind(TokenKind::OpenBracket, invalid)?;
            let attribute = self.take()?;
            if !attribute.is_some_and(|token| token.text == "derive") {
                return Err(self.error(invalid, attribute));
            }
            self.expect_kind(TokenKind::OpenParen, invalid)?;
            while self.take_text(")")?.is_none() {
                let derive = self.take()?;
                let flag = match derive.map(|token| token.text) {
                    Some("Clone") => 1,
                    Some("Copy") => 2,
                    Some("Debug") => 4,
                    Some("Eq") => 8,
                    Some("PartialEq") => 16,
                    Some("Default") if allow_default => 32,
                    _ => return Err(self.error(invalid, derive)),
                };
                if derives & flag != 0 {
                    return Err(self.error(invalid, derive));
                }
                derives |= flag;
                if self.take_text(",")?.is_none() {
                    self.expect_kind(TokenKind::CloseParen, invalid)?;
                    break;
                }
            }
            self.expect_kind(TokenKind::CloseBracket, invalid)?;
        }
        Ok(StandaloneDerives(derives))
    }
}


/// An explicitly supplied public record whose native layout may be unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalRecord<'source> {
    pub(crate) crate_name: &'source str,
    pub(crate) declaration: StructDeclaration<'source>,
    pub(crate) implementation: Option<InherentRecordImpl<'source>>,
    pub(crate) layout: Option<crate::semantics::CStructLayout>,
    lifetime_count: usize,
    pub(crate) target: crate::TargetLayout,
}

impl<'source> ExternalRecord<'source> {
    /// Reads a standalone record and, for a public Boolean field, optional inherent constants.
    /// Records naming a field dependency can be imported by name before their layout is known.
    pub fn parse(
        crate_name: &'source str,
        source: &'source str,
        target: crate::TargetLayout,
    ) -> Result<Self, ParseError> {
        let mut parser = Parser::new(source).with_target_layout(target);
        let invalid = ParseErrorKind::UnsupportedExternalRecordDeclaration;
        let derives = parser.standalone_derives(crate_name, invalid, true)?;
        let public = parser.visibility()? == Some(true);
        let keyword = parser.take()?;
        let keyword = keyword
            .filter(|token| public && token.text == "struct")
            .ok_or_else(|| parser.error(invalid, keyword))?;
        let mut lifetimes = [None; MAX_EXTERNAL_RECORD_LIFETIMES];
        let declaration = parser.struct_declaration(
            keyword, public, false, false, None, None, Some(&mut lifetimes),
        )?;
        let lifetime_count = lifetimes.iter().flatten().count();
        if !derives.has_copy() || !derives.equality_is_valid() || declaration.has_value_constructor {
            return Err(parser.error(invalid, Some(keyword)));
        }
        let layout = (lifetime_count == 0)
            .then(|| crate::semantics::standalone_native_scalar_struct_layout(&declaration, target))
            .flatten();
        let Some(impl_keyword) = parser.take()? else {
            let supported = if lifetime_count == 0 {
                layout.is_some() || has_named_field_dependency(&declaration)
            } else {
                external_fields_use_declared_lifetimes(&declaration, &lifetimes[..lifetime_count])
            };
            if !supported {
                return Err(parser.error(invalid, Some(keyword)));
            }
            return Ok(Self { crate_name, declaration, implementation: None, layout, lifetime_count, target });
        };
        let [Some(field)] = declaration.fields() else {
            return Err(parser.error(invalid, Some(impl_keyword)));
        };
        if layout.is_none() || impl_keyword.text != "impl" || !field.public
            || ungrouped_type(field.ty.text) != "bool"
        {
            return Err(parser.error(invalid, Some(impl_keyword)));
        }
        let impl_keyword = Some(impl_keyword);
        let owner = parser.inherent_record_owner()?
            .filter(|owner| flat_type_name(owner.text).map(|(name, _)| name) == Some(declaration.name))
            .ok_or_else(|| parser.error(invalid, impl_keyword))?;
        let implementation = parser.inherent_record_impl(owner)?;
        if let Some(trailing) = parser.take()? {
            return Err(parser.error(invalid, Some(trailing)));
        }
        for (index, member) in implementation.constants.iter().enumerate() {
            let Some(member) = member else { break };
            if field.name != Some(member.field.text) {
                return Err(parser.error(ParseErrorKind::UnsupportedInherentRecordField, Some(member.field)));
            }
            if implementation.constants[..index].iter().flatten()
                .any(|prior| prior.name.text == member.name.text)
            {
                return Err(parser.error(ParseErrorKind::DuplicateInherentConstant, Some(member.name)));
            }
        }
        Ok(Self { crate_name, declaration, implementation: Some(implementation), layout, lifetime_count, target })
    }
}

impl<'source> Parser<'source> {
    fn external_record_lifetime_parameters(
        &mut self,
        lifetimes: &mut [Option<&'source str>; MAX_EXTERNAL_RECORD_LIFETIMES],
    ) -> Result<(), ParseError> {
        let invalid = ParseErrorKind::UnsupportedExternalRecordDeclaration;
        for index in 0..lifetimes.len() {
            let token = self.take()?;
            let name = token.and_then(Token::lifetime_identifier)
                .filter(|name| *name != "static" && !lifetimes[..index].contains(&Some(*name)))
                .ok_or_else(|| self.error(invalid, token))?;
            lifetimes[index] = Some(name);
            if self.take_text(">")?.is_some() {
                return Ok(());
            }
            self.expect_kind(TokenKind::Comma, invalid)?;
            if self.take_text(">")?.is_some() {
                return Ok(());
            }
        }
        let token = self.peek()?;
        Err(self.error(invalid, token))
    }
}

fn external_fields_use_declared_lifetimes(
    declaration: &StructDeclaration<'_>,
    lifetimes: &[Option<&str>],
) -> bool {
    let mut used = [false; MAX_EXTERNAL_RECORD_LIFETIMES];
    for field in declaration.fields().iter().flatten() {
        let mut tokens = Lexer::new(field.ty.text);
        loop {
            match tokens.next_token() {
                Ok(Some(token)) if matches!(token.kind, TokenKind::Lifetime | TokenKind::RawLifetime) => {
                    let Some(name) = token.lifetime_identifier() else { return false };
                    if name != "static" {
                        let Some(index) = lifetimes.iter().position(|&lifetime| lifetime == Some(name))
                            else { return false };
                        used[index] = true;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => return false,
            }
        }
    }
    used[..lifetimes.len()].iter().all(|&used| used)
}

fn record_lifetime_application(text: &str) -> Option<(&str, usize, bool)> {
    let (base, parameters) = text.split_once('<')?;
    flat_type_name(base)?;
    let mut tokens = Lexer::new(parameters);
    let mut current = tokens.next_token().ok()??;
    let mut count = 0;
    let mut is_static = true;
    while current.text != ">" {
        if !matches!(current.kind, TokenKind::Lifetime | TokenKind::RawLifetime) {
            return None;
        }
        count += 1;
        is_static &= current.text == "'static";
        let separator = tokens.next_token().ok()??;
        current = match separator.text {
            ">" => separator,
            "," => tokens.next_token().ok()??,
            _ => return None,
        };
    }
    (count != 0 && tokens.next_token().ok()?.is_none()).then_some((base, count, is_static))
}

fn has_named_field_dependency(declaration: &StructDeclaration<'_>) -> bool {
    let mut dependency = false;
    for field in declaration.fields().iter().flatten() {
        if prelude_option_payload(field.ty.text).is_some() {
            dependency = true;
            continue;
        }
        let Some((name, qualified)) = flat_type_name(ungrouped_type(field.ty.text)) else {
            return false;
        };
        dependency |= qualified || !is_primitive_type_name(name);
    }
    dependency
}

impl<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    Module<'source, MAX_ITEMS, MAX_PARAMETERS>
{
    pub(crate) fn external_record_declaration<'name>(
        &'name self,
        name: &'name str,
    ) -> Option<&'name ExternalRecord<'source>> {
        self.external_record_binding(name).filter(|record| record.lifetime_count == 0)
    }

    pub(crate) fn external_static_record_declaration<'name>(
        &'name self,
        name: &'name str,
    ) -> Option<&'name ExternalRecord<'source>> {
        let (base, count, is_static) = record_lifetime_application(name)?;
        let record = self.external_record_binding(base)?;
        (is_static && record.lifetime_count == count).then_some(record)
    }

    fn external_record_binding<'name>(&'name self, name: &'name str) -> Option<&'name ExternalRecord<'source>> {
        if self.external_records.is_empty() {
            return None;
        }
        let TypeBinding::ExternalRecord(index) = self.external_type_binding(name)? else {
            return None;
        };
        self.external_records.get(index)
    }

    fn supplies_external_crate(&self, crate_name: &str) -> bool {
        #[cfg(test)]
        if self.external_array_aliases.iter().any(|item| item.key().0 == crate_name) {
            return true;
        }
        self.external_enums().any(|item| item.crate_name == crate_name)
            || self.external_records.iter().any(|item| item.crate_name == crate_name)
            || self.external_constants.iter().any(|item| item.crate_name == crate_name)
    }

    fn external_type_import(
        &self,
        crate_name: &str,
        name: &str,
        relative_root: Option<Span>,
    ) -> Option<ExternalUse> {
        #[cfg(test)]
        if let Some(declaration) = self.external_array_aliases.iter()
            .position(|item| item.key() == (crate_name, name))
        {
            return Some(ExternalUse::ArrayAlias { declaration, relative_root });
        }
        if let Some(declaration) = self.external_enums().position(|item| {
            item.crate_name == crate_name && item.declaration.name == name
        }) {
            Some(ExternalUse::UnitEnum { declaration, relative_root })
        } else if let Some(declaration) = self.external_records.iter().position(|item| {
            item.crate_name == crate_name && item.declaration.name == name
        }) {
            Some(ExternalUse::Record { declaration, relative_root })
        } else {
            let declaration = self.external_constants.iter().position(|item| {
                item.crate_name == crate_name && item.name == name
            })?;
            Some(ExternalUse::Constant { declaration: u8::try_from(declaration).ok()?, relative_root })
        }
    }
}
