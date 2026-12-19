use crate::lexer::canonical_lifetime_name;
use crate::{
    ExpressionError, ExpressionParser, ExpressionTree, LexError, Lexer, Span, Token, TokenKind,
};

pub(crate) const MAX_DELIMITER_DEPTH: usize = 64;
const MAX_ENUM_VARIANTS: usize = 256;
const MAX_ENUM_DISCRIMINANT_NODES: usize = 16;
const MAX_LOOP_ASSIGNMENTS: usize = 4;
pub const MAX_LOOP_OPERATIONS: usize = 8;
pub const MAX_CONDITIONAL_LOOP_ACTIONS: usize = 4;
pub const MAX_CONDITIONAL_LOOP_ELSE_ARMS: usize = 4;
pub const MAX_NESTED_LOOP_ACTIONS: usize = 4;
pub const MAX_NESTED_LOOP_BLOCKS: usize = 4;
pub const MAX_NESTED_LOOP_CONDITIONAL_BLOCKS: usize = 4;
pub const MAX_NESTED_LOOP_CONDITIONAL_ELSE_ARMS: usize = 4;
pub const MAX_NESTED_LOOP_CONDITIONAL_BREAKS: usize = 4;
pub const MAX_NESTED_LOOP_CONDITIONAL_CONTINUES: usize = 4;
pub const MAX_NESTED_LOOP_CONDITIONAL_RETURNS: usize = 4;
pub const MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS: usize = 4;
pub const MAX_BODY_STATEMENTS: usize = 32;
pub const MAX_BODY_EXPRESSION_STATEMENTS: usize = 8;
pub const MAX_BODY_RETURNS: usize = 8;
pub const MAX_CONDITIONAL_RETURN_BRANCHES: usize = 4;
pub const MAX_BODY_CONDITIONAL_ASSIGNMENTS: usize = 8;
pub const MAX_FUNCTION_WHERE_PREDICATES: usize = 8;
pub const MAX_TRAIT_SUPERTRAITS: usize = 8;
pub const MAX_TRAIT_ASSOCIATED_TYPES: usize = 8;
const MAX_TRAIT_ASSOCIATED_CONSTANTS: usize = 8;
const MAX_TRAIT_METHODS: usize = 8;
pub(crate) const MAX_TRAIT_METHOD_PARAMETERS: usize = 8;
pub const MAX_SOURCE_TRAIT_ARGUMENTS: usize = 8;
pub const MAX_CONDITIONAL_ASSIGNMENT_BRANCHES: usize = 4;
pub const MAX_CONDITIONAL_BRANCH_ACTIONS: usize = 4;
const MAX_BODY_TAIL_EXPRESSION_NODES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeRef<'source> {
    pub text: &'source str,
    pub span: Span,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitProjectionTypeRef<'source> {
    pub self_type: TypeRef<'source>,
    pub trait_name: &'source str,
    pub trait_name_span: Span,
    trait_arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
    trait_argument_count: usize,
    pub associated_type: &'source str,
    pub associated_type_span: Span,
}

impl<'source> TraitProjectionTypeRef<'source> {
    pub fn trait_arguments(&self) -> &[Option<TypeRef<'source>>] {
        &self.trait_arguments[..self.trait_argument_count]
    }

    pub const fn trait_argument_count(&self) -> usize {
        self.trait_argument_count
    }
}

impl<'source> TypeRef<'source> {
    fn type_placeholder_span(self) -> Result<Option<Span>, LexError> {
        let mut lexer = Lexer::new(self.text);
        let mut brace_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut array_length_depth = None;
        while let Some(token) = lexer.next_token()? {
            if token.kind == TokenKind::Identifier
                && token.text == "_"
                && brace_depth == 0
                && array_length_depth.is_none()
            {
                return Ok(Some(Span {
                    start: self.span.start + token.span.start,
                    end: self.span.start + token.span.end,
                }));
            }
            match token.kind {
                TokenKind::OpenBrace => brace_depth += 1,
                TokenKind::CloseBrace => brace_depth = brace_depth.saturating_sub(1),
                TokenKind::OpenBracket if brace_depth == 0 => bracket_depth += 1,
                TokenKind::Semicolon if brace_depth == 0 && bracket_depth != 0 => {
                    array_length_depth.get_or_insert(bracket_depth);
                }
                TokenKind::CloseBracket if brace_depth == 0 && bracket_depth != 0 => {
                    if array_length_depth == Some(bracket_depth) {
                        array_length_depth = None;
                    }
                    bracket_depth -= 1;
                }
                _ => {}
            }
        }
        Ok(None)
    }

    pub(crate) fn referent_or_self(self) -> Self {
        let text =
            reference_type_parts(self.text).map_or(self.text, |(reference, _)| reference.pointee);
        Self {
            text,
            span: Span {
                start: self.span.end - text.len(),
                end: self.span.end,
            },
        }
    }

    fn ungrouped(mut self) -> Self {
        for _ in 0..MAX_DELIMITER_DEPTH {
            let mut parser = Parser::new(self.text);
            if !matches!(parser.take_text("("), Ok(Some(_))) {
                break;
            }
            let Ok(inner) = parser.type_until(&[TokenKind::Comma, TokenKind::CloseParen]) else {
                break;
            };
            if !matches!(parser.take_text(")"), Ok(Some(_))) || !matches!(parser.peek(), Ok(None)) {
                break;
            }
            self = Self {
                text: inner.text,
                span: Span {
                    start: self.span.start + inner.span.start,
                    end: self.span.start + inner.span.end,
                },
            };
        }
        self
    }

    pub(crate) fn array_type_parts(self) -> Option<(&'source str, &'source str)> {
        let value = self.ungrouped();
        let mut parser = Parser::new(value.text);
        parser.take_text("[").ok().flatten()?;
        let element = parser.type_until(&[TokenKind::Semicolon]).ok()?;
        parser.take_text(";").ok().flatten()?;
        let length = parser.type_until(&[TokenKind::CloseBracket]).ok()?;
        parser.take_text("]").ok().flatten()?;
        parser
            .peek()
            .ok()?
            .is_none()
            .then_some((element.text, length.text))
    }

    pub(crate) fn tuple_type_fields(
        self,
    ) -> Option<[Option<TypeRef<'source>>; crate::expression::MAX_TUPLE_ELEMENTS]> {
        let value = self.ungrouped();
        let mut parser = Parser::new(value.text);
        parser.take_text("(").ok().flatten()?;
        let mut fields = [None; crate::expression::MAX_TUPLE_ELEMENTS];
        for index in 0..fields.len() {
            let field = parser
                .type_until(&[TokenKind::Comma, TokenKind::CloseParen])
                .ok()?;
            let separator = parser.take().ok().flatten()?;
            let complete = match separator.kind {
                TokenKind::CloseParen if index != 0 => true,
                TokenKind::Comma => parser.take_text(")").ok()?.is_some(),
                _ => return None,
            };
            fields[index] = Some(TypeRef {
                text: field.text,
                span: Span {
                    start: value.span.start + field.span.start,
                    end: value.span.start + field.span.end,
                },
            });
            if complete {
                return parser.peek().ok()?.is_none().then_some(fields);
            }
        }
        None
    }

    pub(crate) fn associated_type_path(self) -> Option<(TypeRef<'source>, TypeRef<'source>)> {
        let value = self.ungrouped();
        let mut parser = Parser::new(value.text);
        let receiver = match parser.take_text("Self").ok()? {
            Some(token) => token,
            None => parser.named_identifier().ok()?,
        };
        parser.take_text("::").ok().flatten()?;
        let associated = parser.named_identifier().ok()?;
        if parser.take().ok()?.is_some() {
            return None;
        }
        let located = |token: Token<'source>| TypeRef {
            text: token.text,
            span: Span {
                start: value.span.start + token.span.start,
                end: value.span.start + token.span.end,
            },
        };
        Some((located(receiver), located(associated)))
    }

    pub fn parse_trait_projection(
        self,
    ) -> Result<Option<TraitProjectionTypeRef<'source>>, ParseError> {
        let value = self.ungrouped();
        let mut parser = Parser::new(value.text);
        if parser.take_text("<")?.is_none() {
            return Ok(None);
        }
        let self_type = parser.type_until_text("as")?;
        let as_token = parser.take()?;
        if !as_token.is_some_and(|token| token.text == "as") {
            return Err(parser.error(ParseErrorKind::ExpectedIdentifier, as_token));
        }
        let trait_name = parser.local_trait_reference()?;
        let (trait_arguments, trait_argument_count, consumed_projection_close) =
            parser.source_trait_arguments()?;
        if !consumed_projection_close {
            let close = parser.take()?;
            if !close.is_some_and(|token| token.text == ">") {
                return Err(parser.error(ParseErrorKind::ExpectedType, close));
            }
        }
        let separator = parser.take()?;
        if !separator.is_some_and(|token| token.text == "::") {
            return Err(parser.error(ParseErrorKind::ExpectedIdentifier, separator));
        }
        let associated_type = parser.named_identifier()?;
        if let Some(extra) = parser.take()? {
            return Err(parser.error(ParseErrorKind::ExpectedSemicolon, Some(extra)));
        }
        let offset = value.span.start;
        let offset_type = |ty: TypeRef<'source>| TypeRef {
            text: ty.text,
            span: Span {
                start: ty.span.start + offset,
                end: ty.span.end + offset,
            },
        };
        let mut adjusted_arguments = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        for (index, argument) in trait_arguments[..trait_argument_count]
            .iter()
            .flatten()
            .enumerate()
        {
            adjusted_arguments[index] = Some(offset_type(*argument));
        }
        Ok(Some(TraitProjectionTypeRef {
            self_type: offset_type(self_type),
            trait_name: trait_name.text,
            trait_name_span: Span {
                start: trait_name.span.start + offset,
                end: trait_name.span.end + offset,
            },
            trait_arguments: adjusted_arguments,
            trait_argument_count,
            associated_type: associated_type.text,
            associated_type_span: Span {
                start: associated_type.span.start + offset,
                end: associated_type.span.end + offset,
            },
        }))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameter<'source> {
    pub name: &'source str,
    pub span: Span,
    pub ty: TypeRef<'source>,
}

pub use self::TraitImplementationWherePredicate as FunctionWherePredicate;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FunctionAbi {
    Rust,
    C,
    MrmlV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Function<'source, const MAX_PARAMETERS: usize> {
    pub public: bool,
    generic_parameters: &'source str,
    pub constant: bool,
    pub unsafe_function: bool,
    pub abi: FunctionAbi,
    pub no_mangle: bool,
    pub naked: bool,
    pub name: &'source str,
    pub name_span: Span,
    export_name: Option<&'source str>,
    parameters: [Option<Parameter<'source>>; MAX_PARAMETERS],
    parameter_count: usize,
    pub return_type: Option<TypeRef<'source>>,
    where_predicates: [Option<FunctionWherePredicate<'source>>; MAX_FUNCTION_WHERE_PREDICATES],
    where_predicate_count: usize,
    pub body: Span,
    pub body_expression: &'source str,
    pub body_expression_span: Span,
}

impl<'source, const MAX_PARAMETERS: usize> Function<'source, MAX_PARAMETERS> {
    pub(crate) fn object_symbol(&self) -> &'source str {
        self.export_name.unwrap_or(self.name)
    }

    pub(crate) const fn has_native_export_name(&self) -> bool {
        self.export_name.is_some() || (self.public && self.no_mangle)
    }

    pub fn parameters(&self) -> &[Option<Parameter<'source>>] {
        &self.parameters[..self.parameter_count]
    }

    pub const fn is_generic(&self) -> bool {
        !self.generic_parameters.is_empty()
    }

    pub(crate) fn const_integer_parameter(&self) -> Option<(&'source str, crate::IntegerType)> {
        let mut tokens = Lexer::new(self.generic_parameters);
        if tokens.next_token().ok()??.text != "const" {
            return None;
        }
        let name = tokens.next_token().ok()??.value_identifier()?.text;
        if tokens.next_token().ok()??.kind != TokenKind::Colon {
            return None;
        }
        let ty = crate::IntegerType::from_name(tokens.next_token().ok()??.text)?;
        match tokens.next_token().ok()? {
            None => Some((name, ty)),
            Some(comma) if comma.kind == TokenKind::Comma && tokens.next_token().ok()?.is_none() => {
                Some((name, ty))
            }
            _ => None,
        }
    }

    pub const fn parameter_count(&self) -> usize {
        self.parameter_count
    }

    pub(crate) fn map_signature_type_names(&mut self, map: impl Fn(&'source str) -> &'source str) {
        for parameter in self.parameters[..self.parameter_count].iter_mut().flatten() {
            parameter.ty.text = map(parameter.ty.text);
        }
        if let Some(return_type) = &mut self.return_type {
            return_type.text = map(return_type.text);
        }
    }

    pub fn where_predicates(&self) -> &[Option<FunctionWherePredicate<'source>>] {
        &self.where_predicates[..self.where_predicate_count]
    }

    pub const fn where_predicate_count(&self) -> usize {
        self.where_predicate_count
    }

    pub fn parse_body_expression<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.body_expression).parse()
    }

    pub fn parse_body<const MAX_LOCALS: usize>(
        &self,
    ) -> Result<FunctionBody<'source, MAX_LOCALS>, ParseError> {
        BodyParser::new(self.body_expression).parse::<MAX_LOCALS, MAX_BODY_TAIL_EXPRESSION_NODES>()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalBinding<'source> {
    pub mutable: bool,
    pub initialized: bool,
    pub name: &'source str,
    pub name_span: Span,
    pub ty: Option<TypeRef<'source>>,
    pub initializer: &'source str,
    pub initializer_span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentOperator {
    Assign,
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    BitAnd,
    BitOr,
    BitXor,
    ShiftLeft,
    ShiftRight,
}

impl AssignmentOperator {
    fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "=" => Self::Assign,
            "+=" => Self::Add,
            "-=" => Self::Subtract,
            "*=" => Self::Multiply,
            "/=" => Self::Divide,
            "%=" => Self::Remainder,
            "&=" => Self::BitAnd,
            "|=" => Self::BitOr,
            "^=" => Self::BitXor,
            "<<=" => Self::ShiftLeft,
            ">>=" => Self::ShiftRight,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentProjection<'source> {
    Dereference {
        span: Span,
    },
    Index {
        expression: &'source str,
        span: Span,
    },
    TupleField {
        field: usize,
        span: Span,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assignment<'source> {
    pub name: &'source str,
    pub name_span: Span,
    pub projection: Option<AssignmentProjection<'source>>,
    pub operator: AssignmentOperator,
    pub value: &'source str,
    pub value_span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionalAssignmentAction<'source> {
    Local(LocalBinding<'source>),
    Assignment(Assignment<'source>),
    Expression(ExpressionStatement<'source>),
    Return(LoopReturn<'source>),
}

type ConditionalAssignmentBlock<'source> = (
    [Option<ConditionalAssignmentAction<'source>>; MAX_CONDITIONAL_BRANCH_ACTIONS],
    usize,
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalAssignment<'source> {
    branches: [Option<ConditionalAssignmentBranch<'source>>; MAX_CONDITIONAL_ASSIGNMENT_BRANCHES],
    branch_count: usize,
    else_actions: [Option<ConditionalAssignmentAction<'source>>; MAX_CONDITIONAL_BRANCH_ACTIONS],
    else_action_count: usize,
}

impl<'source> ConditionalAssignment<'source> {
    pub fn branches(&self) -> &[Option<ConditionalAssignmentBranch<'source>>] {
        &self.branches[..self.branch_count]
    }

    pub const fn branch_count(&self) -> usize {
        self.branch_count
    }

    pub fn else_actions(&self) -> &[Option<ConditionalAssignmentAction<'source>>] {
        &self.else_actions[..self.else_action_count]
    }

    pub const fn else_action_count(&self) -> usize {
        self.else_action_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalAssignmentBranch<'source> {
    pub condition: &'source str,
    pub condition_span: Span,
    actions: [Option<ConditionalAssignmentAction<'source>>; MAX_CONDITIONAL_BRANCH_ACTIONS],
    action_count: usize,
}

impl<'source> ConditionalAssignmentBranch<'source> {
    pub fn actions(&self) -> &[Option<ConditionalAssignmentAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.condition).parse_condition()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalReturn<'source> {
    pub condition: &'source str,
    pub condition_span: Span,
    pub value: &'source str,
    pub value_span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalReturnElse<'source> {
    branches: [Option<ConditionalReturn<'source>>; MAX_CONDITIONAL_RETURN_BRANCHES],
    branch_count: usize,
    pub else_value: Option<LoopReturn<'source>>,
}

impl<'source> ConditionalReturnElse<'source> {
    pub fn branches(&self) -> &[Option<ConditionalReturn<'source>>] {
        &self.branches[..self.branch_count]
    }

    pub const fn branch_count(&self) -> usize {
        self.branch_count
    }
}

impl<'source> ConditionalReturn<'source> {
    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.condition).parse_condition()
    }

    pub fn parse_value<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.value).parse()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalLoopControl<'source> {
    pub condition: &'source str,
    pub condition_span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionalLoopAction<'source> {
    Local(LocalBinding<'source>),
    Assignment(Assignment<'source>),
    Expression(ExpressionStatement<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionalLoopTerminal<'source> {
    Break,
    Continue,
    Return(LoopReturn<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalLoopArm<'source> {
    pub condition: Option<&'source str>,
    pub condition_span: Span,
    actions: [Option<ConditionalLoopAction<'source>>; MAX_CONDITIONAL_LOOP_ACTIONS],
    action_count: usize,
    pub terminal: Option<ConditionalLoopTerminal<'source>>,
}

impl<'source> ConditionalLoopArm<'source> {
    pub fn actions(&self) -> &[Option<ConditionalLoopAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<Option<ExpressionTree<'source, MAX_NODES>>, ExpressionError> {
        self.condition
            .map(|condition| ExpressionParser::new(condition).parse_condition())
            .transpose()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedLoopBlock<'source> {
    pub label: Option<&'source str>,
    pub entry_condition: Option<ConditionalLoopControl<'source>>,
    actions: [Option<ConditionalLoopAction<'source>>; MAX_NESTED_LOOP_ACTIONS],
    action_count: usize,
    conditional_blocks:
        [Option<NestedLoopConditionalBlock<'source>>; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS],
    conditional_block_action_indices: [usize; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS],
    conditional_block_control_orders: [usize; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS],
    conditional_block_count: usize,
    unconditional_controls:
        [Option<NestedLoopUnconditionalControl<'source>>; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS],
    unconditional_control_action_indices: [usize; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS],
    unconditional_control_orders: [usize; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS],
    unconditional_control_count: usize,
    conditional_breaks:
        [Option<ConditionalLoopControl<'source>>; MAX_NESTED_LOOP_CONDITIONAL_BREAKS],
    conditional_break_action_indices: [usize; MAX_NESTED_LOOP_CONDITIONAL_BREAKS],
    conditional_break_control_orders: [usize; MAX_NESTED_LOOP_CONDITIONAL_BREAKS],
    conditional_break_targets: [NestedLoopControlTarget; MAX_NESTED_LOOP_CONDITIONAL_BREAKS],
    conditional_break_count: usize,
    conditional_continues:
        [Option<ConditionalLoopControl<'source>>; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES],
    conditional_continue_action_indices: [usize; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES],
    conditional_continue_control_orders: [usize; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES],
    conditional_continue_targets: [NestedLoopControlTarget; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES],
    conditional_continue_count: usize,
    conditional_returns: [Option<ConditionalReturn<'source>>; MAX_NESTED_LOOP_CONDITIONAL_RETURNS],
    conditional_return_action_indices: [usize; MAX_NESTED_LOOP_CONDITIONAL_RETURNS],
    conditional_return_control_orders: [usize; MAX_NESTED_LOOP_CONDITIONAL_RETURNS],
    conditional_return_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedLoopConditionalBlock<'source> {
    pub condition: &'source str,
    pub condition_span: Span,
    actions: [Option<ConditionalLoopAction<'source>>; MAX_CONDITIONAL_LOOP_ACTIONS],
    action_count: usize,
    pub terminal: NestedLoopUnconditionalControl<'source>,
    else_arms: [Option<NestedLoopConditionalArm<'source>>; MAX_NESTED_LOOP_CONDITIONAL_ELSE_ARMS],
    else_arm_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedLoopConditionalArm<'source> {
    condition: Option<&'source str>,
    condition_span: Span,
    actions: [Option<ConditionalLoopAction<'source>>; MAX_CONDITIONAL_LOOP_ACTIONS],
    action_count: usize,
    pub terminal: NestedLoopUnconditionalControl<'source>,
}

impl<'source> NestedLoopConditionalBlock<'source> {
    pub fn actions(&self) -> &[Option<ConditionalLoopAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    pub const fn else_arm(&self) -> Option<&NestedLoopConditionalArm<'source>> {
        if self.else_arm_count == 0 {
            None
        } else {
            self.else_arms[0].as_ref()
        }
    }

    pub fn else_arms(&self) -> &[Option<NestedLoopConditionalArm<'source>>] {
        &self.else_arms[..self.else_arm_count]
    }

    pub const fn else_arm_count(&self) -> usize {
        self.else_arm_count
    }

    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.condition).parse_condition()
    }
}

impl<'source> NestedLoopConditionalArm<'source> {
    pub const fn condition(&self) -> Option<&'source str> {
        self.condition
    }

    pub const fn condition_span(&self) -> Span {
        self.condition_span
    }

    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<Option<ExpressionTree<'source, MAX_NODES>>, ExpressionError> {
        self.condition
            .map(|condition| ExpressionParser::new(condition).parse_condition())
            .transpose()
    }

    pub fn actions(&self) -> &[Option<ConditionalLoopAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedLoopUnconditionalControl<'source> {
    Break(NestedLoopControlTarget),
    Continue(NestedLoopControlTarget),
    Return(LoopReturn<'source>),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NestedLoopControlTarget {
    #[default]
    Inner,
    Outer,
}

impl<'source> NestedLoopBlock<'source> {
    pub fn actions(&self) -> &[Option<ConditionalLoopAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    pub fn conditional_blocks(&self) -> &[Option<NestedLoopConditionalBlock<'source>>] {
        &self.conditional_blocks[..self.conditional_block_count]
    }

    pub fn conditional_block_action_indices(&self) -> &[usize] {
        &self.conditional_block_action_indices[..self.conditional_block_count]
    }

    pub fn conditional_block_control_orders(&self) -> &[usize] {
        &self.conditional_block_control_orders[..self.conditional_block_count]
    }

    pub fn unconditional_controls(&self) -> &[Option<NestedLoopUnconditionalControl<'source>>] {
        &self.unconditional_controls[..self.unconditional_control_count]
    }

    pub fn unconditional_control_action_indices(&self) -> &[usize] {
        &self.unconditional_control_action_indices[..self.unconditional_control_count]
    }

    pub fn unconditional_control_orders(&self) -> &[usize] {
        &self.unconditional_control_orders[..self.unconditional_control_count]
    }

    pub fn conditional_breaks(&self) -> &[Option<ConditionalLoopControl<'source>>] {
        &self.conditional_breaks[..self.conditional_break_count]
    }

    pub fn conditional_break_action_indices(&self) -> &[usize] {
        &self.conditional_break_action_indices[..self.conditional_break_count]
    }

    pub fn conditional_break_control_orders(&self) -> &[usize] {
        &self.conditional_break_control_orders[..self.conditional_break_count]
    }

    pub fn conditional_break_targets(&self) -> &[NestedLoopControlTarget] {
        &self.conditional_break_targets[..self.conditional_break_count]
    }

    pub fn conditional_continues(&self) -> &[Option<ConditionalLoopControl<'source>>] {
        &self.conditional_continues[..self.conditional_continue_count]
    }

    pub fn conditional_continue_action_indices(&self) -> &[usize] {
        &self.conditional_continue_action_indices[..self.conditional_continue_count]
    }

    pub fn conditional_continue_control_orders(&self) -> &[usize] {
        &self.conditional_continue_control_orders[..self.conditional_continue_count]
    }

    pub fn conditional_continue_targets(&self) -> &[NestedLoopControlTarget] {
        &self.conditional_continue_targets[..self.conditional_continue_count]
    }

    pub fn conditional_returns(&self) -> &[Option<ConditionalReturn<'source>>] {
        &self.conditional_returns[..self.conditional_return_count]
    }

    pub fn conditional_return_action_indices(&self) -> &[usize] {
        &self.conditional_return_action_indices[..self.conditional_return_count]
    }

    pub fn conditional_return_control_orders(&self) -> &[usize] {
        &self.conditional_return_control_orders[..self.conditional_return_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConditionalLoopBlock<'source> {
    pub condition: &'source str,
    pub condition_span: Span,
    actions: [Option<ConditionalLoopAction<'source>>; MAX_CONDITIONAL_LOOP_ACTIONS],
    action_count: usize,
    pub terminal: Option<ConditionalLoopTerminal<'source>>,
    pub else_arm: Option<usize>,
    pub else_arm_count: usize,
}

impl<'source> ConditionalLoopBlock<'source> {
    pub fn actions(&self) -> &[Option<ConditionalLoopAction<'source>>] {
        &self.actions[..self.action_count]
    }

    pub const fn action_count(&self) -> usize {
        self.action_count
    }

    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.condition).parse_condition()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopReturn<'source> {
    pub value: &'source str,
    pub value_span: Span,
}

impl<'source> LoopReturn<'source> {
    pub fn parse_value<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.value).parse()
    }
}

impl<'source> ConditionalLoopControl<'source> {
    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.condition).parse_condition()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopOperation<'source> {
    Local(LocalBinding<'source>),
    Assignment(Assignment<'source>),
    Expression(ExpressionStatement<'source>),
    Break,
    Continue,
    ConditionalBreak(ConditionalLoopControl<'source>),
    ConditionalContinue(ConditionalLoopControl<'source>),
    ConditionalReturn(ConditionalReturn<'source>),
    ConditionalBlock(usize),
    Return(LoopReturn<'source>),
    NestedUnitLoop,
    NestedBlock(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyStatement {
    Local(usize),
    Assignment(usize),
    ConditionalReturn(usize),
    Loop(usize),
    Expression(usize),
    Return(usize),
    ConditionalReturnElse(usize),
    ConditionalAssignment(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpressionStatement<'source> {
    pub expression: &'source str,
    pub span: Span,
    pub unsafe_context: bool,
    pub terminal: bool,
}

impl<'source> ExpressionStatement<'source> {
    pub fn parse<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.expression).parse()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WhileLoop<'source> {
    pub label: Option<&'source str>,
    pub condition: Option<&'source str>,
    pub condition_span: Span,
    operations: [Option<LoopOperation<'source>>; MAX_LOOP_OPERATIONS],
    operation_count: usize,
    assignment_count: usize,
    conditional_blocks: [Option<ConditionalLoopBlock<'source>>; MAX_LOOP_OPERATIONS],
    conditional_block_count: usize,
    conditional_else_arms: [Option<ConditionalLoopArm<'source>>; MAX_CONDITIONAL_LOOP_ELSE_ARMS],
    conditional_else_arm_count: usize,
    nested_blocks: [Option<NestedLoopBlock<'source>>; MAX_NESTED_LOOP_BLOCKS],
    nested_block_count: usize,
}

impl<'source> WhileLoop<'source> {
    pub fn parse_condition<const MAX_NODES: usize>(
        &self,
    ) -> Result<Option<ExpressionTree<'source, MAX_NODES>>, ExpressionError> {
        self.condition
            .map(|condition| ExpressionParser::new(condition).parse_condition())
            .transpose()
    }

    pub fn operations(&self) -> &[Option<LoopOperation<'source>>] {
        &self.operations[..self.operation_count]
    }

    pub const fn assignment_count(&self) -> usize {
        self.assignment_count
    }

    pub const fn operation_count(&self) -> usize {
        self.operation_count
    }

    pub fn conditional_blocks(&self) -> &[Option<ConditionalLoopBlock<'source>>] {
        &self.conditional_blocks[..self.conditional_block_count]
    }

    pub const fn conditional_block_count(&self) -> usize {
        self.conditional_block_count
    }

    pub fn conditional_else_arms(&self) -> &[Option<ConditionalLoopArm<'source>>] {
        &self.conditional_else_arms[..self.conditional_else_arm_count]
    }

    pub fn nested_blocks(&self) -> &[Option<NestedLoopBlock<'source>>] {
        &self.nested_blocks[..self.nested_block_count]
    }
}

impl<'source> Assignment<'source> {
    pub const fn binding_name(&self) -> &'source str {
        self.name
    }

    pub const fn dereferences(&self) -> bool {
        matches!(
            self.projection,
            Some(AssignmentProjection::Dereference { .. })
        )
    }

    pub const fn index(&self) -> Option<&'source str> {
        match self.projection {
            Some(AssignmentProjection::Index { expression, .. }) => Some(expression),
            _ => None,
        }
    }

    pub const fn tuple_field(&self) -> Option<usize> {
        match self.projection {
            Some(AssignmentProjection::TupleField { field, .. }) => Some(field),
            _ => None,
        }
    }

    pub const fn index_span(&self) -> Option<Span> {
        match self.projection {
            Some(AssignmentProjection::Index { span, .. }) => Some(span),
            _ => None,
        }
    }

    pub fn parse_index<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.index().unwrap_or("")).parse()
    }

    pub fn parse_value<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.value).parse()
    }
}

impl<'source> LocalBinding<'source> {
    pub fn parse_initializer<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.initializer).parse()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FunctionBody<'source, const MAX_LOCALS: usize> {
    statements: [Option<BodyStatement>; MAX_BODY_STATEMENTS],
    statement_count: usize,
    locals: [Option<LocalBinding<'source>>; MAX_LOCALS],
    local_count: usize,
    assignments: [Option<Assignment<'source>>; MAX_LOCALS],
    assignment_count: usize,
    conditional_returns: [Option<ConditionalReturn<'source>>; MAX_LOCALS],
    conditional_return_count: usize,
    conditional_return_elses: [Option<ConditionalReturnElse<'source>>; MAX_LOCALS],
    conditional_return_else_count: usize,
    conditional_assignments:
        [Option<ConditionalAssignment<'source>>; MAX_BODY_CONDITIONAL_ASSIGNMENTS],
    conditional_assignment_count: usize,
    while_loops: [Option<WhileLoop<'source>>; MAX_LOCALS],
    while_loop_count: usize,
    expression_statements: [Option<ExpressionStatement<'source>>; MAX_BODY_EXPRESSION_STATEMENTS],
    expression_statement_count: usize,
    returns: [Option<LoopReturn<'source>>; MAX_BODY_RETURNS],
    return_count: usize,
    pub tail_expression: &'source str,
    pub tail_span: Span,
    pub implicit_unit: bool,
    pub tail_diverges: bool,
}

impl<'source, const MAX_LOCALS: usize> FunctionBody<'source, MAX_LOCALS> {
    const fn empty() -> Self {
        Self {
            statements: [None; MAX_BODY_STATEMENTS],
            statement_count: 0,
            locals: [None; MAX_LOCALS],
            local_count: 0,
            assignments: [None; MAX_LOCALS],
            assignment_count: 0,
            conditional_returns: [None; MAX_LOCALS],
            conditional_return_count: 0,
            conditional_return_elses: [None; MAX_LOCALS],
            conditional_return_else_count: 0,
            conditional_assignments: [None; MAX_BODY_CONDITIONAL_ASSIGNMENTS],
            conditional_assignment_count: 0,
            while_loops: [None; MAX_LOCALS],
            while_loop_count: 0,
            expression_statements: [None; MAX_BODY_EXPRESSION_STATEMENTS],
            expression_statement_count: 0,
            returns: [None; MAX_BODY_RETURNS],
            return_count: 0,
            tail_expression: "",
            tail_span: Span { start: 0, end: 0 },
            implicit_unit: false,
            tail_diverges: false,
        }
    }

    pub fn statements(&self) -> &[Option<BodyStatement>] {
        &self.statements[..self.statement_count]
    }

    pub const fn statement_count(&self) -> usize {
        self.statement_count
    }

    fn push_statement(&mut self, statement: BodyStatement) -> bool {
        let Some(slot) = self.statements.get_mut(self.statement_count) else {
            return false;
        };
        *slot = Some(statement);
        self.statement_count += 1;
        true
    }

    pub fn locals(&self) -> &[Option<LocalBinding<'source>>] {
        &self.locals[..self.local_count]
    }

    pub const fn local_count(&self) -> usize {
        self.local_count
    }

    pub fn assignments(&self) -> &[Option<Assignment<'source>>] {
        &self.assignments[..self.assignment_count]
    }

    pub const fn assignment_count(&self) -> usize {
        self.assignment_count
    }

    pub fn conditional_returns(&self) -> &[Option<ConditionalReturn<'source>>] {
        &self.conditional_returns[..self.conditional_return_count]
    }

    pub const fn conditional_return_count(&self) -> usize {
        self.conditional_return_count
    }

    pub fn conditional_return_elses(&self) -> &[Option<ConditionalReturnElse<'source>>] {
        &self.conditional_return_elses[..self.conditional_return_else_count]
    }

    pub const fn conditional_return_else_count(&self) -> usize {
        self.conditional_return_else_count
    }

    pub fn conditional_assignments(&self) -> &[Option<ConditionalAssignment<'source>>] {
        &self.conditional_assignments[..self.conditional_assignment_count]
    }

    pub const fn conditional_assignment_count(&self) -> usize {
        self.conditional_assignment_count
    }

    pub fn while_loops(&self) -> &[Option<WhileLoop<'source>>] {
        &self.while_loops[..self.while_loop_count]
    }

    pub const fn while_loop_count(&self) -> usize {
        self.while_loop_count
    }

    pub fn expression_statements(&self) -> &[Option<ExpressionStatement<'source>>] {
        &self.expression_statements[..self.expression_statement_count]
    }

    pub const fn expression_statement_count(&self) -> usize {
        self.expression_statement_count
    }

    pub fn returns(&self) -> &[Option<LoopReturn<'source>>] {
        &self.returns[..self.return_count]
    }

    pub const fn return_count(&self) -> usize {
        self.return_count
    }

    pub fn parse_tail<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.tail_expression)
            .with_local_const_generic_calls()
            .parse()
    }
}

pub(crate) fn parse_function_body<
    'source,
    const MAX_LOCALS: usize,
    const MAX_EXPRESSION_NODES: usize,
>(
    source: &'source str,
) -> Result<FunctionBody<'source, MAX_LOCALS>, ParseError> {
    BodyParser::new(source).parse::<MAX_LOCALS, MAX_EXPRESSION_NODES>()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConstItem<'source> {
    pub public: bool,
    pub name: &'source str,
    pub name_span: Span,
    pub ty: TypeRef<'source>,
    pub initializer: &'source str,
    pub initializer_span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TraitAssociatedConstant<'source> {
    pub(crate) name: &'source str,
    pub(crate) name_span: Span,
    pub(crate) ty: TypeRef<'source>,
    pub(crate) initializer: Option<(&'source str, Span)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitDeclaration<'source> {
    pub public: bool,
    pub name: &'source str,
    pub name_span: Span,
    generic_parameters: [Option<&'source str>; MAX_SOURCE_TRAIT_ARGUMENTS],
    generic_parameter_defaults: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
    generic_parameter_count: usize,
    pub(crate) relaxed_sized: RelaxedSizedBounds,
    supertraits: [Option<TraitSupertrait<'source>>; MAX_TRAIT_SUPERTRAITS],
    supertrait_count: usize,
    where_predicates:
        [Option<TraitImplementationWherePredicate<'source>>; MAX_FUNCTION_WHERE_PREDICATES],
    where_predicate_count: usize,
    associated_types: [Option<TraitAssociatedTypeDeclaration<'source>>; MAX_TRAIT_ASSOCIATED_TYPES],
    associated_type_count: usize,
    associated_constants:
        [Option<TraitAssociatedConstant<'source>>; MAX_TRAIT_ASSOCIATED_CONSTANTS],
    associated_constant_count: usize,
    methods: [Option<TraitMethodSignature<'source>>; MAX_TRAIT_METHODS],
    method_count: usize,
    pub body: Span,
}

impl<'source> TraitDeclaration<'source> {
    pub fn generic_parameters(&self) -> &[Option<&'source str>] {
        &self.generic_parameters[..self.generic_parameter_count]
    }

    pub fn generic_parameter_defaults(&self) -> &[Option<TypeRef<'source>>] {
        &self.generic_parameter_defaults[..self.generic_parameter_count]
    }

    pub const fn generic_parameter_count(&self) -> usize {
        self.generic_parameter_count
    }
    pub fn supertraits(&self) -> &[Option<TraitSupertrait<'source>>] {
        &self.supertraits[..self.supertrait_count]
    }

    pub const fn supertrait_count(&self) -> usize {
        self.supertrait_count
    }

    pub fn where_predicates(&self) -> &[Option<TraitImplementationWherePredicate<'source>>] {
        &self.where_predicates[..self.where_predicate_count]
    }

    pub const fn where_predicate_count(&self) -> usize {
        self.where_predicate_count
    }

    pub fn associated_types(&self) -> &[Option<TraitAssociatedTypeDeclaration<'source>>] {
        &self.associated_types[..self.associated_type_count]
    }

    pub const fn associated_type_count(&self) -> usize {
        self.associated_type_count
    }

    pub(crate) fn associated_constants(&self) -> &[Option<TraitAssociatedConstant<'source>>] {
        &self.associated_constants[..self.associated_constant_count]
    }

    pub(crate) fn methods(&self) -> &[Option<TraitMethodSignature<'source>>] {
        &self.methods[..self.method_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TraitMethodSignature<'source> {
    pub(crate) name: &'source str,
    pub(crate) name_span: Span,
    pub(crate) receiver: Option<TraitMethodReceiver<'source>>,
    generic_parameters: [Option<&'source str>; MAX_SOURCE_TRAIT_ARGUMENTS],
    generic_parameter_count: usize,
    parameters: [Option<TypeRef<'source>>; MAX_TRAIT_METHOD_PARAMETERS],
    pub(crate) return_type: Option<TypeRef<'source>>,
    pub(crate) body: Option<TraitMethodBody<'source>>,
    pub(crate) receiver_bound: Option<(TypeRef<'source>, bool)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodReceiver<'source> {
    Value,
    Borrowed {
        mutable: bool,
        lifetime: Option<&'source str>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodBody<'source> {
    Branch(TraitMethodBranch<'source>),
    Conditional {
        if_span: Span,
        condition: TraitMethodValue<'source>,
        then_branch: TraitMethodBranch<'source>,
        else_branch: Option<TraitMethodBranch<'source>>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodBranch<'source> {
    Value(TraitMethodValue<'source>),
    TypedLocal {
        ty: TypeRef<'source>,
        initializer: TraitMethodValue<'source>,
        return_span: Span,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodValue<'source> {
    Unit(Span),
    Integer {
        literal: &'source str,
        span: Span,
    },
    ScalarLiteral {
        literal: &'source str,
        span: Span,
    },
    Input {
        source: TraitMethodBodyInput,
        span: Span,
    },
    UnaryInput {
        operator: TraitMethodUnaryOp,
        source: TraitMethodBodyInput,
        span: Span,
    },
    Arithmetic(TraitMethodBinaryExpression<'source>),
    Comparison(TraitMethodBinaryExpression<'source>),
    Logical {
        left: TraitMethodLogicalOperand<'source>,
        right: TraitMethodLogicalOperand<'source>,
        operator: crate::BinaryOperator,
        span: Span,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodUnaryOp {
    Not,
    Negate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TraitMethodBinaryExpression<'source> {
    pub(crate) left: TraitMethodBinaryOperand<'source>,
    pub(crate) right: TraitMethodBinaryOperand<'source>,
    pub(crate) operator: crate::BinaryOperator,
    pub(crate) span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodLogicalOperand<'source> {
    Value(TraitMethodBinaryOperand<'source>),
    Comparison(TraitMethodBinaryExpression<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodBinaryOperand<'source> {
    Input {
        source: TraitMethodBodyInput,
        span: Span,
    },
    Integer {
        literal: &'source str,
        span: Span,
    },
    ScalarLiteral {
        literal: &'source str,
        span: Span,
    },
}

impl<'source> TraitMethodValue<'source> {
    fn binary_operand(self) -> Option<TraitMethodBinaryOperand<'source>> {
        match self {
            Self::Input { source, span } => Some(TraitMethodBinaryOperand::Input { source, span }),
            Self::Integer { literal, span } => {
                Some(TraitMethodBinaryOperand::Integer { literal, span })
            }
            Self::ScalarLiteral { literal, span } => {
                Some(TraitMethodBinaryOperand::ScalarLiteral { literal, span })
            }
            _ => None,
        }
    }

    fn logical_operand(self) -> Option<TraitMethodLogicalOperand<'source>> {
        match self {
            Self::Comparison(comparison) => Some(TraitMethodLogicalOperand::Comparison(comparison)),
            value => value.binary_operand().map(TraitMethodLogicalOperand::Value),
        }
    }

    pub(crate) const fn span(self) -> Span {
        match self {
            Self::Unit(span)
            | Self::Integer { span, .. }
            | Self::ScalarLiteral { span, .. }
            | Self::Input { span, .. }
            | Self::UnaryInput { span, .. }
            | Self::Logical { span, .. } => span,
            Self::Arithmetic(expression) | Self::Comparison(expression) => expression.span,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TraitMethodBodyInput {
    Receiver,
    Parameter(usize),
}

impl<'source> TraitMethodSignature<'source> {
    pub(crate) fn generic_parameters(&self) -> &[Option<&'source str>] {
        &self.generic_parameters[..self.generic_parameter_count]
    }

    pub(crate) fn parameter_types(&self) -> &[Option<TypeRef<'source>>] {
        &self.parameters
    }

    pub(crate) fn non_receiver_types(&self) -> impl Iterator<Item = TypeRef<'source>> + '_ {
        self.parameters
            .iter()
            .flatten()
            .copied()
            .chain(self.return_type)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SizedMarkerPath {
    Prelude,
    RelativeCore,
    AbsoluteCore,
}

impl SizedMarkerPath {
    fn canonical_name(self) -> &'static str {
        match self {
            Self::Prelude => "Sized",
            Self::RelativeCore => "core::marker::Sized",
            Self::AbsoluteCore => "::core::marker::Sized",
        }
    }

    pub(crate) fn from_reference(name: &str, unqualified: bool) -> Option<Self> {
        match name {
            "Sized" if unqualified => Some(Self::Prelude),
            "core::marker::Sized" => Some(Self::RelativeCore),
            "::core::marker::Sized" => Some(Self::AbsoluteCore),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SizedMarkerScopes {
    pub(crate) prelude: Option<Span>,
    pub(crate) relative_core: Option<Span>,
}

impl SizedMarkerScopes {
    fn require(&mut self, path: SizedMarkerPath, span: Span) {
        match path {
            SizedMarkerPath::Prelude => {
                self.prelude.get_or_insert(span);
            }
            SizedMarkerPath::RelativeCore => {
                self.relative_core.get_or_insert(span);
            }
            SizedMarkerPath::AbsoluteCore => {}
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitAssociatedTypeDeclaration<'source> {
    pub name: &'source str,
    pub span: Span,
    pub default: Option<TypeRef<'source>>,
    pub(crate) receiver_bound: Option<(TypeRef<'source>, bool)>,
    pub(crate) requires_sized: bool,
    pub(crate) sized_marker_scopes: SizedMarkerScopes,
    named_sized_relaxation: Option<Span>,
    named_sized_requirements: Option<Span>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitSupertrait<'source> {
    pub name: &'source str,
    pub span: Span,
    pub(crate) unqualified: bool,
    arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
    argument_count: usize,
}

impl<'source> TraitSupertrait<'source> {
    pub fn arguments(&self) -> &[Option<TypeRef<'source>>] {
        &self.arguments[..self.argument_count]
    }

    pub const fn argument_count(&self) -> usize {
        self.argument_count
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RelaxedSizedBounds {
    pub(crate) parameters: u8,
    pub(crate) marker_scopes: SizedMarkerScopes,
    named_marker_spans: [Option<Span>; MAX_SOURCE_TRAIT_ARGUMENTS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitImplementation<'source> {
    generic_parameters: [Option<&'source str>; MAX_SOURCE_TRAIT_ARGUMENTS],
    generic_parameter_count: usize,
    pub(crate) relaxed_sized: RelaxedSizedBounds,
    pub trait_name: &'source str,
    pub trait_name_span: Span,
    trait_arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
    trait_argument_count: usize,
    pub self_type: TypeRef<'source>,
    where_predicates:
        [Option<TraitImplementationWherePredicate<'source>>; MAX_FUNCTION_WHERE_PREDICATES],
    where_predicate_count: usize,
    associated_types:
        [Option<TraitAssociatedTypeImplementation<'source>>; MAX_TRAIT_ASSOCIATED_TYPES],
    associated_type_count: usize,
    associated_constants:
        [Option<TraitAssociatedConstant<'source>>; MAX_TRAIT_ASSOCIATED_CONSTANTS],
    associated_constant_count: usize,
    methods: [Option<TraitMethodSignature<'source>>; MAX_TRAIT_METHODS],
    method_count: usize,
    pub body: Span,
}

impl<'source> TraitImplementation<'source> {
    pub fn generic_parameters(&self) -> &[Option<&'source str>] {
        &self.generic_parameters[..self.generic_parameter_count]
    }

    pub const fn generic_parameter_count(&self) -> usize {
        self.generic_parameter_count
    }

    pub fn where_predicates(&self) -> &[Option<TraitImplementationWherePredicate<'source>>] {
        &self.where_predicates[..self.where_predicate_count]
    }

    pub const fn where_predicate_count(&self) -> usize {
        self.where_predicate_count
    }
    pub fn trait_arguments(&self) -> &[Option<TypeRef<'source>>] {
        &self.trait_arguments[..self.trait_argument_count]
    }

    pub const fn trait_argument_count(&self) -> usize {
        self.trait_argument_count
    }
    pub fn associated_types(&self) -> &[Option<TraitAssociatedTypeImplementation<'source>>] {
        &self.associated_types[..self.associated_type_count]
    }

    pub const fn associated_type_count(&self) -> usize {
        self.associated_type_count
    }

    pub(crate) fn associated_constants(&self) -> &[Option<TraitAssociatedConstant<'source>>] {
        &self.associated_constants[..self.associated_constant_count]
    }

    pub(crate) fn methods(&self) -> &[Option<TraitMethodSignature<'source>>] {
        &self.methods[..self.method_count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraitImplementationWherePredicate<'source> {
    Implemented {
        self_type: TypeRef<'source>,
        trait_name: &'source str,
        trait_name_span: Span,
        unqualified: bool,
        trait_arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
        trait_argument_count: usize,
    },
    ProjectionEquality {
        self_type: TypeRef<'source>,
        trait_name: &'source str,
        trait_name_span: Span,
        trait_arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
        trait_argument_count: usize,
        associated_type: &'source str,
        associated_type_span: Span,
        expected_type: TypeRef<'source>,
    },
}

impl<'source> TraitImplementationWherePredicate<'source> {
    pub const fn self_type(&self) -> TypeRef<'source> {
        match self {
            Self::Implemented { self_type, .. } | Self::ProjectionEquality { self_type, .. } => {
                *self_type
            }
        }
    }

    pub const fn trait_name(&self) -> &'source str {
        match self {
            Self::Implemented { trait_name, .. } | Self::ProjectionEquality { trait_name, .. } => {
                trait_name
            }
        }
    }

    pub const fn trait_name_span(&self) -> Span {
        match self {
            Self::Implemented {
                trait_name_span, ..
            }
            | Self::ProjectionEquality {
                trait_name_span, ..
            } => *trait_name_span,
        }
    }

    pub fn trait_arguments(&self) -> &[Option<TypeRef<'source>>] {
        match self {
            Self::Implemented {
                trait_arguments,
                trait_argument_count,
                ..
            }
            | Self::ProjectionEquality {
                trait_arguments,
                trait_argument_count,
                ..
            } => &trait_arguments[..*trait_argument_count],
        }
    }

    pub const fn trait_argument_count(&self) -> usize {
        match self {
            Self::Implemented {
                trait_argument_count,
                ..
            }
            | Self::ProjectionEquality {
                trait_argument_count,
                ..
            } => *trait_argument_count,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraitAssociatedTypeImplementation<'source> {
    pub name: &'source str,
    pub name_span: Span,
    pub value: TypeRef<'source>,
    pub(crate) receiver_bound: Option<(TypeRef<'source>, bool)>,
}

impl<'source> ConstItem<'source> {
    pub fn parse_initializer<const MAX_NODES: usize>(
        &self,
    ) -> Result<ExpressionTree<'source, MAX_NODES>, ExpressionError> {
        ExpressionParser::new(self.initializer).parse_module_initializer(
            None,
            None,
            crate::expression::ModuleInitializerMode::Scalar,
        )
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum UseScope<'source> {
    Inactive,
    Root,
    Local,
    Enum(Token<'source>),
    Core { root: Span, absolute: bool },
    CoreMemory,
    CorePrimitive,
    CoreMarker(Option<Span>),
    CoreAssertion(Option<Span>),
    ExternalType { root: Token<'source>, absolute: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExternalUse {
    Layout(crate::expression::BuiltinNames),
    Primitive,
    SizedMarker { relative_root: Option<Span> },
    Assertion { relative_root: Option<Span> },
    UnitEnum { declaration: usize, relative_root: Option<Span> },
    Record { declaration: usize, relative_root: Option<Span> },
    #[cfg(test)]
    ArrayAlias { declaration: usize, relative_root: Option<Span> },
    Constant { declaration: u8, relative_root: Option<Span> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UseAlias<'source> {
    pub public: bool,
    pub target: &'source str,
    pub target_span: Span,
    pub name: &'source str,
    pub name_span: Span,
    enum_owner: Option<Token<'source>>,
    external: Option<ExternalUse>,
}

impl UseAlias<'_> {
    pub(crate) fn binds_name(&self) -> bool {
        self.name != "_"
    }

    pub(crate) fn relative_sized_core_root(&self) -> Option<Span> {
        match self.external {
            Some(ExternalUse::SizedMarker { relative_root }) => relative_root,
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeAlias<'source> {
    pub public: bool,
    pub name: &'source str,
    pub name_span: Span,
    pub target: TypeRef<'source>,
}

pub const MAX_STRUCT_FIELDS: usize = 8;
const MAX_REPRESENTATION_ALIGNMENT: u32 = 1 << 29;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructField<'source> {
    pub public: bool,
    pub name: Option<&'source str>,
    pub name_span: Option<Span>,
    pub ty: TypeRef<'source>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructDeclaration<'source> {
    pub public: bool,
    pub c_repr: bool,
    pub(crate) repr_transparent: bool,
    pub repr_align: Option<u32>,
    pub repr_pack: Option<u32>,
    pub name: &'source str,
    pub name_span: Span,
    pub has_value_constructor: bool,
    fields: [Option<StructField<'source>>; MAX_STRUCT_FIELDS],
    field_count: usize,
}

impl<'source> StructDeclaration<'source> {
    pub fn fields(&self) -> &[Option<StructField<'source>>] {
        &self.fields[..self.field_count]
    }

    pub(crate) fn minimum_alignment(&self) -> u128 {
        u128::from(self.repr_align.unwrap_or(1))
    }

    pub(crate) fn field_alignment(&self, natural: u128) -> u128 {
        self.repr_pack
            .map_or(natural, |limit| natural.min(u128::from(limit)))
    }
}

pub(crate) fn is_primitive_type_name(name: &str) -> bool {
    matches!(name, "bool" | "char" | "str" | "f16" | "f32" | "f64" | "f128")
        || crate::IntegerType::from_name(name).is_some()
}

fn supported_core_primitive(name: &str) -> bool {
    matches!(name, "bool" | "char" | "str" | "f32" | "f64")
        || crate::IntegerType::from_name(name).is_some()
}

fn bare_tuple_alias_element_name(token: Token<'_>) -> bool {
    supported_core_primitive(token.text)
        || token
            .value_identifier()
            .is_some_and(|name| name.text != "_" && !is_primitive_type_name(name.text))
}

fn take_tuple_alias_element_name(
    first: Token<'_>,
    lexer: &mut Lexer<'_>,
) -> Result<Option<Span>, LexError> {
    if bare_tuple_alias_element_name(first) {
        return Ok(Some(first.span));
    }
    if !matches!(first.text, "self" | "crate")
        || !lexer.next_token()?.is_some_and(|token| token.kind == TokenKind::PathSeparator)
    {
        return Ok(None);
    }
    let Some(member) = lexer.next_token()?.and_then(Token::value_identifier) else {
        return Ok(None);
    };
    if member.text == "_"
        || lexer.clone().next_token().ok().flatten().is_some_and(|token| {
            token.kind == TokenKind::PathSeparator || token.text == "<"
        })
    {
        return Ok(None);
    }
    Ok(Some(Span { start: first.span.start, end: member.span.end }))
}

pub(crate) struct CorePrimitivePath<'source> {
    pub(crate) member: Option<&'source str>,
    absolute: bool,
}

impl<'source> CorePrimitivePath<'source> {
    pub(crate) fn resolve(self, external_core_visible: bool) -> Option<&'source str> {
        if self.absolute || external_core_visible { self.member } else { None }
    }
}

pub(crate) fn core_primitive_path(name: &str) -> Option<CorePrimitivePath<'_>> {
    let mut tokens = Lexer::new(name);
    let first = tokens.next_token().ok()??;
    let absolute = first.kind == TokenKind::PathSeparator;
    let root = if absolute { tokens.next_token().ok()?? } else { first };
    if root.identifier()?.text != "core"
        || tokens.next_token().ok()??.kind != TokenKind::PathSeparator
        || tokens.next_token().ok()??.identifier()?.text != "primitive"
    {
        return None;
    }

    let mut parse_member = || {
        if tokens.next_token().ok()??.kind != TokenKind::PathSeparator {
            return None;
        }
        let member = tokens.next_token().ok()??.identifier()?.text;
        if tokens.next_token().ok()?.is_some() {
            return None;
        }
        supported_core_primitive(member).then_some(member)
    };
    Some(CorePrimitivePath { member: parse_member(), absolute })
}

pub(crate) fn ungrouped_type(text: &str) -> &str {
    TypeRef {
        text,
        span: Span {
            start: 0,
            end: text.len(),
        },
    }
    .ungrouped()
    .text
}

pub(crate) fn flat_type_name(text: &str) -> Option<(&str, bool)> {
    let mut tokens = Lexer::new(text);
    let first = tokens.next_token().ok()??;
    let separator = tokens.next_token().ok()?;
    let (name, qualified) = if let Some(separator) = separator {
        if !matches!(first.text, "self" | "crate") || separator.kind != TokenKind::PathSeparator {
            return None;
        }
        let member = tokens.next_token().ok()??;
        if tokens.next_token().ok()?.is_some() {
            return None;
        }
        (member.value_identifier()?, true)
    } else {
        (first.value_identifier()?, false)
    };
    (name.text != "_").then_some((name.text, qualified))
}

pub(crate) fn prelude_option_payload(text: &str) -> Option<&str> {
    let mut lexer = Lexer::new(ungrouped_type(text));
    if lexer.next_token().ok()??.value_identifier()?.text != "Option"
        || lexer.next_token().ok()??.text != "<"
    {
        return None;
    }
    let start = lexer.next_token().ok()??;
    let mut end = start.span.end;
    loop {
        let next = lexer.next_token().ok()??;
        if next.text == ">" || next.kind == TokenKind::Comma {
            if next.kind == TokenKind::Comma && lexer.next_token().ok()??.text != ">" {
                return None;
            }
            if lexer.next_token().ok()?.is_some() {
                return None;
            }
            let payload = lexer.source_text(Span { start: start.span.start, end })?;
            return flat_type_name(payload).is_some().then_some(payload);
        }
        if next.kind != TokenKind::PathSeparator && next.value_identifier().is_none() {
            return None;
        }
        end = next.span.end;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TraitObjectAssociatedBinding<'source> {
    pub(crate) name: &'source str,
    pub(crate) ty: TypeRef<'source>,
}

pub(crate) struct TraitObjectType<'source> {
    pub(crate) principal: &'source str,
    pub(crate) qualified: bool,
    has_bound_separator: bool,
    arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
    argument_count: usize,
    bindings: [Option<TraitObjectAssociatedBinding<'source>>; MAX_TRAIT_ASSOCIATED_TYPES],
    binding_count: usize,
}

impl<'source> TraitObjectType<'source> {
    pub(crate) fn arguments(&self) -> &[Option<TypeRef<'source>>] {
        &self.arguments[..self.argument_count]
    }

    pub(crate) fn bindings(&self) -> &[Option<TraitObjectAssociatedBinding<'source>>] {
        &self.bindings[..self.binding_count]
    }
}

fn trait_object_associated_binding(
    argument: TypeRef<'_>,
) -> Option<TraitObjectAssociatedBinding<'_>> {
    let mut tokens = Lexer::new(argument.text);
    tokens.next_token().ok()??;
    let equals = tokens.next_token().ok()??;
    if equals.text != "=" {
        return None;
    }
    let (name, false) = flat_type_name(&argument.text[..equals.span.start])? else {
        return None;
    };
    let ty = argument.text[equals.span.end..].trim_start();
    if ty.is_empty() {
        return None;
    }
    Some(TraitObjectAssociatedBinding {
        name,
        ty: TypeRef {
            text: ty,
            span: Span {
                start: argument.span.end - ty.len(),
                end: argument.span.end,
            },
        },
    })
}

pub(crate) fn trait_object_type(text: &str) -> Option<TraitObjectType<'_>> {
    let text = ungrouped_type(text);
    let mut parser = Parser::new(text);
    parser.take_text("dyn").ok()??;
    let lifetime_first =
        parser.peek().ok()?.and_then(Token::reference_lifetime_name) == Some("static");
    if lifetime_first {
        parser.take().ok()??;
        parser.take_text("+").ok()??;
    }
    let grouped = parser
        .peek()
        .ok()?
        .is_some_and(|token| token.kind == TokenKind::OpenParen);
    if grouped {
        parser.take().ok()??;
    }
    let name = parser.local_trait_reference().ok()?;
    let (principal, qualified) = flat_type_name(&text[name.span.start..name.span.end])?;
    let (source_arguments, source_count, extra_close) = parser.source_trait_arguments().ok()?;
    if extra_close {
        return None;
    }
    if grouped {
        parser
            .expect_kind(TokenKind::CloseParen, ParseErrorKind::UnterminatedDelimiter)
            .ok()?;
    }
    let mut arguments = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
    let mut argument_count = 0;
    let mut bindings = [None; MAX_TRAIT_ASSOCIATED_TYPES];
    let mut binding_count = 0;
    for argument in source_arguments[..source_count].iter().flatten().copied() {
        if let Some(binding) = trait_object_associated_binding(argument) {
            *bindings.get_mut(binding_count)? = Some(binding);
            binding_count += 1;
        } else {
            if binding_count != 0 {
                return None;
            }
            arguments[argument_count] = Some(argument);
            argument_count += 1;
        }
    }
    let separator_after_principal = parser.take_text("+").ok()?.is_some();
    if separator_after_principal && parser.peek().ok()?.is_some() {
        if lifetime_first || parser.take().ok()??.reference_lifetime_name() != Some("static") {
            return None;
        }
        parser.take_text("+").ok()?;
    }
    if parser.take().ok()?.is_some() {
        return None;
    }
    Some(TraitObjectType {
        principal,
        qualified,
        has_bound_separator: lifetime_first || separator_after_principal,
        arguments,
        argument_count,
        bindings,
        binding_count,
    })
}

pub(crate) fn trait_object_pointee_has_ambiguous_bounds(text: &str) -> bool {
    trait_object_type(text).is_some_and(|object| object.has_bound_separator)
        && !Lexer::new(text)
            .next_token()
            .ok()
            .flatten()
            .is_some_and(|token| token.kind == TokenKind::OpenParen)
}

fn trait_object_pointer_child(text: &str) -> Option<&str> {
    raw_pointer_parts(text)
        .map(|(pointer, _)| pointer.pointee)
        .or_else(|| {
            reference_type(text)
                .filter(|reference| reference.has_static_lifetime)
                .map(|reference| reference.pointee)
        })
        .filter(|child| !trait_object_pointee_has_ambiguous_bounds(child))
}

fn has_trait_object_type_syntax(mut text: &str) -> bool {
    loop {
        text = ungrouped_type(text);
        if trait_object_type(text).is_some() {
            return true;
        }
        let Some(child) = trait_object_pointer_child(text) else {
            return false;
        };
        text = child;
    }
}

pub(crate) struct RawPointerType<'source> {
    pub(crate) pointee: &'source str,
    pub(crate) mutable: bool,
}

pub(crate) fn raw_pointer_parts(text: &str) -> Option<(RawPointerType<'_>, Token<'_>)> {
    let mut tokens = Lexer::new(text);
    if tokens.next_token().ok()??.text != "*" {
        return None;
    }
    let qualifier = tokens.next_token().ok()??;
    if !matches!(qualifier.text, "const" | "mut") {
        return None;
    }
    let first = tokens.next_token().ok()??;
    Some((
        RawPointerType {
            pointee: text.get(first.span.start..)?,
            mutable: qualifier.text == "mut",
        },
        first,
    ))
}

pub(crate) fn raw_pointer_type(text: &str) -> Option<RawPointerType<'_>> {
    let (pointer, _) = raw_pointer_parts(text)?;
    let pointee = ungrouped_type(pointer.pointee);
    let first = Lexer::new(pointee).next_token().ok()??;
    (matches!(first.text, "*" | "&" | "&&")
        || first.kind == TokenKind::OpenBracket
        || flat_type_name(pointee).is_some()
        || core_primitive_path(pointee).is_some()
        || is_unit_type(pointee))
    .then_some(pointer)
}

pub(crate) struct ReferenceType<'source> {
    pub(crate) pointee: &'source str,
    pub(crate) has_static_lifetime: bool,
    pub(crate) mutable: bool,
}

pub(crate) fn reference_type(text: &str) -> Option<ReferenceType<'_>> {
    let (reference, lifetime) = reference_type_parts(text)?;
    if lifetime
        .is_some_and(|token| !matches!(token.reference_lifetime_name(), Some("static" | "_")))
    {
        return None;
    }
    Some(reference)
}

pub(crate) fn reference_type_parts(text: &str) -> Option<(ReferenceType<'_>, Option<Token<'_>>)> {
    let mut tokens = Lexer::new(text);
    let reference = tokens.next_token().ok()??;
    if reference.text == "&&" {
        return Some((
            ReferenceType {
                pointee: text.get(reference.span.start + 1..)?,
                has_static_lifetime: false,
                mutable: false,
            },
            None,
        ));
    }
    if reference.text != "&" {
        return None;
    }
    let mut first = tokens.next_token().ok()??;
    let lifetime = if first.is_lifetime() {
        let lifetime = first;
        first = tokens.next_token().ok()??;
        Some(lifetime)
    } else {
        None
    };
    let mutable = first.text == "mut";
    if mutable {
        first = tokens.next_token().ok()??;
    }
    Some((
        ReferenceType {
            pointee: text.get(first.span.start..)?,
            has_static_lifetime: lifetime.and_then(Token::reference_lifetime_name)
                == Some("static"),
            mutable,
        },
        lifetime,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FunctionPointerBuiltinType {
    Unit,
    Never,
    Bool,
    Char,
    Str,
    F32,
    F64,
    Integer(crate::IntegerType),
}

impl FunctionPointerBuiltinType {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "()" => Self::Unit,
            "!" => Self::Never,
            "bool" => Self::Bool,
            "char" => Self::Char,
            "str" => Self::Str,
            "f32" => Self::F32,
            "f64" => Self::F64,
            name => Self::Integer(crate::IntegerType::from_name(name)?),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FunctionPointerOperandType {
    Builtin(FunctionPointerBuiltinType),
    Slice(FunctionPointerBuiltinType),
}

impl FunctionPointerOperandType {
    pub(crate) fn slice(element: FunctionPointerBuiltinType) -> Option<Self> {
        match element {
            FunctionPointerBuiltinType::Str | FunctionPointerBuiltinType::Never => None,
            _ => Some(Self::Slice(element)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FunctionPointerLifetime {
    Static,
    Bound(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FunctionPointerIndirection {
    RawPointer {
        mutable: bool,
    },
    Reference {
        mutable: bool,
        lifetime: FunctionPointerLifetime,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FunctionPointerOperand<OperandType> {
    ty: OperandType,
    indirection: Option<FunctionPointerIndirection>,
}

impl<OperandType> FunctionPointerOperand<OperandType> {
    fn direct(ty: OperandType) -> Self {
        Self {
            ty,
            indirection: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FunctionPointerAbi {
    Rust,
    C,
    CUnwind,
    System,
    SystemUnwind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ScalarFunctionPointerSignature<OperandType> {
    abi: FunctionPointerAbi,
    unsafe_function: bool,
    variadic: bool,
    result: FunctionPointerOperand<OperandType>,
}

fn function_pointer_scalar_name<'source>(
    tokens: &mut Lexer<'source>,
    first: Token<'source>,
) -> Option<&'source str> {
    let absolute = first.kind == TokenKind::PathSeparator;
    let mut member = if absolute {
        tokens.next_token().ok()??
    } else {
        first
    };
    let mut qualified = absolute;
    // The longest supported operand path is core::primitive::name.
    for _ in 0..2 {
        let mut lookahead = tokens.clone();
        if !lookahead
            .next_token()
            .ok()?
            .is_some_and(|token| token.kind == TokenKind::PathSeparator)
        {
            break;
        }
        member = lookahead.next_token().ok()??.identifier()?;
        *tokens = lookahead;
        qualified = true;
    }
    if !qualified {
        return member.value_identifier().map(|token| token.text);
    }
    let name = tokens.source_text(Span {
        start: first.span.start,
        end: member.span.end,
    })?;
    (flat_type_name(name).is_some() || core_primitive_path(name).is_some()).then_some(name)
}

fn parse_function_pointer_operand<'source, OperandType>(
    tokens: &mut Lexer<'source>,
    mut token: Token<'source>,
    resolve_operand: &impl Fn(&'source str) -> Option<OperandType>,
    mut resolve_lifetime: impl FnMut(Option<&'source str>) -> Option<FunctionPointerLifetime>,
) -> Option<FunctionPointerOperand<OperandType>> {
    let mut indirection = None;
    let mut groups = 0;
    let name = loop {
        match token.text {
            "(" => {
                token = tokens.next_token().ok()??;
                if token.kind == TokenKind::CloseParen {
                    break "()";
                }
                groups += 1;
            }
            "*" if indirection.is_none() => {
                let mutable = match tokens.next_token().ok()??.text {
                    "const" => false,
                    "mut" => true,
                    _ => return None,
                };
                token = tokens.next_token().ok()??;
                indirection = Some(FunctionPointerIndirection::RawPointer { mutable });
            }
            "&" if indirection.is_none() => {
                token = tokens.next_token().ok()??;
                let name = if token.is_lifetime() {
                    let name = token.reference_lifetime_name()?;
                    token = tokens.next_token().ok()??;
                    Some(name)
                } else {
                    None
                };
                let lifetime = match name {
                    Some("static") => FunctionPointerLifetime::Static,
                    Some("_") | None => resolve_lifetime(None)?,
                    Some(name) => resolve_lifetime(Some(name))?,
                };
                let mutable = token.text == "mut";
                if mutable {
                    token = tokens.next_token().ok()??;
                }
                indirection = Some(FunctionPointerIndirection::Reference { mutable, lifetime });
            }
            "[" => {
                let (_, span) = slice_type_parts(tokens, token)?;
                break tokens.source_text(span)?;
            }
            _ => break function_pointer_scalar_name(tokens, token)?,
        }
    };
    for _ in 0..groups {
        if tokens.next_token().ok()??.kind != TokenKind::CloseParen {
            return None;
        }
    }
    Some(FunctionPointerOperand {
        ty: resolve_operand(name)?,
        indirection,
    })
}

pub(crate) fn scalar_function_pointer_syntax(text: &str) -> Option<()> {
    scalar_function_pointer_signature(text, |_| Some(()), |_| Some(())).map(|_| ())
}

const MAX_FUNCTION_POINTER_LIFETIME_BINDERS: usize = 8;

#[derive(Clone, Copy)]
struct FunctionPointerLifetimeBinding<'source> {
    name: &'source str,
    identity: Option<FunctionPointerLifetime>,
}

fn function_pointer_lifetime_bindings<'source>(
    tokens: &mut Lexer<'source>,
) -> Option<[Option<FunctionPointerLifetimeBinding<'source>>; MAX_FUNCTION_POINTER_LIFETIME_BINDERS]>
{
    if tokens.next_token().ok()??.text != "<" {
        return None;
    }
    let mut bindings: [Option<FunctionPointerLifetimeBinding<'source>>;
        MAX_FUNCTION_POINTER_LIFETIME_BINDERS] = [None; MAX_FUNCTION_POINTER_LIFETIME_BINDERS];
    let mut count = 0;
    loop {
        let lifetime = tokens.next_token().ok()??;
        if lifetime.text == ">" {
            return Some(bindings);
        }
        let name = lifetime
            .lifetime_identifier()
            .filter(|name| *name != "static")?;
        if bindings[..count]
            .iter()
            .flatten()
            .any(|binding| binding.name == name)
        {
            return None;
        }
        *bindings.get_mut(count)? = Some(FunctionPointerLifetimeBinding {
            name,
            identity: None,
        });
        count += 1;
        match tokens.next_token().ok()??.text {
            ">" => return Some(bindings),
            "," => {}
            _ => return None,
        }
    }
}

pub(crate) fn scalar_function_pointer_signature<'source, OperandType>(
    text: &'source str,
    resolve_operand: impl Fn(&'source str) -> Option<OperandType>,
    mut push_parameter: impl FnMut(FunctionPointerOperand<OperandType>) -> Option<()>,
) -> Option<ScalarFunctionPointerSignature<OperandType>> {
    let mut tokens = Lexer::new(text);
    let mut token = tokens.next_token().ok()??;
    let mut lifetime_bindings = if token.text == "for" {
        let bindings = function_pointer_lifetime_bindings(&mut tokens)?;
        token = tokens.next_token().ok()??;
        bindings
    } else {
        [None; MAX_FUNCTION_POINTER_LIFETIME_BINDERS]
    };
    let unsafe_function = token.text == "unsafe";
    if unsafe_function {
        token = tokens.next_token().ok()??;
    }
    let mut abi = FunctionPointerAbi::Rust;
    if token.text == "extern" {
        abi = FunctionPointerAbi::C;
        token = tokens.next_token().ok()??;
        if token.kind == TokenKind::String {
            abi = match token.text {
                "\"C\"" => FunctionPointerAbi::C,
                "\"C-unwind\"" => FunctionPointerAbi::CUnwind,
                "\"system\"" => FunctionPointerAbi::System,
                "\"system-unwind\"" => FunctionPointerAbi::SystemUnwind,
                "\"Rust\"" => FunctionPointerAbi::Rust,
                _ => return None,
            };
            token = tokens.next_token().ok()??;
        }
    }
    if token.text != "fn" || tokens.next_token().ok()??.kind != TokenKind::OpenParen {
        return None;
    }
    let mut bound_lifetime_count = 0u8;
    let mut saw_reference_parameter = false;
    let mut elided_result_lifetime = None;
    let mut variadic = false;
    let mut parameter = tokens.next_token().ok()??;
    while parameter.kind != TokenKind::CloseParen {
        let mut lookahead = tokens.clone();
        if lookahead.next_token().ok()??.kind == TokenKind::Colon {
            parameter.value_identifier()?;
            tokens = lookahead;
            parameter = tokens.next_token().ok()??;
        }
        if parameter.kind == TokenKind::Dot {
            if !matches!(
                abi,
                FunctionPointerAbi::C
                    | FunctionPointerAbi::CUnwind
                    | FunctionPointerAbi::System
                    | FunctionPointerAbi::SystemUnwind
            ) {
                return None;
            }
            for _ in 0..2 {
                let dot = tokens.next_token().ok()??;
                if dot.kind != TokenKind::Dot || dot.span.start != parameter.span.end {
                    return None;
                }
                parameter = dot;
            }
            let mut close = tokens.next_token().ok()??;
            if close.kind == TokenKind::Comma {
                close = tokens.next_token().ok()??;
            }
            if close.kind != TokenKind::CloseParen {
                return None;
            }
            variadic = true;
            break;
        }
        let resolve_input_lifetime = |name| {
            let binding = match name {
                Some(name) => Some(
                    lifetime_bindings
                        .iter_mut()
                        .flatten()
                        .find(|binding| binding.name == name)?,
                ),
                None => None,
            };
            if let Some(lifetime) = binding.as_ref().and_then(|binding| binding.identity) {
                return Some(lifetime);
            }
            let lifetime = FunctionPointerLifetime::Bound(bound_lifetime_count);
            bound_lifetime_count = bound_lifetime_count.checked_add(1)?;
            if let Some(binding) = binding {
                binding.identity = Some(lifetime);
            }
            Some(lifetime)
        };
        let operand = parse_function_pointer_operand(
            &mut tokens,
            parameter,
            &resolve_operand,
            resolve_input_lifetime,
        )?;
        if let Some(FunctionPointerIndirection::Reference { lifetime, .. }) = operand.indirection {
            elided_result_lifetime = (!saw_reference_parameter).then_some(lifetime);
            saw_reference_parameter = true;
        }
        push_parameter(operand)?;
        match tokens.next_token().ok()??.kind {
            TokenKind::CloseParen => break,
            TokenKind::Comma => parameter = tokens.next_token().ok()??,
            _ => return None,
        }
    }
    let result = if let Some(arrow) = tokens.next_token().ok()? {
        if arrow.kind != TokenKind::Arrow {
            return None;
        }
        let token = tokens.next_token().ok()??;
        let result = if token.text == "!" {
            FunctionPointerOperand::direct(resolve_operand("!")?)
        } else {
            let resolve_output_lifetime = |name| match name {
                None => elided_result_lifetime,
                Some(name) => lifetime_bindings
                    .iter()
                    .flatten()
                    .find(|binding| binding.name == name)
                    .and_then(|binding| binding.identity),
            };
            parse_function_pointer_operand(
                &mut tokens,
                token,
                &resolve_operand,
                resolve_output_lifetime,
            )?
        };
        if tokens.next_token().ok()?.is_some() {
            return None;
        }
        result
    } else {
        FunctionPointerOperand::direct(resolve_operand("()")?)
    };
    Some(ScalarFunctionPointerSignature {
        abi,
        unsafe_function,
        variadic,
        result,
    })
}

pub(crate) fn tuple_type_fields(
    text: &str,
) -> Option<[Option<TypeRef<'_>>; crate::expression::MAX_TUPLE_ELEMENTS]> {
    TypeRef {
        text,
        span: Span {
            start: 0,
            end: text.len(),
        },
    }
    .tuple_type_fields()
}

pub(crate) fn is_unit_type(text: &str) -> bool {
    let mut tokens = Lexer::new(text);
    matches!(tokens.next_token(), Ok(Some(token)) if token.kind == TokenKind::OpenParen)
        && matches!(tokens.next_token(), Ok(Some(token)) if token.kind == TokenKind::CloseParen)
        && matches!(tokens.next_token(), Ok(None))
}

#[derive(Clone, Copy)]
pub(crate) struct FixedArrayType<'source> {
    pub(crate) element: &'source str,
    lengths: &'source str,
    dimensions: usize,
}

fn array_length_literal(token: Token<'_>) -> Option<u128> {
    if token.kind != TokenKind::Integer {
        return None;
    }
    let literal = crate::expression::decode_integer(token).ok()?;
    if literal.suffix.is_some_and(|suffix| suffix != "usize") {
        return None;
    }
    Some(literal.value)
}

impl FixedArrayType<'_> {
    pub(crate) fn byte_size(
        self,
        element_size: u128,
        pointer_bits: u8,
        resolve_length: impl Fn(&str) -> Option<u128>,
    ) -> Option<u128> {
        let mut lengths = Parser::new(self.lengths);
        let mut size = element_size;
        // Dimensions close from the innermost array to the outermost.
        for _ in 0..self.dimensions {
            lengths.take_text(";").ok()??;
            let first = lengths.peek().ok()??;
            let length = if first.kind == TokenKind::Integer
                && lengths.lexer.clone().next_token().ok()??.kind == TokenKind::CloseBracket
            {
                lengths.take().ok()??;
                array_length_literal(first)?
            } else {
                let (expression, _) = lengths
                    .initializer_until(
                        &[TokenKind::CloseBracket],
                        ParseErrorKind::UnterminatedDelimiter,
                    )
                    .ok()?;
                resolve_length(expression)?
            };
            lengths.take_text("]").ok()??;
            size = crate::expression::array_byte_size(size, length, pointer_bits)?;
        }
        lengths.peek().ok()?.is_none().then_some(size)
    }
}

pub(crate) fn slice_type(text: &str) -> Option<&str> {
    let mut tokens = Lexer::new(text);
    let open = tokens.next_token().ok()??;
    let (element, _) = slice_type_parts(&mut tokens, open)?;
    tokens.next_token().ok()?.is_none().then_some(element)
}

fn slice_type_parts<'source>(
    tokens: &mut Lexer<'source>,
    open: Token<'source>,
) -> Option<(&'source str, Span)> {
    if open.kind != TokenKind::OpenBracket {
        return None;
    }
    let mut depth = 0;
    let close = loop {
        let token = tokens.next_token().ok()??;
        match token.kind {
            TokenKind::CloseBracket if depth == 0 => break token,
            TokenKind::Semicolon if depth == 0 => return None,
            TokenKind::OpenBracket | TokenKind::OpenParen => {
                if depth == MAX_DELIMITER_DEPTH {
                    return None;
                }
                depth += 1;
            }
            TokenKind::CloseBracket | TokenKind::CloseParen => {
                depth = depth.checked_sub(1)?;
            }
            _ => {}
        }
    };
    let element = tokens
        .source_text(Span {
            start: open.span.end,
            end: close.span.start,
        })?
        .trim();
    (!element.is_empty()).then_some((
        element,
        Span {
            start: open.span.start,
            end: close.span.end,
        },
    ))
}

pub(crate) fn fixed_array_type(text: &str) -> Option<FixedArrayType<'_>> {
    let mut tokens = Lexer::new(text);
    let mut dimensions = 0;
    let first = loop {
        let token = tokens.next_token().ok()??;
        if token.kind != TokenKind::OpenBracket {
            break token;
        }
        if dimensions == MAX_DELIMITER_DEPTH {
            return None;
        }
        dimensions += 1;
    };
    if dimensions == 0 {
        return None;
    }
    let mut separator = tokens.next_token().ok()??;
    let end = if matches!(first.text, "*" | "&" | "&&" | "fn" | "unsafe" | "extern") {
        let mut depth = 0usize;
        loop {
            if separator.kind == TokenKind::Semicolon && depth == 0 {
                break separator.span.start;
            }
            depth = match separator.kind {
                TokenKind::OpenBracket | TokenKind::OpenParen => {
                    if depth == MAX_DELIMITER_DEPTH {
                        return None;
                    }
                    depth + 1
                }
                TokenKind::CloseBracket | TokenKind::CloseParen => depth.checked_sub(1)?,
                _ => depth,
            };
            separator = tokens.next_token().ok()??;
        }
    } else {
        match (first.kind, separator.kind) {
            (TokenKind::OpenParen, TokenKind::CloseParen) => {
                let end = separator.span.end;
                separator = tokens.next_token().ok()??;
                end
            }
            (TokenKind::PathSeparator, _) | (_, TokenKind::PathSeparator) => {
                let mut member = if first.kind == TokenKind::PathSeparator {
                    separator
                } else {
                    tokens.next_token().ok()??
                };
                loop {
                    separator = tokens.next_token().ok()??;
                    if separator.kind != TokenKind::PathSeparator {
                        break member.span.end;
                    }
                    member = tokens.next_token().ok()??;
                }
            }
            _ => first.span.end,
        }
    };
    if separator.kind != TokenKind::Semicolon {
        return None;
    }
    let element = text.get(first.span.start..end)?;
    if flat_type_name(element).is_none()
        && core_primitive_path(element).is_none()
        && !is_unit_type(element)
        && raw_pointer_type(element).is_none()
        && reference_type(element).is_none()
        && scalar_function_pointer_syntax(element).is_none()
    {
        return None;
    }
    let lengths = text.get(separator.span.start..)?;
    Some(FixedArrayType { element, lengths, dimensions })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnumRepresentation {
    Integer(crate::IntegerType),
    C,
    CWithInteger(crate::IntegerType),
    Transparent,
    Native { bytes: u8 },
}

impl EnumRepresentation {
    fn discriminant_type(self) -> crate::IntegerType {
        match self {
            Self::Integer(representation) | Self::CWithInteger(representation) => representation,
            Self::C | Self::Transparent | Self::Native { .. } => crate::IntegerType::Isize,
        }
    }
}

fn native_enum_byte_size(discriminants: &[u128], zero: u128) -> u8 {
    if discriminants.len() < 2 {
        return 0;
    }
    let lowest = discriminants.iter().copied().min().unwrap_or(zero);
    let highest = discriminants.iter().copied().max().unwrap_or(zero);
    let positive = highest.saturating_sub(zero);
    let bits = if lowest < zero {
        let magnitude = (zero - lowest - 1).max(positive);
        u128::BITS - magnitude.leading_zeros() + 1
    } else {
        u128::BITS - positive.leading_zeros()
    };
    bits.div_ceil(8).next_power_of_two() as u8
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostedEnumLayout {
    pub(crate) size: u128,
    pub(crate) alignment: u128,
}

impl HostedEnumLayout {
    // ORACLE-0004 accepts hosted x86-64 object sizes below this bound.
    const MAX_SIZE_EXCLUSIVE: u128 = 1 << 61;

    fn append(&mut self, field: Self) -> Option<()> {
        let size = self.size.checked_next_multiple_of(field.alignment)?.checked_add(field.size)?;
        if size >= Self::MAX_SIZE_EXCLUSIVE {
            return None;
        }
        self.size = size;
        self.alignment = self.alignment.max(field.alignment);
        Some(())
    }

    pub(crate) fn padded_to(self, minimum_alignment: u128) -> Option<Self> {
        let alignment = self.alignment.max(minimum_alignment);
        let size = self.size.checked_next_multiple_of(alignment)?;
        (size < Self::MAX_SIZE_EXCLUSIVE).then_some(Self { size, alignment })
    }

    fn contributes_layout(self) -> bool {
        self.size != 0 || self.alignment > 1
    }

    fn include_variant(&mut self, variant: Self) {
        self.size = self.size.max(variant.size);
        self.alignment = self.alignment.max(variant.alignment);
    }

    fn finish_enum(self, c_tag_size: Option<u16>, minimum_alignment: u128) -> Option<Self> {
        let union = self.padded_to(1)?;
        let layout = if let Some(tag_size) = c_tag_size {
            let tag = u128::from(tag_size);
            let mut tagged = Self {
                size: tag,
                alignment: tag,
            };
            tagged.append(union)?;
            tagged
        } else {
            union
        };
        layout.padded_to(minimum_alignment)
    }
}

#[derive(Clone, Copy)]
enum EnumPayloadLayout<'source> {
    Fields { tag_size: u16 },
    Transparent,
    Fieldless,
    NativeTuple,
    NominalExternal(Option<&'source str>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum EnumVariantForm {
    Unit,
    Tuple,
    Record,
}

impl EnumVariantForm {
    pub(crate) fn delimited_by(opening: TokenKind) -> Option<(Self, TokenKind)> {
        match opening {
            TokenKind::OpenParen => Some((Self::Tuple, TokenKind::CloseParen)),
            TokenKind::OpenBrace => Some((Self::Record, TokenKind::CloseBrace)),
            _ => None,
        }
    }
}

struct ParsedEnumVariant<'source> {
    name: Token<'source>,
    value: u128,
    uses_pointer_width: bool,
    form: EnumVariantForm,
    payload_layout: Option<ParsedEnumPayload<'source>>,
    explicit_discriminant: Option<Token<'source>>,
}

struct ParsedEnumPayload<'source> {
    layout: HostedEnumLayout,
    needs_type_resolution: bool,
    uses_nominal_lifetime: bool,
    native_field: Option<TypeRef<'source>>,
    #[cfg(test)]
    nominal_tuple_field: Option<TypeRef<'source>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingEnumPayload<'source> {
    Represented { source_start: usize },
    NativeNiche { field: TypeRef<'source>, unit_variants: u16 },
    NativeUniformInteger { source_start: usize },
    NominalExternal,
}

/// A public enum declaration supplied by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalUnitEnum<'source> {
    pub(crate) crate_name: &'source str,
    pub(crate) declaration: EnumDeclaration<'source>,
    pub(crate) derives_copy: bool,
    has_lifetime: bool,
    pub(crate) target: crate::TargetLayout,
}

impl<'source> ExternalUnitEnum<'source> {
    /// Validates a standalone Rust declaration with implicit one-byte tags.
    pub fn parse(
        crate_name: &'source str,
        source: &'source str,
        target: crate::TargetLayout,
    ) -> Result<Self, ParseError> {
        Self::parse_declaration(crate_name, source, target, false)
    }

    /// Reads a hosted enum input. Multiple tuple payloads may supply a type name
    /// while their cross-crate layout is unavailable.
    pub fn parse_hosted(
        crate_name: &'source str,
        source: &'source str,
        target: crate::TargetLayout,
    ) -> Result<Self, ParseError> {
        Self::parse_declaration(crate_name, source, target, true)
    }

    fn parse_declaration(
        crate_name: &'source str,
        source: &'source str,
        target: crate::TargetLayout,
        allow_nominal_payloads: bool,
    ) -> Result<Self, ParseError> {
        let mut parser = Parser::new(source).with_target_layout(target);
        let invalid = ParseErrorKind::UnsupportedExternalEnumDeclaration;
        let derives = parser.standalone_derives(crate_name, invalid, false)?;
        let derives_copy = derives.has_copy();
        let public = parser.visibility()? == Some(true);
        let keyword = parser.take()?;
        let keyword = keyword
            .filter(|token| public && token.text == "enum")
            .ok_or_else(|| parser.error(invalid, keyword))?;
        let mut has_lifetime = false;
        let declaration = parser.enum_declaration(
            keyword, public, None, &ItemAttributes::default(),
            (allow_nominal_payloads && derives_copy).then_some(&mut has_lifetime),
        )?;
        let trailing = parser.take()?;
        let nominal = matches!(declaration.pending_payload, Some(PendingEnumPayload::NominalExternal));
        if trailing.is_some() || (!nominal && declaration.native_byte_unit_variants().is_none()) {
            return Err(parser.error(invalid, trailing.or(Some(keyword))));
        }
        Ok(Self { crate_name, declaration, derives_copy, has_lifetime, target })
    }

    pub(crate) fn layout_is_unresolved(&self) -> bool {
        self.declaration.pending_payload.is_some()
    }

    // Observe a tuple field of an already validated hosted descriptor. The
    // returned span is relative to the declaration's stored variant source.
    #[cfg(test)]
    fn observe_nominal_tuple_payload(
        &self,
        variant_name: &str,
    ) -> Result<Option<TypeRef<'source>>, ParseError> {
        if self.has_lifetime
            || self.declaration.pending_payload != Some(PendingEnumPayload::NominalExternal)
        {
            return Ok(None);
        }
        let mut parser = self.declaration.variant_parser();
        let mut previous = None;
        while parser.peek()?.is_some_and(|token| token.kind != TokenKind::CloseBrace) {
            if let Some(variant) = parser.enum_variant(
                crate::IntegerType::Isize,
                1 << 63,
                u128::from(u64::MAX),
                previous,
                Some(EnumPayloadLayout::NominalExternal(None)),
                None,
            )? {
                if variant.name.text == variant_name {
                    return Ok(variant.payload_layout.and_then(|payload| payload.nominal_tuple_field));
                }
                previous = Some(variant.value);
            }
            parser.enum_variant_separator()?;
        }
        Ok(None)
    }
}

fn local_value_path(name: &str) -> Option<&str> {
    if !name.contains("::") {
        return Some(name);
    }
    let mut tokens = Lexer::new(name);
    let root = tokens.next_token().ok()??;
    let separator = tokens.next_token().ok()??;
    if !matches!(root.text, "self" | "crate") || separator.kind != TokenKind::PathSeparator {
        return None;
    }
    let member = tokens.next_token().ok()??.value_identifier()?;
    (member.text != "_" && tokens.next_token().ok()?.is_none()).then_some(member.text)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExternalUsizeInitializer<'source> {
    Literal(u128),
    Reference(&'source str),
}

/// One explicitly supplied public `usize` constant with a literal or same-crate reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalUsizeConstant<'source> {
    pub(crate) crate_name: &'source str,
    pub(crate) name: &'source str,
    initializer: ExternalUsizeInitializer<'source>,
    pub(crate) target: crate::TargetLayout,
}

impl<'source> ExternalUsizeConstant<'source> {
    pub fn parse(
        crate_name: &'source str,
        source: &'source str,
        target: crate::TargetLayout,
    ) -> Result<Self, ParseError> {
        let mut parser = Parser::new(source);
        let invalid = ParseErrorKind::UnsupportedExternalConstantDeclaration;
        if flat_type_name(crate_name) != Some((crate_name, false)) || crate_name == "core" {
            return Err(parser.error(invalid, None));
        }
        parser.lexer.skip_source_header();
        if parser.visibility()? != Some(true) {
            return Err(parser.error(invalid, None));
        }
        let keyword = parser.take()?;
        if !keyword.is_some_and(|token| token.text == "const") {
            return Err(parser.error(invalid, keyword));
        }
        let name = parser.named_identifier()?.text;
        parser.expect_kind(TokenKind::Colon, invalid)?;
        for required in ["usize", "="] {
            let token = parser.take()?;
            if !token.is_some_and(|token| token.text == required) {
                return Err(parser.error(invalid, token));
            }
        }
        let token = parser.take()?;
        let initializer = if let Some(value) = token.and_then(array_length_literal)
            .filter(|value| *value < (1u128 << target.pointer_bits()))
        {
            ExternalUsizeInitializer::Literal(value)
        } else {
            let reference = token.and_then(Token::value_identifier)
                .filter(|reference| reference.text != "_")
                .ok_or_else(|| parser.error(invalid, token))?;
            ExternalUsizeInitializer::Reference(reference.text)
        };
        parser.expect_kind(TokenKind::Semicolon, invalid)?;
        if let Some(trailing) = parser.take()? {
            return Err(parser.error(invalid, Some(trailing)));
        }
        Ok(Self { crate_name, name, initializer, target })
    }

    pub(crate) fn resolve_value(&self, descriptors: &[Self]) -> Result<u128, ParseErrorKind> {
        let mut current = self;
        // A chain with no literal after visiting this many declarations contains a cycle.
        for _ in descriptors {
            match current.initializer {
                ExternalUsizeInitializer::Literal(value) => return Ok(value),
                ExternalUsizeInitializer::Reference(name) => {
                    current = descriptors.iter().find(|descriptor| {
                        descriptor.crate_name == current.crate_name && descriptor.name == name
                    }).ok_or(ParseErrorKind::UnresolvedExternalConstantDependency)?;
                }
            }
        }
        Err(ParseErrorKind::CyclicExternalConstantDependency)
    }
}

fn nominal_enum_field_lifetime(text: &str, declared: Option<&str>) -> Option<bool> {
    if flat_type_name(text).is_some() {
        return Some(false);
    }
    let declared = declared?;
    let lifetime = if let Some((reference, lifetime)) = reference_type_parts(text) {
        if reference.mutable || flat_type_name(reference.pointee).is_none() {
            return None;
        }
        lifetime?.reference_lifetime_name()?
    } else {
        let (_, 1, _) = record_lifetime_application(text)? else { return None };
        Lexer::new(text.split_once('<')?.1).next_token().ok()??.reference_lifetime_name()?
    };
    (lifetime == declared || lifetime == "static").then_some(lifetime == declared)
}

enum EnumPayloadResolution {
    Complete(HostedEnumLayout),
    Pending(Span),
}

fn hosted_enum_payload_layout(text: &str) -> Option<HostedEnumLayout> {
    let text = ungrouped_type(text);
    if let Some(shape) = fixed_array_type(text) {
        let element = hosted_enum_payload_field_layout(shape.element)?;
        return hosted_enum_array_payload_layout(shape, element);
    }
    hosted_enum_payload_field_layout(text)
}

fn hosted_enum_array_payload_layout(
    shape: FixedArrayType<'_>,
    element: HostedEnumLayout,
) -> Option<HostedEnumLayout> {
    let size = shape.byte_size(element.size, 64, |length| {
        crate::semantics::resolve_closed_array_length(length, 64)
    })?;
    Some(HostedEnumLayout {
        size,
        alignment: element.alignment,
    })
}

fn hosted_enum_layout_with_arrays<'module, 'source: 'module>(
    name: &'source str,
    resolve_type: impl Fn(
        &'source str,
    ) -> Option<crate::semantics::ResolvedSourceType<'module, 'source>>,
    field_layout: impl Fn(
        crate::semantics::ResolvedSourceType<'module, 'source>,
    ) -> Option<HostedEnumLayout>,
) -> Option<HostedEnumLayout> {
    use crate::semantics::ResolvedSourceType;

    let ty = resolve_type(name)?;
    let ResolvedSourceType::Array { shape, .. } = ty else {
        return field_layout(ty);
    };

    // Direct dimensions are already grouped in each shape. Peel aliases
    // without recursion, then check each array from the innermost out.
    let mut arrays = [shape; MAX_DELIMITER_DEPTH];
    let mut count = 1;
    let mut element = resolve_type(shape.element)?;
    while let ResolvedSourceType::Array { shape, .. } = element {
        *arrays.get_mut(count)? = shape;
        count += 1;
        element = resolve_type(shape.element)?;
    }

    let mut layout = field_layout(element)?;
    for &shape in arrays[..count].iter().rev() {
        layout = hosted_enum_array_payload_layout(shape, layout)?;
    }
    Some(layout)
}

fn hosted_enum_layout_with_indirection<'module, 'source: 'module>(
    ty: crate::semantics::ResolvedSourceType<'module, 'source>,
    resolve_type: impl Fn(
        &'source str,
    ) -> Option<crate::semantics::ResolvedSourceType<'module, 'source>>,
    sized_layout: impl Fn(
        crate::semantics::ResolvedSourceType<'module, 'source>,
    ) -> Option<HostedEnumLayout>,
) -> Option<HostedEnumLayout> {
    use crate::semantics::ResolvedSourceType;

    let pointee = match ty {
        ResolvedSourceType::RawPointer { pointee, .. }
        | ResolvedSourceType::Reference {
            pointee,
            has_static_lifetime: true,
            ..
        } => pointee,
        ResolvedSourceType::FunctionPointer(_) => return Some(hosted_enum_pointer_layout(1)),
        ty => return sized_layout(ty),
    };
    // The module must validate every enum's fields. Pointer metadata only
    // needs to know that a resolved enum is sized, even for a recursive type.
    let check_sized = |ty| {
        (matches!(ty, ResolvedSourceType::Enum(_)) || sized_layout(ty).is_some()).then_some(())
    };
    let words = match resolve_type(pointee)? {
        ResolvedSourceType::Str => 2,
        ResolvedSourceType::Slice { element, .. } => {
            check_sized(resolve_type(element)?)?;
            2
        }
        ty => {
            check_sized(ty)?;
            1
        }
    };
    Some(hosted_enum_pointer_layout(words))
}

fn hosted_enum_payload_field_layout(text: &str) -> Option<HostedEnumLayout> {
    let text = ungrouped_type(text);
    if let Some((pointer, _)) = raw_pointer_parts(text) {
        return hosted_enum_builtin_indirection_layout(pointer.pointee);
    }
    if let Some(reference) = reference_type(text) {
        if reference.has_static_lifetime {
            return hosted_enum_builtin_indirection_layout(reference.pointee);
        }
        return None;
    }
    let size = u128::from(hosted_enum_payload_bytes(text)?);
    Some(HostedEnumLayout { size, alignment: size.max(1) })
}

fn hosted_enum_builtin_indirection_layout(pointee: &str) -> Option<HostedEnumLayout> {
    let pointee = ungrouped_type(pointee);
    let words = if flat_type_name(pointee) == Some(("str", false)) {
        2
    } else if let Some(element) = slice_type(pointee) {
        hosted_enum_payload_bytes(ungrouped_type(element))?;
        2
    } else {
        hosted_enum_payload_bytes(pointee)?;
        1
    };
    Some(hosted_enum_pointer_layout(words))
}

fn hosted_enum_pointer_layout(words: u128) -> HostedEnumLayout {
    let alignment = u128::from(crate::TargetLayout::X86_64.pointer_bits() / 8);
    HostedEnumLayout {
        size: words * alignment,
        alignment,
    }
}

fn enum_payload_type_needs_resolution(text: &str) -> bool {
    let text = ungrouped_type(text);
    let leaf = fixed_array_type(text).map_or(text, |shape| shape.element);
    let leaf = ungrouped_type(leaf);
    let pointee = raw_pointer_type(leaf)
        .map(|pointer| pointer.pointee)
        .or_else(|| {
            let reference = reference_type(leaf)?;
            reference.has_static_lifetime.then_some(reference.pointee)
        });
    let name = pointee.map_or(leaf, |pointee| {
        let pointee = ungrouped_type(pointee);
        slice_type(pointee).unwrap_or(pointee)
    });
    let name = ungrouped_type(name);
    flat_type_name(name).is_some()
        || core_primitive_path(name).is_some()
        || scalar_function_pointer_syntax(leaf).is_some()
}

fn hosted_enum_payload_bytes(text: &str) -> Option<u8> {
    if is_unit_type(text) {
        return Some(0);
    }
    let (name, qualified) = flat_type_name(text)?;
    if qualified {
        return None;
    }
    match name {
        "bool" => Some(1),
        "char" | "f32" => Some(4),
        "f64" => Some(8),
        name => Some(crate::IntegerType::from_name(name)?.bits(64)? / 8),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnumDeclaration<'source> {
    pub public: bool,
    pub name: &'source str,
    pub name_span: Span,
    pub representation: EnumRepresentation,
    pub(crate) repr_align: Option<u32>,
    pub(crate) hosted_data_layout: Option<HostedEnumLayout>,
    pub(crate) derived_clone: bool,
    has_explicit_nonunit_discriminant: bool,
    pub(crate) pointer_width_requirement: Option<(u8, Span)>,
    pending_payload: Option<PendingEnumPayload<'source>>,
    native_unit_variants: Option<u16>,
    variants: &'source str,
    configuration_target: Option<crate::TargetLayout>,
    configuration_features: Option<SourceFeatures<'source>>,
}

pub(crate) struct NativeEnumVariant<'source> {
    pub(crate) index: u16,
    pub(crate) count: u16,
    pub(crate) payload: Option<&'source str>,
}

impl<'source> EnumDeclaration<'source> {
    fn variant_parser(&self) -> Parser<'source> {
        let mut parser = Parser::new(self.variants);
        parser.configuration_target = self.configuration_target;
        parser.configuration_features = self.configuration_features;
        parser
    }

    pub(crate) fn native_byte_unit_variants(&self) -> Option<u16> {
        let layout = HostedEnumLayout { size: 1, alignment: 1 };
        (self.hosted_fieldless_layout() == Some(layout)).then_some(self.native_unit_variants)?
    }

    /// Replay enabled variants to recover nominal indices and the bounded tuple field.
    pub(crate) fn native_byte_variant(&self, name: &str) -> Option<NativeEnumVariant<'source>> {
        let layout = HostedEnumLayout { size: 1, alignment: 1 };
        let mode = if self.native_byte_unit_variants().is_some() {
            EnumPayloadLayout::Fieldless
        } else if self.repr_align.is_none()
            && matches!(self.representation, EnumRepresentation::Native { .. })
            && self.hosted_data_layout == Some(layout)
        {
            EnumPayloadLayout::NativeTuple
        } else {
            return None;
        };
        let mut parser = self.variant_parser();
        let mut previous = None;
        let mut found = None;
        let mut count = 0;
        while parser.peek().ok()?.is_some_and(|token| token.kind != TokenKind::CloseBrace) {
            if let Some(variant) = parser.enum_variant(
                crate::IntegerType::Isize,
                1 << 63,
                u128::from(u64::MAX),
                previous,
                Some(mode),
                None,
            ).ok()? {
                if variant.name.text == name {
                    let payload = variant.payload_layout.and_then(|payload| payload.native_field);
                    found = Some((count, payload.map(|field| field.text)));
                }
                count += 1;
                previous = Some(variant.value);
            }
            if parser.take_text(",").ok()?.is_none() {
                break;
            }
        }
        let (index, payload) = found?;
        Some(NativeEnumVariant { index, count, payload })
    }

    pub(crate) fn minimum_alignment(&self) -> u128 {
        u128::from(self.repr_align.unwrap_or(1))
    }

    pub(crate) fn hosted_fieldless_layout(&self) -> Option<HostedEnumLayout> {
        if self.hosted_data_layout.is_some() || self.pending_payload.is_some() {
            return None;
        }
        let size = match self.representation {
            EnumRepresentation::Integer(integer) | EnumRepresentation::CWithInteger(integer) => {
                u128::from(integer.bits(crate::TargetLayout::X86_64.pointer_bits())? / 8)
            }
            EnumRepresentation::C => 4,
            EnumRepresentation::Transparent => 0,
            EnumRepresentation::Native { bytes } => u128::from(bytes),
        };
        HostedEnumLayout {
            size,
            alignment: size.max(1),
        }
        .padded_to(self.minimum_alignment())
    }

    pub(crate) fn allows_numeric_discriminant_cast(&self) -> bool {
        self.hosted_data_layout.is_none()
            && self.pending_payload.is_none()
            && !self.has_explicit_nonunit_discriminant
    }

    fn native_uniform_integer_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        source_start: usize,
    ) -> Result<HostedEnumLayout, ParseError> {
        let mut parser = self.variant_parser();
        let mut previous = None;
        let mut uniform = None;
        while parser.peek()?.is_some_and(|token| token.kind != TokenKind::CloseBrace) {
            if let Some(variant) = parser.enum_variant(
                crate::IntegerType::Isize,
                1 << 63,
                u128::from(u64::MAX),
                previous,
                Some(EnumPayloadLayout::NativeTuple),
                None,
            )? {
                if let Some(field) = variant.payload_layout.and_then(|payload| payload.native_field) {
                    let unsupported = ParseError {
                        kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                        span: Span {
                            start: source_start + field.span.start,
                            end: source_start + field.span.end,
                        },
                    };
                    let integer = crate::semantics::resolve_module_scalar_type_name(module, field.text)
                        .ok()
                        .and_then(crate::IntegerType::from_name)
                        .filter(|&integer| integer.bits(64).is_some_and(|bits| bits <= 64))
                        .ok_or(unsupported)?;
                    if uniform.replace(integer).is_some_and(|prior| prior != integer) {
                        return Err(unsupported);
                    }
                }
                previous = Some(variant.value);
            }
            if parser.take_text(",")?.is_none() {
                break;
            }
        }

        let size = uniform.and_then(|integer| integer.bits(64)).map(|bits| u128::from(bits / 8));
        let Some(size) = size else {
            return Err(ParseError {
                kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                span: self.name_span,
            });
        };
        // The pinned hosted layout uses a byte tag and one aligned, full-range integer.
        Ok(HostedEnumLayout { size: size * 2, alignment: size })
    }

    fn resolve_payload_layout<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        pending: PendingEnumPayload<'source>,
    ) -> Result<EnumPayloadResolution, ParseError> {
        use crate::semantics::{ResolvedSourceType, resolve_module_type_name};

        let source_start = match pending {
            PendingEnumPayload::Represented { source_start } => source_start,
            PendingEnumPayload::NominalExternal => return Err(ParseError {
                kind: ParseErrorKind::UnsupportedExternalEnumDeclaration,
                span: self.name_span,
            }),
            PendingEnumPayload::NativeUniformInteger { source_start } => {
                return self.native_uniform_integer_layout(module, source_start)
                    .map(EnumPayloadResolution::Complete);
            }
            PendingEnumPayload::NativeNiche { field, unit_variants } => {
                let unsupported = ParseError {
                    kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                    span: field.span,
                };
                let layout = HostedEnumLayout { size: 1, alignment: 1 };
                let inhabited = if let Ok(ResolvedSourceType::Enum(declaration)) =
                    resolve_module_type_name(module, field.text)
                {
                    if declaration.hosted_fieldless_layout() != Some(layout) {
                        return Err(unsupported);
                    }
                    declaration.native_unit_variants.ok_or(unsupported)?
                } else {
                    module.external_unit_enum_variants(field.text).ok_or(unsupported)?
                };
                // This pinned native layout retains the payload byte and uses
                // its uninhabited values for the outer unit variants.
                if inhabited + unit_variants > u16::from(u8::MAX) + 1 {
                    return Err(unsupported);
                }
                return Ok(EnumPayloadResolution::Complete(layout));
            }
        };
        let unsupported = || ParseError {
            kind: ParseErrorKind::UnsupportedEnumPayload,
            span: self.name_span,
        };
        let representation = self.representation.discriminant_type();
        let bits = representation.bits(64).ok_or_else(&unsupported)?;
        let zero = if representation.is_signed() {
            1u128 << (bits - 1)
        } else {
            0
        };
        let maximum = u128::MAX >> (128 - bits);
        let tag_size = if self.representation == EnumRepresentation::C {
            4
        } else {
            u16::from(bits / 8)
        };
        let c_tag = matches!(
            self.representation,
            EnumRepresentation::C | EnumRepresentation::CWithInteger(_)
        )
        .then_some(tag_size);
        let payload_representation = match self.representation {
            EnumRepresentation::Transparent => EnumPayloadLayout::Transparent,
            EnumRepresentation::Native { .. } => return Err(unsupported()),
            _ => EnumPayloadLayout::Fields {
                tag_size: if c_tag.is_some() { 0 } else { tag_size },
            },
        };
        let resolve_type = |name| crate::semantics::resolve_module_type_name(module, name).ok();
        let fieldless_layout = |ty: ResolvedSourceType<'_, 'source>| match ty {
            ResolvedSourceType::Scalar(_)
            | ResolvedSourceType::Float(_)
            | ResolvedSourceType::Character
            | ResolvedSourceType::Unit => hosted_enum_payload_field_layout(ty.name()),
            ResolvedSourceType::Struct { declaration, .. } if declaration.fields().is_empty() => {
                Some(HostedEnumLayout {
                    size: 0,
                    alignment: declaration.minimum_alignment(),
                })
            }
            ResolvedSourceType::Enum(declaration) => declaration.hosted_fieldless_layout(),
            _ => None,
        };
        let leaf_field_layout =
            |ty| hosted_enum_layout_with_indirection(ty, &resolve_type, &fieldless_layout);
        let sized_leaf_layout = |ty| match ty {
            ResolvedSourceType::Struct { declaration, .. } if !declaration.fields().is_empty() => {
                crate::semantics::hosted_enum_payload_struct_layout(declaration, |field| {
                    hosted_enum_layout_with_arrays(field, &resolve_type, &leaf_field_layout)
                })
            }
            ty => fieldless_layout(ty),
        };
        let pending_dependency = core::cell::Cell::new(false);
        let enum_value_layout = |declaration: &EnumDeclaration<'source>| {
            if declaration.pending_payload.is_some() {
                pending_dependency.set(true);
                return None;
            }
            declaration
                .hosted_data_layout
                .or_else(|| declaration.hosted_fieldless_layout())
        };
        let struct_field_layout = |ty| match ty {
            ResolvedSourceType::Enum(declaration) => enum_value_layout(declaration),
            ty => leaf_field_layout(ty),
        };
        let field_layout = |ty| match ty {
            ResolvedSourceType::Enum(declaration) => enum_value_layout(declaration),
            ResolvedSourceType::Struct { declaration, .. } if !declaration.fields().is_empty() => {
                crate::semantics::hosted_enum_payload_struct_layout(declaration, |field| {
                    hosted_enum_layout_with_arrays(field, &resolve_type, &struct_field_layout)
                })
            }
            ty => hosted_enum_layout_with_indirection(ty, &resolve_type, &sized_leaf_layout),
        };
        let resolve_layout =
            |name| hosted_enum_layout_with_arrays(name, &resolve_type, &field_layout);
        let rebase = |mut error: ParseError| {
            error.span.start += source_start;
            error.span.end += source_start;
            error
        };
        let mut parser = self.variant_parser();
        let mut previous = None;
        let mut union = None;
        while parser
            .peek()
            .map_err(&rebase)?
            .is_some_and(|token| token.kind != TokenKind::CloseBrace)
        {
            let variant = match parser.enum_variant(
                representation,
                zero,
                maximum,
                previous,
                Some(payload_representation),
                Some(&resolve_layout),
            ) {
                Err(error) if pending_dependency.get() => {
                    return Ok(EnumPayloadResolution::Pending(rebase(error).span));
                }
                result => result.map_err(&rebase)?,
            };
            if let Some(variant) = variant {
                if let Some(payload) = variant.payload_layout {
                    union
                        .get_or_insert(payload.layout)
                        .include_variant(payload.layout);
                }
                previous = Some(variant.value);
            }
            if parser.take_text(",").map_err(&rebase)?.is_none() {
                break;
            }
        }
        union
            .ok_or_else(unsupported)?
            .finish_enum(c_tag, self.minimum_alignment())
            .map(EnumPayloadResolution::Complete)
            .ok_or(ParseError {
                kind: ParseErrorKind::EnumPayloadLayoutOverflow,
                span: self.name_span,
            })
    }

    pub(crate) fn variant_discriminant(
        &self,
        name: &str,
    ) -> Option<(crate::IntegerType, u128, EnumVariantForm)> {
        if !self.allows_numeric_discriminant_cast() {
            return None;
        }
        let representation = self.representation.discriminant_type();
        // Replay the declaration's evaluation width. Semantic analysis checks the target.
        let bits = representation.bits(64)?;
        let zero = if representation.is_signed() { 1u128 << (bits - 1) } else { 0 };
        let maximum = u128::MAX >> (128 - bits);
        let mut parser = self.variant_parser();
        let mut previous = None;
        while parser
            .peek()
            .ok()?
            .is_some_and(|token| token.kind != TokenKind::CloseBrace)
        {
            if let Some(variant) = parser
                .enum_variant(
                    representation,
                    zero,
                    maximum,
                    previous,
                    Some(EnumPayloadLayout::Fieldless),
                    None,
                )
                .ok()?
            {
                if variant.name.text == name {
                    return Some((
                        representation,
                        variant.value.wrapping_sub(zero),
                        variant.form,
                    ));
                }
                previous = Some(variant.value);
            }
            if parser.take_text(",").ok()?.is_none() {
                break;
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignCFunction<'source> {
    pub name: &'source str,
    pub name_span: Span,
    pub return_type: TypeRef<'source>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Item<'source, const MAX_PARAMETERS: usize> {
    UseAlias(UseAlias<'source>),
    TypeAlias(TypeAlias<'source>),
    Struct(StructDeclaration<'source>),
    Enum(EnumDeclaration<'source>),
    Function(Function<'source, MAX_PARAMETERS>),
    ForeignCFunction(ForeignCFunction<'source>),
    Const(ConstItem<'source>),
    Static(ConstItem<'source>),
    Trait(TraitDeclaration<'source>),
    TraitImplementation(TraitImplementation<'source>),
    InherentRecordImpl(InherentRecordImpl<'source>),
}

impl<'source, const MAX_PARAMETERS: usize> Item<'source, MAX_PARAMETERS> {
    fn public_value_name(&self) -> Option<&'source str> {
        match self {
            Self::Function(function) if function.public => Some(function.name),
            Self::Const(item) | Self::Static(item) if item.public => Some(item.name),
            Self::Struct(declaration)
                if declaration.public
                    && declaration.has_value_constructor
                    && declaration
                        .fields()
                        .iter()
                        .flatten()
                        .all(|field| field.public) =>
            {
                Some(declaration.name)
            }
            _ => None,
        }
    }

    fn public_type_name(&self) -> Option<&'source str> {
        match self {
            Self::TypeAlias(alias) if alias.public => Some(alias.name),
            Self::Struct(declaration) if declaration.public => Some(declaration.name),
            Self::Enum(declaration) if declaration.public => Some(declaration.name),
            Self::Trait(declaration) if declaration.public => Some(declaration.name),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TypeBinding<'source> {
    Declaration(usize),
    Primitive(&'source str),
    SizedMarker,
    ExternalUnitEnum(usize),
    ExternalRecord(usize),
    #[cfg(test)]
    ExternalArrayAlias(usize),
    EnumVariant {
        declaration: usize,
        source_import: usize,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ImportTargets<'source> {
    pub(crate) external_constant: Option<u8>,
    pub(crate) value: Option<&'source str>,
    pub(crate) type_binding: Option<TypeBinding<'source>>,
    pub(crate) builtins: crate::expression::BuiltinNames,
    pub(crate) public_value: bool,
    pub(crate) public_type: bool,
    pub(crate) public_macro: bool,
}

pub(crate) const MAX_HOSTED_IMPORTS: usize = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedImports<'source> {
    aliases: [Option<UseAlias<'source>>; MAX_HOSTED_IMPORTS],
    targets: [ImportTargets<'source>; MAX_HOSTED_IMPORTS],
    count: usize,
}

pub(crate) enum ModuleMember<'module, 'source, const MAX_PARAMETERS: usize> {
    Item(&'module Item<'source, MAX_PARAMETERS>),
    Import(&'module UseAlias<'source>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Module<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize> {
    items: [Option<Item<'source, MAX_PARAMETERS>>; MAX_ITEMS],
    import_targets: [ImportTargets<'source>; MAX_ITEMS],
    hosted_imports: Option<HostedImports<'source>>,
    pub(crate) external_unit_enum: Option<ExternalUnitEnum<'source>>,
    pub(crate) additional_external_enums: &'source [ExternalUnitEnum<'source>],
    pub(crate) external_records: &'source [ExternalRecord<'source>],
    #[cfg(test)]
    external_array_aliases: &'source [crate::semantics::ArrayDescriptor<'source>],
    pub(crate) external_constants: &'source [ExternalUsizeConstant<'source>],
    pub(crate) relative_core_layout_import: Option<Span>,
    pub(crate) relative_core_primitive_import: Option<Span>,
    item_count: usize,
}

impl<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    Module<'source, MAX_ITEMS, MAX_PARAMETERS>
{
    pub(crate) fn empty() -> Self {
        Self {
            items: [None; MAX_ITEMS],
            import_targets: [ImportTargets::default(); MAX_ITEMS],
            hosted_imports: None,
            external_unit_enum: None,
            additional_external_enums: &[],
            external_records: &[],
            #[cfg(test)]
            external_array_aliases: &[],
            external_constants: &[],
            relative_core_layout_import: None,
            relative_core_primitive_import: None,
            item_count: 0,
        }
    }

    pub fn items(&self) -> &[Option<Item<'source, MAX_PARAMETERS>>] {
        &self.items[..self.item_count]
    }

    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    pub(crate) fn declares_value(&self, name: &str) -> bool {
        self.value_item(name).is_some()
    }

    pub(crate) fn value_item(&self, name: &str) -> Option<&Item<'source, MAX_PARAMETERS>> {
        if name == "_" {
            return None;
        }
        self.items().iter().flatten().find(|item| match item {
            Item::Function(function) => function.name == name,
            Item::ForeignCFunction(function) => function.name == name,
            Item::Const(constant) | Item::Static(constant) => constant.name == name,
            _ => false,
        })
    }

    pub(crate) fn binding_conflicts_with_value(&self, name: &str) -> bool {
        if self.imported_enum_variant(name).is_some() || self.imported_constant(name).is_some() {
            return true;
        }
        let Some(name) = self.value_name(name) else {
            return false;
        };
        matches!(self.value_item(name), Some(Item::Const(_) | Item::Static(_)))
            || self.type_item(name).is_some_and(|(_, item)| {
                matches!(item, Item::Struct(declaration) if declaration.has_value_constructor)
            })
    }

    pub(crate) fn enable_hosted_import_storage(&mut self) {
        debug_assert_eq!(self.item_count, 0);
        self.hosted_imports = Some(HostedImports {
            aliases: [None; MAX_HOSTED_IMPORTS],
            targets: [ImportTargets::default(); MAX_HOSTED_IMPORTS],
            count: 0,
        });
    }

    fn member_indices(
        &self,
    ) -> core::iter::Chain<core::ops::Range<usize>, core::ops::Range<usize>> {
        // Hosted import indices occupy a disjoint range after the declaration table.
        let hosted_count = self
            .hosted_imports
            .as_ref()
            .map_or(0, |imports| imports.count);
        (0..self.item_count).chain(MAX_ITEMS..MAX_ITEMS + hosted_count)
    }

    fn import_alias(&self, index: usize) -> Option<&UseAlias<'source>> {
        if let Some(hosted) = index.checked_sub(MAX_ITEMS) {
            return self.hosted_imports.as_ref()?.aliases.get(hosted)?.as_ref();
        }
        match self.items[index].as_ref()? {
            Item::UseAlias(alias) => Some(alias),
            _ => None,
        }
    }

    pub(crate) fn members(
        &self,
    ) -> impl Iterator<Item = (usize, ModuleMember<'_, 'source, MAX_PARAMETERS>)> {
        self.member_indices().filter_map(|index| {
            if let Some(alias) = self.import_alias(index) {
                Some((index, ModuleMember::Import(alias)))
            } else {
                self.items
                    .get(index)?
                    .as_ref()
                    .map(|item| (index, ModuleMember::Item(item)))
            }
        })
    }

    pub(crate) fn import_targets(&self, index: usize) -> ImportTargets<'source> {
        match index.checked_sub(MAX_ITEMS) {
            Some(hosted) => self.hosted_imports.as_ref().unwrap().targets[hosted],
            None => self.import_targets[index],
        }
    }

    fn set_import_targets(&mut self, index: usize, targets: ImportTargets<'source>) {
        match index.checked_sub(MAX_ITEMS) {
            Some(hosted) => self.hosted_imports.as_mut().unwrap().targets[hosted] = targets,
            None => self.import_targets[index] = targets,
        }
    }

    fn import_capacity_error(&self) -> Option<ParseErrorKind> {
        match &self.hosted_imports {
            Some(imports) if imports.count == MAX_HOSTED_IMPORTS => {
                Some(ParseErrorKind::TooManyImports)
            }
            None if self.item_count == MAX_ITEMS => Some(ParseErrorKind::TooManyItems),
            _ => None,
        }
    }

    fn push_import(&mut self, alias: UseAlias<'source>) {
        if let Some(imports) = &mut self.hosted_imports {
            imports.aliases[imports.count] = Some(alias);
            imports.count += 1;
        } else {
            self.items[self.item_count] = Some(Item::UseAlias(alias));
            self.item_count += 1;
        }
    }

    fn imported_target<T>(
        &self,
        name: &str,
        target: impl Fn(ImportTargets<'source>) -> Option<T>,
    ) -> Option<T> {
        self.members().find_map(|(index, member)| match member {
            ModuleMember::Import(alias) if alias.binds_name() && alias.name == name => {
                target(self.import_targets(index))
            }
            _ => None,
        })
    }

    pub(crate) fn imported_constant(&self, name: &str) -> Option<crate::Constant<'source>> {
        let name = local_value_path(name)?;
        self.members().find_map(|(index, member)| {
            let ModuleMember::Import(alias) = member else { return None };
            if !alias.binds_name() || alias.name != name {
                return None;
            }
            let declaration = self.import_targets(index).external_constant?;
            let descriptor = self.external_constants.get(usize::from(declaration))?;
            Some(crate::Constant {
                name: alias.name,
                ty: "usize",
                value: descriptor.resolve_value(self.external_constants).ok()?,
                span: alias.name_span,
            })
        })
    }

    fn declared_type_index(&self, name: &str) -> Option<usize> {
        self.items().iter().position(|item| match item {
            Some(Item::TypeAlias(alias)) => alias.name == name,
            Some(Item::Struct(declaration)) => declaration.name == name,
            Some(Item::Enum(declaration)) => declaration.name == name,
            Some(Item::Trait(declaration)) => declaration.name == name,
            _ => false,
        })
    }

    pub(crate) fn type_item(&self, name: &str) -> Option<(usize, &Item<'source, MAX_PARAMETERS>)> {
        let index = self.declared_type_index(name).or_else(|| {
            self.imported_target(name, |targets| match targets.type_binding {
                Some(TypeBinding::Declaration(index)) => Some(index),
                _ => None,
            })
        })?;
        Some((index, self.items[index].as_ref()?))
    }

    pub(crate) fn resolves_prelude_option(&self) -> bool {
        self.declared_type_index("Option").is_none()
            && self.imported_target("Option", |targets| targets.type_binding).is_none()
    }

    pub(crate) fn external_unit_enum_variants(&self, name: &str) -> Option<u16> {
        self.external_unit_enum_declaration(name)?.declaration.native_byte_unit_variants()
    }

    pub(crate) fn external_unit_enum_declaration<'name>(
        &'name self,
        name: &'name str,
    ) -> Option<&'name ExternalUnitEnum<'source>> {
        let application = record_lifetime_application(name);
        let binding = match application {
            None => name,
            Some((base, 1, true)) => base,
            Some(_) => return None,
        };
        let TypeBinding::ExternalUnitEnum(index) = self.external_type_binding(binding)? else {
            return None;
        };
        let declaration = self.external_enums().nth(index)?;
        (declaration.has_lifetime == application.is_some()).then_some(declaration)
    }

    fn external_type_binding<'name>(
        &'name self,
        mut name: &'name str,
    ) -> Option<TypeBinding<'source>> {
        for _ in 0..=self.item_count {
            let (identifier, _) = flat_type_name(ungrouped_type(name))?;
            match self.type_item(identifier) {
                Some((_, Item::TypeAlias(alias))) => name = alias.target.text,
                Some(_) => return None,
                None => return self.imported_target(identifier, |targets| targets.type_binding),
            }
        }
        None
    }

    fn external_enums(&self) -> impl Iterator<Item = &ExternalUnitEnum<'source>> {
        self.external_unit_enum.iter().chain(self.additional_external_enums)
    }

    pub(crate) fn trait_object_alias_target(&self, mut name: &'source str) -> Option<&'source str> {
        let mut remaining_aliases = self.item_count;
        let mut outer_pointer = None;
        loop {
            name = ungrouped_type(name);
            if trait_object_type(name).is_some() {
                return Some(outer_pointer.unwrap_or(name));
            }
            if let Some(child) = trait_object_pointer_child(name) {
                outer_pointer.get_or_insert(name);
                name = child;
                continue;
            }
            remaining_aliases = remaining_aliases.checked_sub(1)?;
            let (identifier, _) = flat_type_name(name)?;
            let (_, Item::TypeAlias(alias)) = self.type_item(identifier)? else {
                return None;
            };
            name = alias.target.text;
        }
    }

    pub(crate) fn imported_enum_variant(
        &self,
        path: &str,
    ) -> Option<(&EnumDeclaration<'source>, &'source str)> {
        let (name, _) = flat_type_name(path)?;
        let TypeBinding::EnumVariant {
            declaration,
            source_import,
        } = self.imported_target(name, |targets| targets.type_binding)?
        else {
            return None;
        };
        let Some(Item::Enum(declaration)) = &self.items[declaration] else {
            return None;
        };
        let alias = self.import_alias(source_import)?;
        Some((declaration, alias.target))
    }

    pub(crate) fn imported_primitive(&self, name: &str) -> Option<&'source str> {
        self.imported_target(name, |targets| match targets.type_binding {
            Some(TypeBinding::Primitive(primitive)) => Some(primitive),
            _ => None,
        })
    }

    pub(crate) fn imported_external_type(&self, name: &str) -> bool {
        matches!(
            self.imported_target(name, |targets| targets.type_binding),
            Some(TypeBinding::ExternalUnitEnum(_) | TypeBinding::ExternalRecord(_))
        )
    }

    fn imported_sized_marker(&self, name: &str) -> bool {
        self.imported_target(name, |targets| {
            (targets.type_binding == Some(TypeBinding::SizedMarker)).then_some(())
        })
        .is_some()
    }

    fn imported_builtin_names(&self, name: &str) -> crate::expression::BuiltinNames {
        crate::expression::BuiltinNames {
            function: self.imported_target(name, |targets| targets.builtins.function),
            macro_binding: self.imported_target(name, |targets| targets.builtins.macro_binding),
        }
    }

    pub(crate) fn builtin_names(&self, path: &str) -> crate::expression::BuiltinNames {
        let Some((name, qualified)) = flat_type_name(path) else {
            return crate::expression::BuiltinNames::default();
        };
        let mut names = self.imported_builtin_names(name);
        if !qualified && names.function.is_none() && !self.shadows_prelude_value(name) {
            names.function = crate::expression::LayoutFunction::from_name(name);
        }
        names
    }

    fn shadows_prelude_value(&self, name: &str) -> bool {
        self.declares_value(name)
            || self.imported_target(name, |targets| targets.value).is_some()
            || self.imported_enum_variant(name).is_some()
            || self.type_item(name).is_some_and(|(_, item)| {
                matches!(item, Item::Struct(declaration) if declaration.has_value_constructor)
            })
    }

    pub(crate) fn relative_assertion_core_import(&self) -> Option<Span> {
        self.members().find_map(|(_, member)| match member {
            ModuleMember::Import(UseAlias {
                external: Some(ExternalUse::Assertion { relative_root }),
                ..
            }) => *relative_root,
            _ => None,
        })
    }

    pub(crate) fn resolves_external_core(&self) -> bool {
        self.type_item("core").is_none()
            && self.imported_primitive("core").is_none()
            && !self.imported_sized_marker("core")
            && self.imported_enum_variant("core").is_none()
            && !self.imported_external_type("core")
    }

    fn resolve_enum_payloads(&mut self) -> Result<(), ParseError> {
        loop {
            let mut progressed = false;
            let mut pending_span = None;
            for index in 0..self.item_count {
                if let Some(Item::Enum(mut declaration)) = self.items[index]
                    && let Some(pending) = declaration.pending_payload
                {
                    match declaration.resolve_payload_layout(self, pending)? {
                        EnumPayloadResolution::Complete(layout) => {
                            declaration.hosted_data_layout = Some(layout);
                            declaration.pending_payload = None;
                            self.items[index] = Some(Item::Enum(declaration));
                            progressed = true;
                        }
                        EnumPayloadResolution::Pending(span) => {
                            pending_span.get_or_insert(span);
                        }
                    }
                }
            }
            let Some(span) = pending_span else {
                return Ok(());
            };
            // Each pass either completes an enum or finds a cycle among the remaining fields.
            if !progressed {
                return Err(ParseError {
                    kind: ParseErrorKind::CyclicEnumPayloadLayout,
                    span,
                });
            }
        }
    }

    fn validate_signature_type_placeholders(
        annotations: impl Iterator<Item = TypeRef<'source>>,
    ) -> Result<(), ParseError> {
        for annotation in annotations {
            let placeholder = annotation.type_placeholder_span().map_err(|error| {
                let error = LexError {
                    kind: error.kind,
                    span: Span {
                        start: annotation.span.start + error.span.start,
                        end: annotation.span.start + error.span.end,
                    },
                };
                ParseError {
                    kind: ParseErrorKind::Lexical(error),
                    span: error.span,
                }
            })?;
            if let Some(span) = placeholder {
                return Err(ParseError {
                    kind: ParseErrorKind::FunctionSignatureTypePlaceholder,
                    span,
                });
            }
        }
        Ok(())
    }

    fn validate_function_signature_annotations(&self) -> Result<(), ParseError> {
        for item in self.items().iter().flatten() {
            match item {
                Item::Function(function) => {
                    let parameter_types = function
                        .parameters()
                        .iter()
                        .flatten()
                        .map(|parameter| parameter.ty);
                    Self::validate_signature_type_placeholders(
                        parameter_types.chain(function.return_type),
                    )?;
                }
                Item::Trait(declaration) => {
                    for method in declaration.methods().iter().flatten() {
                        Self::validate_signature_type_placeholders(method.non_receiver_types())?;
                    }
                }
                Item::TraitImplementation(implementation) => {
                    for method in implementation.methods().iter().flatten() {
                        Self::validate_signature_type_placeholders(method.non_receiver_types())?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn install_external_array_aliases_for_test(
        &mut self,
        arrays: &'source [crate::semantics::ArrayDescriptor<'source>],
        target: crate::TargetLayout,
    ) -> Result<(), crate::semantics::DescriptorError> {
        let validated = crate::semantics::ArrayDescriptors::validate(
            arrays,
            self.external_enums().map(|item| (item.crate_name, item.declaration.name)),
            self.external_records,
            target,
        )?;
        self.external_array_aliases = validated.as_slice();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn external_array_aliases_for_test(
        &self,
    ) -> &'source [crate::semantics::ArrayDescriptor<'source>] {
        self.external_array_aliases
    }

    #[cfg(test)]
    pub(crate) fn bound_array_alias_for_test(
        &self,
        name: &str,
    ) -> Option<crate::semantics::ArrayDescriptor<'source>> {
        let TypeBinding::ExternalArrayAlias(index) =
            self.imported_target(name, |targets| targets.type_binding)?
        else {
            return None;
        };
        self.external_array_aliases.get(index).copied()
    }

    fn validate_relative_external_root(&self, external: Option<ExternalUse>) -> Result<(), ParseError> {
        let relative_external_root = match external {
            Some(ExternalUse::UnitEnum { declaration, relative_root: Some(span) }) => {
                self.external_enums().nth(declaration).map(|item| (item.crate_name, span))
            }
            Some(ExternalUse::Record { declaration, relative_root: Some(span) }) => {
                self.external_records.get(declaration).map(|item| (item.crate_name, span))
            }
            #[cfg(test)]
            Some(ExternalUse::ArrayAlias { declaration, relative_root: Some(span) }) => {
                self.external_array_aliases.get(declaration).map(|item| (item.key().0, span))
            }
            Some(ExternalUse::Constant { declaration, relative_root: Some(span) }) => {
                self.external_constants.get(usize::from(declaration)).map(|item| (item.crate_name, span))
            }
            _ => None,
        };
        if let Some((root, span)) = relative_external_root
            && (self.declared_type_index(root).is_some()
                || self.imported_target(root, |targets| targets.type_binding).is_some())
        {
            return Err(ParseError { kind: ParseErrorKind::UnsupportedUsePath, span });
        }
        Ok(())
    }

    fn validate_imports(&self) -> Result<(), ParseError> {
        for (index, member) in self.members() {
            let ModuleMember::Import(alias) = member else {
                continue;
            };
            if let Some(owner) = alias.enum_owner
                && !matches!(self.type_item(owner.text), Some((_, Item::Enum(_))))
            {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedUsePath,
                    span: owner.span,
                });
            }
            self.validate_relative_external_root(alias.external)?;
            if !alias.public {
                continue;
            }
            let targets = self.import_targets(index);
            if !targets.public_value && !targets.public_type && !targets.public_macro {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedPublicUseTarget,
                    span: alias.target_span,
                });
            }
        }
        Ok(())
    }

    fn validate_signature_alias_cycles(
        &self,
        annotations: impl Iterator<Item = TypeRef<'source>>,
    ) -> Result<(), ParseError> {
        for annotation in annotations {
            let annotation = annotation.ungrouped();
            if self.is_cyclic_local_signature_alias(annotation) {
                return Err(ParseError {
                    kind: ParseErrorKind::CyclicLocalSignatureTypeAlias,
                    span: annotation.span,
                });
            }
        }
        Ok(())
    }

    fn validate_signature_aliases(&self) -> Result<(), ParseError> {
        for item in self.items().iter().flatten() {
            match item {
                Item::Function(function) if !function.is_generic() => {
                    let parameter_types = function
                        .parameters()
                        .iter()
                        .flatten()
                        .map(|parameter| parameter.ty);
                    self.validate_signature_alias_cycles(
                        parameter_types.chain(function.return_type),
                    )?;
                }
                Item::Trait(declaration) if declaration.generic_parameter_count() == 0 => {
                    for method in declaration.methods().iter().flatten() {
                        if method.generic_parameters().is_empty() {
                            self.validate_signature_alias_cycles(method.non_receiver_types())?;
                        }
                    }
                }
                Item::TraitImplementation(implementation)
                    if implementation.generic_parameter_count() == 0 =>
                {
                    for method in implementation.methods().iter().flatten() {
                        if method.generic_parameters().is_empty() {
                            self.validate_signature_alias_cycles(method.non_receiver_types())?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn is_cyclic_local_signature_alias(&self, mut annotation: TypeRef<'source>) -> bool {
        // A chain that stays inside the declared aliases past the item count has repeated one.
        for _ in 0..=self.item_count() {
            let Some((name, false)) = flat_type_name(annotation.text) else {
                return false;
            };
            let Some(index) = self.declared_type_index(name) else {
                return false;
            };
            let Some(Item::TypeAlias(alias)) = self.items[index].as_ref() else {
                return false;
            };
            annotation = alias.target.ungrouped();
        }
        true
    }

    fn resolve_import_targets(&mut self) {
        // Each pass can resolve at least one more link in a forward import chain.
        for _ in self.member_indices() {
            let mut changed = false;
            for index in self.member_indices() {
                let Some(alias) = self.import_alias(index).copied() else {
                    continue;
                };
                let previous = self.import_targets(index);
                if let Some(external) = alias.external {
                    let current = match external {
                        ExternalUse::Layout(layout) => ImportTargets {
                            builtins: layout,
                            public_value: alias.public && layout.function.is_some(),
                            public_macro: alias.public && layout.macro_binding.is_some(),
                            ..ImportTargets::default()
                        },
                        ExternalUse::Primitive => ImportTargets {
                            type_binding: Some(TypeBinding::Primitive(alias.target)),
                            public_type: alias.public,
                            ..ImportTargets::default()
                        },
                        ExternalUse::Assertion { .. } => ImportTargets {
                            builtins: crate::expression::BuiltinNames {
                                macro_binding: Some(crate::expression::BuiltinMacro::Assert),
                                ..crate::expression::BuiltinNames::default()
                            },
                            public_macro: alias.public,
                            ..ImportTargets::default()
                        },
                        ExternalUse::UnitEnum { declaration, .. } => ImportTargets {
                            type_binding: Some(TypeBinding::ExternalUnitEnum(declaration)),
                            public_type: alias.public,
                            ..ImportTargets::default()
                        },
                        ExternalUse::Record { declaration, .. } => ImportTargets {
                            type_binding: Some(TypeBinding::ExternalRecord(declaration)),
                            public_type: alias.public,
                            ..ImportTargets::default()
                        },
                        #[cfg(test)]
                        ExternalUse::ArrayAlias { declaration, .. } => ImportTargets {
                            type_binding: Some(TypeBinding::ExternalArrayAlias(declaration)),
                            public_type: alias.public,
                            ..ImportTargets::default()
                        },
                        ExternalUse::Constant { declaration, .. } => ImportTargets {
                            external_constant: Some(declaration),
                            public_value: alias.public,
                            ..ImportTargets::default()
                        },
                        ExternalUse::SizedMarker { .. } => ImportTargets {
                            type_binding: Some(TypeBinding::SizedMarker),
                            public_type: alias.public,
                            ..ImportTargets::default()
                        },
                    };
                    changed |= current != previous;
                    self.set_import_targets(index, current);
                    continue;
                }
                if let Some(owner) = alias.enum_owner {
                    if previous.type_binding.is_none()
                        && let Some((declaration, Item::Enum(enumeration))) =
                            self.type_item(owner.text)
                        && enumeration
                            .variant_discriminant(alias.target)
                            .is_some_and(|(_, _, form)| form == EnumVariantForm::Unit)
                    {
                        let public = alias.public && enumeration.public;
                        self.set_import_targets(
                            index,
                            ImportTargets {
                                type_binding: Some(TypeBinding::EnumVariant {
                                    declaration,
                                    source_import: index,
                                }),
                                public_type: public,
                                public_value: public,
                                ..ImportTargets::default()
                            },
                        );
                        changed = true;
                    }
                    continue;
                }
                let direct_type = self.declared_type_index(alias.target);
                let constructor = direct_type.and_then(|index| match &self.items[index] {
                    Some(Item::Struct(declaration)) if declaration.has_value_constructor => {
                        Some(declaration.name)
                    }
                    _ => None,
                });
                let imported_builtins = self.imported_builtin_names(alias.target);
                let mut current = ImportTargets {
                    external_constant: if !self.declares_value(alias.target) && constructor.is_none() {
                        self.imported_target(alias.target, |targets| targets.external_constant)
                    } else {
                        None
                    },
                    // Constructor names participate in import binding and duplicate checks.
                    // The scalar evaluator still only looks up functions, constants, and statics.
                    value: previous.value.or_else(|| {
                        self.declares_value(alias.target)
                            .then_some(alias.target)
                            .or(constructor)
                            .or_else(|| self.imported_target(alias.target, |targets| targets.value))
                    }),
                    type_binding: previous
                        .type_binding
                        .or(direct_type.map(TypeBinding::Declaration))
                        .or_else(|| {
                            self.imported_target(alias.target, |targets| targets.type_binding)
                        }),
                    builtins: crate::expression::BuiltinNames {
                        function: previous.builtins.function.or(imported_builtins.function),
                        macro_binding: previous
                            .builtins
                            .macro_binding
                            .or(imported_builtins.macro_binding),
                    },
                    ..ImportTargets::default()
                };
                if alias.public {
                    current.public_value = current.value.is_some_and(|resolved| {
                        (resolved == alias.target
                            && self
                                .items()
                                .iter()
                                .flatten()
                                .any(|item| item.public_value_name() == Some(resolved)))
                            || self.imported_target(alias.target, |targets| {
                                targets.value.filter(|_| targets.public_value)
                            }) == Some(resolved)
                    }) || self
                        .imported_target(alias.target, |targets| {
                            targets.builtins.function.filter(|_| targets.public_value)
                        })
                        .is_some()
                        || current.external_constant.is_some()
                            && self.imported_target(alias.target, |targets| {
                                targets.external_constant.filter(|_| targets.public_value)
                            }).is_some();
                    current.public_macro = self
                        .imported_target(alias.target, |targets| targets.public_macro.then_some(()))
                        .is_some();
                    current.public_type = current.type_binding.is_some_and(|resolved| {
                        matches!(resolved, TypeBinding::Declaration(index)
                            if direct_type == Some(index)
                                && self.items[index]
                                    .as_ref()
                                    .and_then(Item::public_type_name)
                                    .is_some())
                            || self.imported_target(alias.target, |targets| {
                                targets.type_binding.filter(|_| targets.public_type)
                            }) == Some(resolved)
                    });
                    if matches!(current.type_binding, Some(TypeBinding::EnumVariant { .. })) {
                        current.public_value = current.public_type;
                    }
                }
                changed |= current != previous;
                self.set_import_targets(index, current);
            }
            if !changed {
                break;
            }
        }
    }

    pub(crate) fn value_name<'name>(&'name self, name: &'name str) -> Option<&'name str> {
        let mut name = local_value_path(name)?;
        if self.declares_value(name) || self.imported_constant(name).is_some() {
            return Some(name);
        }
        if let Some(target) = self.imported_target(name, |targets| targets.value) {
            return Some(target);
        }
        if self.imported_enum_variant(name).is_some() {
            return None;
        }
        if !self.imported_builtin_names(name).is_empty() {
            return Some(name);
        }
        // Retain the unresolved path for missing-target and cycle diagnostics.
        for _ in self.member_indices().chain(core::iter::once(0)) {
            let Some(target) = self.members().find_map(|(_, member)| match member {
                ModuleMember::Import(alias)
                    if alias.enum_owner.is_none() && alias.binds_name() && alias.name == name =>
                {
                    Some(alias.target)
                }
                _ => None,
            }) else {
                return Some(name);
            };
            // The duplicate-name check diagnoses a declaration colliding with its alias.
            if self.declares_value(name) {
                return Some(name);
            }
            name = target;
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseErrorKind {
    Lexical(LexError),
    ExpectedItem,
    ExpectedFunctionName,
    ExpectedTraitName,
    ExpectedStructName,
    ExpectedEnumName,
    ExpectedStructBody,
    ExpectedStructFieldColon,
    ExpectedStructFieldSeparator,
    ExpectedEnumVariantFieldSeparator,
    ExpectedNestedFieldTypeArgumentSeparator,
    ExpectedNestedParameterTypeArgumentSeparator,
    ExpectedNestedReferenceAliasTypeArgumentSeparator,
    ExpectedNestedTupleAliasTypeArgumentSeparator,
    ExpectedNestedReturnTypeArgumentSeparator,
    ExpectedNestedMethodReturnTypeArgumentSeparator,
    ExpectedStructRepresentation,
    InvalidRepresentationAlignment,
    ConflictingPackedRepresentation,
    ConflictingPackedAndAlignedRepresentation,
    ConflictingTransparentRepresentation,
    RepresentationRequiresStruct,
    DuplicateStructField,
    UnsupportedInherentRecordImpl,
    UnsupportedInherentRecordOwner,
    UnsupportedInherentRecordField,
    TooManyInherentConstants,
    DuplicateInherentConstant,
    TooManyStructFields,
    ExpectedEnumBody,
    EnumRepresentationRequiresEnum,
    ConflictingEnumRepresentation,
    ConflictingDefaultRepresentation,
    EmptyRepresentedEnum,
    TransparentEnumRequiresOneVariant,
    TooManyTransparentEnumFields,
    ExpectedEnumVariantName,
    ExpectedEnumVariantSeparator,
    UnsupportedEnumPayload,
    UnsupportedNativeEnumPayload,
    UnsupportedExternalConstantDeclaration,
    ExternalConstantTargetMismatch,
    DuplicateExternalConstantInput,
    UnresolvedExternalConstantDependency,
    CyclicExternalConstantDependency,
    TooManyExternalConstantInputs,
    UnsupportedExternalEnumDeclaration,
    ExternalEnumTargetMismatch,
    UnsupportedExternalRecordDeclaration,
    ExternalRecordTargetMismatch,
    DuplicateExternalTypeInput,
    TooManyExternalEnumInputs,
    TooManyExternalRecordInputs,
    CyclicEnumPayloadLayout,
    EnumPayloadLayoutOverflow,
    ExplicitEnumDiscriminantRequiresIntegerRepresentation,
    InvalidEnumDiscriminant,
    InvalidEnumDiscriminantExpression,
    UnsupportedCEnumDiscriminant,
    DuplicateEnumVariant,
    DuplicateEnumDiscriminant,
    EnumDiscriminantOverflow,
    TooManyEnumVariants,
    UnsupportedStructDeclaration,
    UnsupportedEnumDeclaration,
    UnsupportedUsePath,
    UnsupportedExternCrate,
    UnsupportedFunctionGenericParameter,
    ExpectedFunctionGenericParameterSeparator,
    FunctionSignatureTypePlaceholder,
    UnsupportedConstGenericParameterType,
    DuplicateFunctionGenericParameter,
    DuplicateFunctionParameterBinding,
    TooManyFunctionGenericParameters,
    UnsupportedPublicUseTarget,
    UnsupportedScalarTypeAlias,
    UnsupportedGenericTypeAlias,
    ExpectedTypeAliasEquals,
    ExpectedTypeAliasTarget,
    ExpectedTupleAliasClose,
    ExpectedTupleAliasSeparator,
    ExpectedNestedTraitArgumentSeparator,
    CyclicLocalSignatureTypeAlias,
    ExpectedUseSeparator,
    UnsupportedVisibilityScope,
    ExpectedVisibilityDelimiter,
    UnsupportedAttribute,
    InvalidDeriveAttribute,
    DeriveRequiresDataDeclaration,
    DeriveCloneRequiresFieldlessEnum,
    DuplicateCloneImplementation,
    UnsupportedDeriveExpansion,
    InvalidConfigurationPredicate,
    ExpectedConfigurationPredicateSeparator,
    ExpectedFeatureString,
    UnsupportedConfigurationPredicate,
    ConfigurationTargetRequired,
    InvalidConditionalAttribute,
    InvalidInlineMode,
    ExpectedInlineAttributeClose,
    InlineRequiresFunction,
    InlineOnNakedFunction,
    InvalidColdHint,
    ColdRequiresFunction,
    ExpectedInlineModeClose,
    OptimizationHintRequiresMethodBody,
    InvalidExportName,
    ExportNameRequiresFunction,
    ConflictingExportName,
    UnsupportedAbi,
    UnsupportedForeignCDeclaration,
    ExpectedAttributeDelimiter,
    UnexpectedCrateFlagValue,
    ExpectedIdentifier,
    ExpectedAssignmentTarget,
    ExpectedParameterSeparator,
    ExpectedFunctionParameterListOpen,
    ExpectedFunctionParameterListClose,
    ExpectedType,
    ExpectedEquals,
    ExpectedInitializer,
    ExpectedLocalInitializer,
    ExpectedSemicolon,
    ExpectedColon,
    ExpectedBody,
    ExpectedFunctionBody,
    ExpectedFunctionReturnType,
    UnsupportedTraitBody,
    ExpectedFor,
    ExpectedImplGenericParameterSeparator,
    TypeParameterUsedAsTrait,
    UnsupportedTraitImplementationBody,
    UnsupportedRelaxedTraitBound,
    UnsupportedTraitPath,
    UnsupportedHigherRankedWherePredicate,
    UnsupportedAssociatedTypeBound,
    InvalidLoopLabel,
    UnknownLoopLabel,
    UnexpectedClosingDelimiter,
    UnterminatedDelimiter,
    NestingLimitExceeded,
    TooManyItems,
    TooManyImports,
    TooManyDeclarations,
    TooManyParameters,
    TooManyWherePredicates,
    TooManySupertraits,
    TooManyAssociatedTypes,
    TooManyTraitMethods,
    DuplicateTraitMethod,
    TooManyAssociatedConstants,
    DuplicateTraitValue,
    DuplicateMethodGenericParameter,
    InvalidMethodLifetimeParameter,
    MethodLifetimeParameterAfterType,
    UnknownMethodLifetime,
    MethodResultLifetimeRequired,
    UnsupportedTraitDefaultBody,
    MutableMethodBindingRequiresBody,
    GroupedMethodBindingRequiresBody,
    MutableWildcardMethodParameter,
    MethodLocalMustBeReturned,
    DuplicateMethodParameterBinding,
    TooManyGenericArguments,
    TooManyLocals,
    TooManyLoopAssignments,
    TooManyLoopOperations,
    TooManyConditionalLoopActions,
    TooManyConditionalLoopElseArms,
    TooManyNestedLoopActions,
    TooManyNestedLoopBlocks,
    TooManyNestedLoopConditionalBlocks,
    TooManyNestedLoopConditionalBreaks,
    TooManyNestedLoopConditionalContinues,
    TooManyNestedLoopConditionalReturns,
    TooManyNestedLoopUnconditionalControls,
    TooManyExpressionStatements,
    TooManyReturns,
    TooManyConditionalReturnBranches,
    TooManyConditionalAssignments,
    TooManyConditionalAssignmentBranches,
    TooManyConditionalBranchActions,
    ExpectedTailExpression,
}

impl ParseErrorKind {
    pub(crate) const fn aggregate_declaration_message(self) -> Option<&'static str> {
        match self {
            Self::ExpectedStructName => Some("expected a name after `struct`"),
            Self::ExpectedEnumName => Some("expected a name after `enum`"),
            Self::ExpectedStructBody => Some("expected `{`, `(`, or `;` after the struct name"),
            Self::ExpectedImplGenericParameterSeparator => {
                Some("expected a comma or `>` after the impl generic parameter")
            }
            Self::ExpectedEnumBody => Some("expected `{` after the enum name"),
            Self::ExpectedTupleAliasClose => Some("expected `)` to close the tuple type alias"),
            Self::ExpectedTupleAliasSeparator => Some("expected `,` after the tuple type element"),
            Self::ExpectedNestedTraitArgumentSeparator => {
                Some("expected `,` after the nested trait argument")
            }
            Self::ExpectedNestedFieldTypeArgumentSeparator => {
                Some("expected `,` after the nested field type argument")
            }
            Self::ExpectedNestedParameterTypeArgumentSeparator => {
                Some("expected `,` after the nested parameter type argument")
            }
            Self::ExpectedNestedReferenceAliasTypeArgumentSeparator => {
                Some("expected `,` after the nested reference alias type argument")
            }
            Self::ExpectedNestedTupleAliasTypeArgumentSeparator => {
                Some("expected `,` after the nested tuple alias type argument")
            }
            Self::ExpectedNestedReturnTypeArgumentSeparator => {
                Some("expected `,` after the nested return type argument")
            }
            Self::ExpectedNestedMethodReturnTypeArgumentSeparator => {
                Some("expected `,` after the nested method return type argument")
            }
            Self::ExpectedLocalInitializer => {
                Some("expected an initializer after `=` in the local binding")
            }
            Self::CyclicLocalSignatureTypeAlias => {
                Some("cyclic local type alias in function signature")
            }
            Self::UnsupportedStructDeclaration => Some(
                "the experimental MRML compiler supports non-generic struct declarations with ordinary type names",
            ),
            Self::UnsupportedEnumDeclaration => Some(
                "the experimental MRML compiler supports non-generic enums with unit variants, empty tuple or record variants, or primitive scalar fields under an integer, C, or transparent representation. Use the upstream Rust compiler for this source",
            ),
            Self::EnumRepresentationRequiresEnum => Some(
                "an integer representation requires an enum declaration",
            ),
            Self::ConflictingEnumRepresentation => Some("conflicting enum representation hints"),
            Self::ConflictingDefaultRepresentation => {
                Some("the Rust representation cannot be combined with C or integer representation")
            }
            Self::ConflictingTransparentRepresentation => Some(
                "transparent representation requires a single hint and excludes other representation hints",
            ),
            Self::EmptyRepresentedEnum => Some(
                "an explicit representation requires at least one enum variant",
            ),
            Self::TransparentEnumRequiresOneVariant => Some(
                "transparent representation requires exactly one enum variant",
            ),
            Self::TooManyTransparentEnumFields => Some(
                "a transparent enum can have at most one field with nonzero size or alignment greater than one",
            ),
            Self::ExpectedEnumVariantName => Some("expected a name for the enum variant"),
            Self::ExpectedEnumVariantSeparator => Some(
                "expected a comma after an enum variant",
            ),
            Self::UnsupportedEnumPayload => Some(
                "expected a supported scalar, unit, fieldless or represented enum, zero-field or single-field struct, C or transparent struct with supported fields, pointer, static reference, function pointer, fixed array with closed usize lengths, or a type alias",
            ),
            Self::UnsupportedNativeEnumPayload => Some(
                "unsupported native enum layout: use one tuple field of a native unit-variant enum with spare byte values, or multiple tuple variants with a single field of the same integer type up to 64 bits",
            ),
            Self::FunctionSignatureTypePlaceholder => {
                Some("write an explicit type instead of `_` in a function signature")
            }
            Self::ExpectedFunctionGenericParameterSeparator => {
                Some("expected a comma between function generic parameters")
            }
            Self::UnsupportedFunctionGenericParameter => Some(
                "expected a named lifetime before const parameters, or a const parameter without a default",
            ),
            Self::UnsupportedConstGenericParameterType => Some(
                "expected a primitive integer, bool, or char const parameter type",
            ),
            Self::DuplicateFunctionGenericParameter => Some("duplicate generic parameter name"),
            Self::DuplicateFunctionParameterBinding => Some("duplicate function parameter name"),
            Self::TooManyFunctionGenericParameters => Some("a local function can declare at most eight generic parameters"),
            Self::UnsupportedExternalConstantDeclaration => Some(
                "expected one public usize constant initialized by an in-range literal or a single constant name",
            ),
            Self::UnsupportedExternalEnumDeclaration => Some(
                "expected one public native enum with implicit byte tags or a Copy enum with single-field tuple or named-field variants, using only supported built-in derives",
            ),
            Self::ExternalEnumTargetMismatch => Some(
                "the external enum declaration was evaluated for a different target",
            ),
            Self::CyclicEnumPayloadLayout => {
                Some("this field leads to a by-value cycle through enum layouts")
            }
            Self::EnumPayloadLayoutOverflow => Some(
                "enum payload layout exceeds the hosted x86-64 object size limit",
            ),
            Self::ExplicitEnumDiscriminantRequiresIntegerRepresentation => Some(
                "explicit discriminants in an enum with non-unit variants require an integer representation",
            ),
            Self::InvalidEnumDiscriminant => Some(
                "expected a discriminant literal compatible with the enum's integer representation",
            ),
            Self::InvalidEnumDiscriminantExpression => Some(
                "expected a closed integer constant expression that fits the enum representation",
            ),
            Self::UnsupportedCEnumDiscriminant => Some(
                "repr(C) discriminants must fit one C int or C unsigned int range. Use an explicit integer representation for wider values",
            ),
            Self::DuplicateEnumVariant => Some("enum variant name already declared"),
            Self::DuplicateEnumDiscriminant => Some("enum discriminant already assigned"),
            Self::EnumDiscriminantOverflow => Some(
                "implicit discriminant would overflow the enum representation",
            ),
            Self::TooManyEnumVariants => Some("enum exceeds the supported 256 variants"),
            _ => None,
        }
    }
}

/// Source-local evidence for a bare private out-of-line module declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InspectedModuleDeclaration<'source> {
    pub name: &'source str,
    pub name_span: Span,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseError {
    pub kind: ParseErrorKind,
    pub span: Span,
}

#[derive(Clone, Copy)]
enum DeriveInput {
    Empty,
    Clone,
    Error(ParseErrorKind),
}

struct DeriveAttribute<'source> {
    name: Token<'source>,
    input: DeriveInput,
}

#[derive(Default)]
struct ItemAttributes<'source> {
    disabled: bool,
    derive: Option<DeriveAttribute<'source>>,
    no_mangle: bool,
    naked: bool,
    export_abi: Option<FunctionAbi>,
    export_name: Option<Token<'source>>,
    inline_hint: Option<Token<'source>>,
    cold_hint: Option<Token<'source>>,
    representation: Option<Token<'source>>,
    c_repr: bool,
    repr_rust: bool,
    repr_transparent: bool,
    repr_align: Option<u32>,
    repr_pack: Option<u32>,
    enum_repr: Option<(crate::IntegerType, u8)>,
    combined_enum_repr: Option<Token<'source>>,
}

fn unescaped_string_literal(token: Token<'_>) -> Option<&str> {
    if token.kind != TokenKind::String {
        return None;
    }
    let name = if let Some(raw) = token.text.strip_prefix('r') {
        let (hashes, body) = raw.split_once('"')?;
        body.strip_suffix(hashes)?.strip_suffix('"')?
    } else {
        let body = token.text.strip_prefix('"')?.strip_suffix('"')?;
        if body.contains('\\') {
            return None;
        }
        body
    };
    Some(name)
}

fn string_literal_name(token: Token<'_>) -> Option<&str> {
    let name = unescaped_string_literal(token)?;
    (!name.is_empty() && !name.as_bytes().contains(&0)).then_some(name)
}

/// The enabled feature names supplied by the caller for source inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceFeatures<'source> {
    enabled: &'source [&'source str],
}

impl<'source> SourceFeatures<'source> {
    pub const MAX_NAMES: usize = 64;

    /// Borrows at most `MAX_NAMES` names. An empty slice explicitly enables no features.
    pub const fn new(enabled: &'source [&'source str]) -> Option<Self> {
        if enabled.len() <= Self::MAX_NAMES {
            Some(Self { enabled })
        } else {
            None
        }
    }

    fn matches_literal(self, token: Token<'_>) -> Option<bool> {
        if token.kind != TokenKind::String {
            return None;
        }
        if let Some(name) = unescaped_string_literal(token)
            && !name.contains('\r')
        {
            return Some(self.enabled.contains(&name));
        }
        let raw = token.text.starts_with('r');
        let mut rest = if raw {
            unescaped_string_literal(token)?
        } else {
            token.text.strip_prefix('"')?.strip_suffix('"')?
        };
        let mut candidates = [true; Self::MAX_NAMES];
        let mut decoded_bytes = 0;
        while let Some(character) = rest.chars().next() {
            rest = rest.get(character.len_utf8()..)?;
            let decoded = match character {
                '\r' => {
                    rest = rest.strip_prefix('\n')?;
                    '\n'
                }
                '\\' if !raw => {
                    let (escape, tail) = rest.split_at_checked(1)?;
                    rest = tail;
                    match escape {
                        "'" => '\'',
                        "\"" => '"',
                        "\\" => '\\',
                        "n" => '\n',
                        "r" => '\r',
                        "t" => '\t',
                        "0" => '\0',
                        "x" => {
                            let (digits, tail) = rest.split_at_checked(2)?;
                            let byte = crate::expression::decode_hex_byte(digits.as_bytes())?;
                            if !byte.is_ascii() {
                                return None;
                            }
                            rest = tail;
                            char::from(byte)
                        }
                        "u" => {
                            let (character, consumed) =
                                crate::expression::decode_unicode_escape(rest.as_bytes())?;
                            rest = rest.get(consumed..)?;
                            character
                        }
                        "\n" | "\r" => {
                            if escape == "\r" {
                                rest = rest.strip_prefix('\n')?;
                            }
                            rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
                            continue;
                        }
                        _ => return None,
                    }
                }
                character => character,
            };
            for (candidate, name) in candidates.iter_mut().zip(self.enabled) {
                *candidate &= name
                    .get(decoded_bytes..)
                    .is_some_and(|suffix| suffix.starts_with(decoded));
            }
            decoded_bytes += decoded.len_utf8();
        }
        Some(
            candidates
                .into_iter()
                .zip(self.enabled)
                .any(|(candidate, name)| candidate && name.len() == decoded_bytes),
        )
    }
}

enum TypeScanMode<'a> {
    Plain,
    UntilText(&'a str),
    TupleAlias,
    ReferenceAlias,
    NamedField(ParseErrorKind),
    Parameter,
    Return,
    MethodReturn,
}

#[derive(Debug, Eq, PartialEq)]
enum ParsedVisibility {
    Inherited,
    Public,
    Crate,
    SelfModule,
}

impl ParsedVisibility {
    fn legacy(&self) -> Option<bool> {
        match self {
            Self::Inherited => None,
            Self::Public => Some(true),
            Self::Crate | Self::SelfModule => Some(false),
        }
    }
}

// The item ordinal and name span belong to the Module just parsed.
type ParsedFunctionScope = (usize, Span, ParsedVisibility);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeclarationNamespace {
    Type,
    Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublicDeclarationObservation {
    pub(crate) item: usize,
    pub(crate) namespace: DeclarationNamespace,
    pub(crate) name_span: Span,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct NamedRootValueExport<'source> {
    pub(crate) owner: &'source str,
    pub(crate) name: &'source str,
}

#[derive(Clone, Copy)]
pub(crate) enum RootExportSelection<'source> {
    Wildcard,
    Named([Option<SameCrateImportName<'source>>; 3]),
}

#[derive(Clone, Copy)]
pub(crate) struct RootPublicExport<'source> {
    pub(crate) owner: &'source str,
    pub(crate) span: Span,
    pub(crate) selection: RootExportSelection<'source>,
}

#[derive(Clone, Copy)]
pub(crate) struct SameCrateImportName<'source> {
    pub(crate) name: &'source str,
    pub(crate) name_span: Span,
}

pub(crate) struct SameCrateImports<'source> {
    pub(crate) names: [Option<SameCrateImportName<'source>>; 6],
    pub(crate) grouped: bool,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum ObservedRootItem<'source> {
    NoStd(Span),
    Module {
        declaration: InspectedModuleDeclaration<'source>,
        inactive_test_attribute: Option<Span>,
    },
    Export(RootPublicExport<'source>),
}

enum SameCrateImportObservation<'request, 'source> {
    Leading(&'request mut Option<SameCrateImports<'source>>),
    #[cfg(test)]
    UnboundValue {
        expected_name: &'request str,
        request: &'request mut Option<UnboundRootValueImport<'source>>,
    },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UnboundRootValueImport<'source> {
    pub(crate) name: &'source str,
    pub(crate) name_span: Span,
}

#[cfg(test)]
pub(crate) struct RootValueImportObservation<'source> {
    pub(crate) request: Option<UnboundRootValueImport<'source>>,
    pub(crate) parse_result: Result<(), ParseError>,
}

/// A complete, lexically top-level public Rust function declaration.
/// The enclosing unit and the function body have no semantic proof here.
#[cfg(test)]
pub(crate) struct PublicFunctionDeclarationSyntax<'source, const MAX_PARAMETERS: usize> {
    pub(crate) span: Span,
    pub(crate) function: Function<'source, MAX_PARAMETERS>,
}

#[cfg(test)]
pub(crate) struct BorrowedSliceSyntax<'source> {
    pub(crate) ampersand: Span,
    pub(crate) slice: TypeRef<'source>,
    pub(crate) element: TypeRef<'source>,
}

#[cfg(test)]
pub(crate) struct NamedTypeApplicationSyntax<'source, const ARGS: usize> {
    pub(crate) name: TypeRef<'source>,
    pub(crate) arguments: [TypeRef<'source>; ARGS],
}

#[cfg(test)]
impl<'source> TypeRef<'source> {
    fn source_span(self, within: Span) -> Option<Span> {
        self.text.get(within.start..within.end)?;
        Some(Span {
            start: self.span.start.checked_add(within.start)?,
            end: self.span.start.checked_add(within.end)?,
        })
    }

    /// Syntax of an immutable slice reference with an elided lifetime.
    pub(crate) fn observe_borrowed_slice(self) -> Option<BorrowedSliceSyntax<'source>> {
        let mut lexer = Lexer::new(self.text);
        let ampersand = lexer.next_token().ok()??;
        if ampersand.text != "&" {
            return None;
        }
        let open = lexer.next_token().ok()??;
        let (element, slice) = slice_type_parts(&mut lexer, open)?;
        if lexer.next_token().ok()?.is_some() {
            return None;
        }
        let contents = self.text.get(open.span.end..slice.end.checked_sub(1)?)?;
        let start = open.span.end.checked_add(contents.len() - contents.trim_start().len())?;
        let end = start.checked_add(element.len())?;
        Some(BorrowedSliceSyntax {
            ampersand: self.source_span(ampersand.span)?,
            slice: TypeRef {
                text: self.text.get(slice.start..slice.end)?,
                span: self.source_span(slice)?,
            },
            element: TypeRef { text: element, span: self.source_span(Span { start, end })? },
        })
    }

    /// Keeps every argument as a source-backed reference, including lifetime tokens.
    pub(crate) fn observe_named_type_application<const ARGS: usize>(
        self,
    ) -> Option<NamedTypeApplicationSyntax<'source, ARGS>> {
        if ARGS == 0 {
            return None;
        }
        let mut parser = Parser::new(self.text);
        let name = parser.named_identifier().ok()?;
        parser.take_text("<").ok()??;
        let mut arguments = [self; ARGS];
        for (index, argument) in arguments.iter_mut().enumerate() {
            let (ty, consumed_close) = parser.type_until_comma_or_generic_close(false).ok()?;
            *argument = TypeRef { text: ty.text, span: self.source_span(ty.span)? };
            if index + 1 == ARGS {
                if !consumed_close {
                    parser.take_text(">").ok()??;
                }
            } else {
                if consumed_close {
                    return None;
                }
                parser.take_text(",").ok()??;
            }
        }
        if parser.take().ok()?.is_some() {
            return None;
        }
        Some(NamedTypeApplicationSyntax {
            name: TypeRef { text: name.text, span: self.source_span(name.span)? },
            arguments,
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NominalTypeKind {
    Record,
    Enum,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublicNominalTypeCandidate<'source> {
    pub(crate) name: TypeRef<'source>,
    pub(crate) declaration: Span,
    pub(crate) kind: NominalTypeKind,
    pub(crate) lifetime_parameters: usize,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LocalNominalTypeError {
    Missing,
    Duplicate,
    Shadowed,
    WrongKind,
    Private,
}

#[cfg(test)]
impl<'source, const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>
    Module<'source, MAX_ITEMS, MAX_PARAMETERS>
{
    /// Checks the type namespace of a module after a complete parse.
    pub(crate) fn resolve_public_local_nominal_type(
        &self,
        name: &str,
        expected: NominalTypeKind,
    ) -> Result<PublicDeclarationObservation, LocalNominalTypeError> {
        use LocalNominalTypeError as Error;

        let mut found = None;
        for (item, member) in self.members() {
            let (name_span, public, kind) = match member {
                ModuleMember::Import(alias) if alias.binds_name() && alias.name == name =>
                    return Err(Error::Shadowed),
                ModuleMember::Item(Item::Struct(declaration)) if declaration.name == name =>
                    (declaration.name_span, declaration.public, Some(NominalTypeKind::Record)),
                ModuleMember::Item(Item::Enum(declaration)) if declaration.name == name =>
                    (declaration.name_span, declaration.public, Some(NominalTypeKind::Enum)),
                ModuleMember::Item(Item::TypeAlias(alias)) if alias.name == name =>
                    (alias.name_span, alias.public, None),
                ModuleMember::Item(Item::Trait(declaration)) if declaration.name == name =>
                    (declaration.name_span, declaration.public, None),
                _ => continue,
            };
            if found.replace((item, name_span, public, kind)).is_some() {
                return Err(Error::Duplicate);
            }
        }
        let (item, name_span, public, kind) = found.ok_or(Error::Missing)?;
        if kind != Some(expected) {
            return Err(Error::WrongKind);
        }
        if !public {
            return Err(Error::Private);
        }
        Ok(PublicDeclarationObservation { item, namespace: DeclarationNamespace::Type, name_span })
    }
}

pub struct Parser<'source> {
    source: &'source str,
    lexer: Lexer<'source>,
    lookahead: Option<Token<'source>>,
    configuration_target: Option<crate::TargetLayout>,
    configuration_features: Option<SourceFeatures<'source>>,
}

#[derive(Clone)]
struct BodyParser<'source> {
    source: &'source str,
    lexer: Lexer<'source>,
    lookahead: Option<Token<'source>>,
}

impl<'source> BodyParser<'source> {
    const fn new(source: &'source str) -> Self {
        Self {
            source,
            lexer: Lexer::new(source),
            lookahead: None,
        }
    }

    fn lexical(error: LexError) -> ParseError {
        ParseError {
            kind: ParseErrorKind::Lexical(error),
            span: error.span,
        }
    }

    fn peek(&mut self) -> Result<Option<Token<'source>>, ParseError> {
        if self.lookahead.is_none() {
            self.lookahead = self.lexer.next_token().map_err(Self::lexical)?;
        }
        Ok(self.lookahead)
    }

    fn take(&mut self) -> Result<Option<Token<'source>>, ParseError> {
        if let Some(token) = self.lookahead.take() {
            Ok(Some(token))
        } else {
            self.lexer.next_token().map_err(Self::lexical)
        }
    }

    fn error(&self, kind: ParseErrorKind, token: Option<Token<'source>>) -> ParseError {
        ParseError {
            kind,
            span: token.map_or(
                Span {
                    start: self.source.len(),
                    end: self.source.len(),
                },
                |token| token.span,
            ),
        }
    }

    fn delimited_until(
        &mut self,
        terminator: &str,
        missing: ParseErrorKind,
    ) -> Result<(Span, Token<'source>), ParseError> {
        let mut depth = 0usize;
        let mut first = None;
        let mut end = 0usize;
        loop {
            let token = self.take()?.ok_or_else(|| self.error(missing, None))?;
            if depth == 0 && token.text == terminator {
                let start = first.ok_or_else(|| self.error(missing, Some(token)))?;
                return Ok((Span { start, end }, token));
            }
            match token.kind {
                TokenKind::OpenParen | TokenKind::OpenBrace | TokenKind::OpenBracket => {
                    if depth == MAX_DELIMITER_DEPTH {
                        return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(token)));
                    }
                    depth = depth.checked_add(1).ok_or_else(|| {
                        self.error(ParseErrorKind::NestingLimitExceeded, Some(token))
                    })?;
                }
                TokenKind::CloseParen | TokenKind::CloseBrace | TokenKind::CloseBracket => {
                    depth = depth.checked_sub(1).ok_or_else(|| {
                        self.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token))
                    })?;
                }
                _ => {}
            }
            first.get_or_insert(token.span.start);
            end = token.span.end;
        }
    }

    fn return_value(&mut self) -> Result<(&'source str, Span), ParseError> {
        if let Some(semicolon) = self
            .peek()?
            .filter(|token| token.kind == TokenKind::Semicolon)
        {
            self.take()?;
            return Ok((
                "()",
                Span {
                    start: semicolon.span.start,
                    end: semicolon.span.start,
                },
            ));
        }
        let (span, _) = self.delimited_until(";", ParseErrorKind::ExpectedSemicolon)?;
        Ok((&self.source[span.start..span.end], span))
    }

    fn parse_local<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        if !self.peek()?.is_some_and(|token| token.text == "let") {
            return Ok(false);
        }
        let let_token = self
            .peek()?
            .ok_or_else(|| self.error(ParseErrorKind::ExpectedIdentifier, None))?;
        if body.local_count == MAX_LOCALS {
            return Err(self.error(ParseErrorKind::TooManyLocals, Some(let_token)));
        }
        let Some(local) = self.local_record()? else {
            return Ok(false);
        };
        if !body.push_statement(BodyStatement::Local(body.local_count)) {
            return Err(self.error(ParseErrorKind::TooManyLocals, Some(let_token)));
        }
        body.locals[body.local_count] = Some(local);
        body.local_count += 1;
        Ok(true)
    }

    fn local_binding_pattern(&mut self) -> Result<(Token<'source>, bool), ParseError> {
        let mut groups = 0;
        while let Some(opening) = self
            .peek()?
            .filter(|token| token.kind == TokenKind::OpenParen)
        {
            if groups == MAX_DELIMITER_DEPTH {
                return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(opening)));
            }
            self.take()?;
            groups += 1;
        }
        let mutable = self.peek()?.is_some_and(|token| token.text == "mut");
        if mutable {
            self.take()?;
        }
        let token = self.take()?;
        let name = token
            .and_then(Token::value_identifier)
            .filter(|name| !mutable || name.text != "_")
            .ok_or_else(|| self.error(ParseErrorKind::ExpectedIdentifier, token))?;
        for _ in 0..groups {
            let closing = self.take()?;
            if !closing.is_some_and(|token| token.kind == TokenKind::CloseParen) {
                return Err(self.error(ParseErrorKind::UnterminatedDelimiter, closing));
            }
        }
        Ok((name, mutable))
    }

    fn local_record(&mut self) -> Result<Option<LocalBinding<'source>>, ParseError> {
        if !self.peek()?.is_some_and(|token| token.text == "let") {
            return Ok(None);
        }
        self.take()?;
        let (name, mutable) = self.local_binding_pattern()?;
        let ty = if self
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::Colon)
        {
            self.take()?;
            let mut uninitialized_probe = self.clone();
            let explicit_type = uninitialized_probe.take()?;
            if let Some(explicit_type) = explicit_type {
                let explicit_type_span = if explicit_type.kind == TokenKind::Identifier {
                    Some(explicit_type.span)
                } else if explicit_type.text == "*" {
                    let pointer_kind = uninitialized_probe.take()?;
                    let pointee = uninitialized_probe.take()?;
                    match (pointer_kind, pointee) {
                        (Some(pointer_kind), Some(pointee))
                            if matches!(pointer_kind.text, "const" | "mut")
                                && pointee.kind == TokenKind::Identifier =>
                        {
                            Some(Span {
                                start: explicit_type.span.start,
                                end: pointee.span.end,
                            })
                        }
                        _ => None,
                    }
                } else if explicit_type.text == "&" {
                    let mut pointee = uninitialized_probe.take()?;
                    if pointee.is_some_and(|token| token.text == "mut") {
                        pointee = uninitialized_probe.take()?;
                    }
                    pointee
                        .filter(|pointee| pointee.kind == TokenKind::Identifier)
                        .map(|pointee| Span {
                            start: explicit_type.span.start,
                            end: pointee.span.end,
                        })
                } else {
                    None
                };
                let terminator = uninitialized_probe.peek()?;
                if let (Some(explicit_type_span), Some(terminator)) =
                    (explicit_type_span, terminator)
                    && terminator.text == ";"
                {
                    uninitialized_probe.take()?;
                    *self = uninitialized_probe;
                    return Ok(Some(LocalBinding {
                        mutable,
                        initialized: false,
                        name: name.text,
                        name_span: name.span,
                        ty: Some(TypeRef {
                            text: &self.source[explicit_type_span.start..explicit_type_span.end],
                            span: explicit_type_span,
                        }),
                        initializer: "",
                        initializer_span: terminator.span,
                    }));
                }
            }
            let (ty_span, _) = self.delimited_until("=", ParseErrorKind::ExpectedEquals)?;
            Some(TypeRef {
                text: &self.source[ty_span.start..ty_span.end],
                span: ty_span,
            })
        } else {
            let equals = self.take()?;
            if !equals.is_some_and(|token| token.text == "=") {
                return Err(self.error(ParseErrorKind::ExpectedEquals, equals));
            }
            None
        };
        let next = self.peek()?;
        if next.is_none_or(|token| token.kind == TokenKind::Semicolon) {
            return Err(self.error(ParseErrorKind::ExpectedLocalInitializer, next));
        }
        let (initializer_span, _) = self.delimited_until(";", ParseErrorKind::ExpectedSemicolon)?;
        Ok(Some(LocalBinding {
            mutable,
            initialized: true,
            name: name.text,
            name_span: name.span,
            ty,
            initializer: &self.source[initializer_span.start..initializer_span.end],
            initializer_span,
        }))
    }

    fn parse_assignment<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        let Some(first) = self.peek()? else {
            return Ok(false);
        };
        if first.identifier().is_none() && first.text != "*" {
            return Ok(false);
        }
        let mut probe = self.clone();
        probe.take()?;
        let (name, dereference) = if first.text == "*" {
            let Some(name) = probe.take()?.and_then(Token::identifier) else {
                return Ok(false);
            };
            (name, true)
        } else {
            if matches!(first.text, "if" | "while" | "loop" | "let") {
                return Ok(false);
            }
            (first.identifier().unwrap(), false)
        };
        let (projection, target_end, invalid_projection) = if dereference {
            (
                Some(AssignmentProjection::Dereference { span: first.span }),
                name.span.end,
                None,
            )
        } else {
            probe.assignment_projection(name.span.end)?
        };
        let Some(operator_token) = probe.peek()? else {
            return Ok(false);
        };
        let Some(operator) = AssignmentOperator::from_text(operator_token.text) else {
            return Ok(false);
        };
        if let Some(span) = invalid_projection {
            return Err(ParseError {
                kind: ParseErrorKind::ExpectedAssignmentTarget,
                span,
            });
        }
        probe.take()?;
        if body.assignment_count == MAX_LOCALS {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(name)));
        }
        let value_span = match probe.delimited_until(";", ParseErrorKind::ExpectedSemicolon) {
            Ok((span, _)) => span,
            Err(error) if error.kind == ParseErrorKind::ExpectedSemicolon => return Ok(false),
            Err(error) => return Err(error),
        };
        let assignment = Assignment {
            name: name.text,
            name_span: Span {
                start: first.span.start,
                end: target_end,
            },
            projection,
            operator,
            value: &self.source[value_span.start..value_span.end],
            value_span,
        };
        if !body.push_statement(BodyStatement::Assignment(body.assignment_count)) {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(name)));
        }
        body.assignments[body.assignment_count] = Some(assignment);
        body.assignment_count += 1;
        *self = probe;
        Ok(true)
    }

    fn assignment_record(&mut self) -> Result<Option<Assignment<'source>>, ParseError> {
        let Some(first) = self.peek()? else {
            return Ok(None);
        };
        if first.identifier().is_none() && first.text != "*" {
            return Ok(None);
        }
        let mut probe = self.clone();
        probe.take()?;
        let (name, dereference) = if first.text == "*" {
            let Some(name) = probe.take()?.and_then(Token::identifier) else {
                return Ok(None);
            };
            (name, true)
        } else {
            (first.identifier().unwrap(), false)
        };
        let (projection, target_end, invalid_projection) = if dereference {
            (
                Some(AssignmentProjection::Dereference { span: first.span }),
                name.span.end,
                None,
            )
        } else {
            probe.assignment_projection(name.span.end)?
        };
        let Some(operator_token) = probe.take()? else {
            return Ok(None);
        };
        let Some(operator) = AssignmentOperator::from_text(operator_token.text) else {
            return Ok(None);
        };
        if let Some(span) = invalid_projection {
            return Err(ParseError {
                kind: ParseErrorKind::ExpectedAssignmentTarget,
                span,
            });
        }
        let (value_span, _) = probe.delimited_until(";", ParseErrorKind::ExpectedSemicolon)?;
        *self = probe;
        Ok(Some(Assignment {
            name: name.text,
            name_span: Span {
                start: first.span.start,
                end: target_end,
            },
            projection,
            operator,
            value: &self.source[value_span.start..value_span.end],
            value_span,
        }))
    }

    fn assignment_projection(
        &mut self,
        name_end: usize,
    ) -> Result<(Option<AssignmentProjection<'source>>, usize, Option<Span>), ParseError> {
        if self.peek()?.is_some_and(|token| token.text == ".") {
            let dot = self.take()?.unwrap();
            let Some(field) = self.take()? else {
                return Ok((None, dot.span.end, Some(dot.span)));
            };
            let Some(field_index) = field.tuple_field_index() else {
                return Ok((None, field.span.end, Some(field.span)));
            };
            return Ok((
                Some(AssignmentProjection::TupleField {
                    field: field_index,
                    span: field.span,
                }),
                field.span.end,
                None,
            ));
        }
        if !self
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::OpenBracket)
        {
            return Ok((None, name_end, None));
        }
        self.take()?;
        let (expression_span, close) =
            self.delimited_until("]", ParseErrorKind::UnterminatedDelimiter)?;
        let expression = &self.source[expression_span.start..expression_span.end];
        let trimmed = expression.trim();
        let leading = expression.len() - expression.trim_start().len();
        let span = Span {
            start: expression_span.start + leading,
            end: expression_span.start + leading + trimmed.len(),
        };
        Ok((
            Some(AssignmentProjection::Index {
                expression: trimmed,
                span,
            }),
            close.span.end,
            None,
        ))
    }

    fn expression_statement_record(
        &mut self,
    ) -> Result<Option<ExpressionStatement<'source>>, ParseError> {
        if self.peek()?.is_some_and(|token| token.text == "unsafe") {
            let mut probe = self.clone();
            probe.take()?;
            let open = probe.take()?;
            if !open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                return Err(probe.error(ParseErrorKind::ExpectedBody, open));
            }
            let Some(mut statement) = probe.plain_expression_statement_record()? else {
                return Ok(None);
            };
            let close = probe.take()?;
            if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                return Err(probe.error(ParseErrorKind::UnexpectedClosingDelimiter, close));
            }
            if probe
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::Semicolon)
            {
                probe.take()?;
            }
            statement.unsafe_context = true;
            *self = probe;
            return Ok(Some(statement));
        }
        self.plain_expression_statement_record()
    }

    fn plain_expression_statement_record(
        &mut self,
    ) -> Result<Option<ExpressionStatement<'source>>, ParseError> {
        let Some(first) = self.peek()? else {
            return Ok(None);
        };
        if first.kind == TokenKind::Semicolon {
            self.take()?;
            return Ok(Some(ExpressionStatement {
                expression: "",
                span: Span {
                    start: first.span.start,
                    end: first.span.start,
                },
                unsafe_context: false,
                terminal: false,
            }));
        }
        if matches!(
            first.text,
            "let" | "while" | "loop" | "return" | "break" | "continue"
        ) {
            return Ok(None);
        }
        let mut probe = self.clone();
        let span = match probe.delimited_until(";", ParseErrorKind::ExpectedSemicolon) {
            Ok((span, _)) => span,
            Err(error)
                if matches!(
                    error.kind,
                    ParseErrorKind::ExpectedSemicolon | ParseErrorKind::UnexpectedClosingDelimiter
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        *self = probe;
        Ok(Some(ExpressionStatement {
            expression: &self.source[span.start..span.end],
            span,
            unsafe_context: false,
            terminal: false,
        }))
    }

    fn take_loop_label(&mut self) -> Result<Token<'source>, ParseError> {
        let label = self.take()?;
        label
            .filter(|token| token.lifetime_identifier().is_some())
            .ok_or_else(|| self.error(ParseErrorKind::InvalidLoopLabel, label))
    }

    fn matching_loop_control_label(
        &mut self,
        loop_label: Option<&'source str>,
    ) -> Result<(), ParseError> {
        let Some(label) = self.peek()?.filter(|token| token.is_lifetime()) else {
            return Ok(());
        };
        self.take()?;
        let name = label
            .lifetime_identifier()
            .ok_or_else(|| self.error(ParseErrorKind::InvalidLoopLabel, Some(label)))?;
        if loop_label.map(canonical_lifetime_name) != Some(name) {
            return Err(self.error(ParseErrorKind::UnknownLoopLabel, Some(label)));
        }
        Ok(())
    }

    fn nested_loop_control_target(
        &mut self,
        inner_label: Option<&'source str>,
        outer_label: Option<&'source str>,
    ) -> Result<NestedLoopControlTarget, ParseError> {
        let Some(label) = self.peek()?.filter(|token| token.is_lifetime()) else {
            return Ok(NestedLoopControlTarget::Inner);
        };
        self.take()?;
        let name = label
            .lifetime_identifier()
            .ok_or_else(|| self.error(ParseErrorKind::InvalidLoopLabel, Some(label)))?;
        if inner_label.map(canonical_lifetime_name) == Some(name) {
            Ok(NestedLoopControlTarget::Inner)
        } else if outer_label.map(canonical_lifetime_name) == Some(name) {
            Ok(NestedLoopControlTarget::Outer)
        } else {
            Err(self.error(ParseErrorKind::UnknownLoopLabel, Some(label)))
        }
    }

    fn nested_loop_conditional_arm(
        &mut self,
        assignment_count: &mut usize,
        inner_label: Option<&'source str>,
        outer_label: Option<&'source str>,
    ) -> Result<NestedLoopConditionalArm<'source>, ParseError> {
        let mut actions = [None; MAX_CONDITIONAL_LOOP_ACTIONS];
        let mut action_count = 0usize;
        loop {
            let candidate = self.peek()?;
            if candidate.is_some_and(|token| matches!(token.text, "break" | "continue" | "return"))
            {
                let control = self
                    .take()?
                    .ok_or_else(|| self.error(ParseErrorKind::ExpectedBody, candidate))?;
                let terminal = if control.text == "return" {
                    let (value, value_span) = self.return_value()?;
                    NestedLoopUnconditionalControl::Return(LoopReturn { value, value_span })
                } else {
                    let target = self.nested_loop_control_target(inner_label, outer_label)?;
                    let semicolon = self.take()?;
                    if !semicolon.is_some_and(|token| token.kind == TokenKind::Semicolon) {
                        return Err(self.error(ParseErrorKind::ExpectedSemicolon, semicolon));
                    }
                    if control.text == "continue" {
                        NestedLoopUnconditionalControl::Continue(target)
                    } else {
                        NestedLoopUnconditionalControl::Break(target)
                    }
                };
                let close = self.take()?;
                if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                    return Err(self.error(ParseErrorKind::UnexpectedClosingDelimiter, close));
                }
                return Ok(NestedLoopConditionalArm {
                    condition: None,
                    condition_span: Span { start: 0, end: 0 },
                    actions,
                    action_count,
                    terminal,
                });
            }
            if candidate.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                return Err(self.error(ParseErrorKind::ExpectedBody, candidate));
            }
            if action_count == MAX_CONDITIONAL_LOOP_ACTIONS {
                return Err(self.error(ParseErrorKind::TooManyConditionalLoopActions, candidate));
            }
            let action = if let Some(local) = self.local_record()? {
                ConditionalLoopAction::Local(local)
            } else {
                let assignment_name = self.peek()?;
                if let Some(assignment) = self.assignment_record()? {
                    if *assignment_count == MAX_LOOP_ASSIGNMENTS {
                        return Err(
                            self.error(ParseErrorKind::TooManyLoopAssignments, assignment_name)
                        );
                    }
                    *assignment_count += 1;
                    ConditionalLoopAction::Assignment(assignment)
                } else if let Some(expression) = self.expression_statement_record()? {
                    ConditionalLoopAction::Expression(expression)
                } else {
                    return Err(self.error(ParseErrorKind::ExpectedBody, candidate));
                }
            };
            actions[action_count] = Some(action);
            action_count += 1;
        }
    }

    fn conditional_loop_arm(
        &mut self,
        assignment_count: &mut usize,
        loop_label: Option<&'source str>,
    ) -> Result<ConditionalLoopArm<'source>, ParseError> {
        let mut actions = [None; MAX_CONDITIONAL_LOOP_ACTIONS];
        let mut action_count = 0usize;
        loop {
            let next = self.peek()?;
            if next.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                self.take()?;
                return Ok(ConditionalLoopArm {
                    condition: None,
                    condition_span: Span { start: 0, end: 0 },
                    actions,
                    action_count,
                    terminal: None,
                });
            }
            if next.is_some_and(|token| matches!(token.text, "break" | "continue" | "return")) {
                let control = self
                    .take()?
                    .ok_or_else(|| self.error(ParseErrorKind::ExpectedBody, self.lookahead))?;
                let terminal = if control.text == "return" {
                    let (value, value_span) = self.return_value()?;
                    ConditionalLoopTerminal::Return(LoopReturn { value, value_span })
                } else {
                    self.matching_loop_control_label(loop_label)?;
                    let semicolon = self.take()?;
                    if !semicolon.is_some_and(|token| token.kind == TokenKind::Semicolon) {
                        return Err(self.error(ParseErrorKind::ExpectedSemicolon, semicolon));
                    }
                    if control.text == "break" {
                        ConditionalLoopTerminal::Break
                    } else {
                        ConditionalLoopTerminal::Continue
                    }
                };
                let close = self.take()?;
                if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                    return Err(self.error(ParseErrorKind::UnexpectedClosingDelimiter, close));
                }
                return Ok(ConditionalLoopArm {
                    condition: None,
                    condition_span: Span { start: 0, end: 0 },
                    actions,
                    action_count,
                    terminal: Some(terminal),
                });
            }
            if action_count == MAX_CONDITIONAL_LOOP_ACTIONS {
                return Err(self.error(ParseErrorKind::TooManyConditionalLoopActions, next));
            }
            let action = if let Some(local) = self.local_record()? {
                ConditionalLoopAction::Local(local)
            } else {
                let assignment_name = self.peek()?;
                if let Some(assignment) = self.assignment_record()? {
                    if *assignment_count == MAX_LOOP_ASSIGNMENTS {
                        return Err(
                            self.error(ParseErrorKind::TooManyLoopAssignments, assignment_name)
                        );
                    }
                    *assignment_count += 1;
                    ConditionalLoopAction::Assignment(assignment)
                } else if let Some(expression) = self.expression_statement_record()? {
                    ConditionalLoopAction::Expression(expression)
                } else {
                    return Err(self.error(ParseErrorKind::ExpectedBody, next));
                }
            };
            actions[action_count] = Some(action);
            action_count += 1;
        }
    }

    fn return_record(&mut self) -> Result<Option<LoopReturn<'source>>, ParseError> {
        if !self.peek()?.is_some_and(|token| token.text == "return") {
            return Ok(None);
        }
        let mut probe = self.clone();
        probe.take()?;
        let (value, value_span) = match probe.return_value() {
            Ok(value) => value,
            Err(error) if error.kind == ParseErrorKind::ExpectedSemicolon => return Ok(None),
            Err(error) => return Err(error),
        };
        *self = probe;
        Ok(Some(LoopReturn { value, value_span }))
    }

    fn conditional_assignment_block(
        &mut self,
    ) -> Result<Option<ConditionalAssignmentBlock<'source>>, ParseError> {
        let mut actions = [None; MAX_CONDITIONAL_BRANCH_ACTIONS];
        let mut action_count = 0usize;
        loop {
            let next = self.peek()?;
            if next.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                if action_count == 0 {
                    return Ok(None);
                }
                self.take()?;
                return Ok(Some((actions, action_count)));
            }
            if action_count == MAX_CONDITIONAL_BRANCH_ACTIONS {
                return Err(self.error(ParseErrorKind::TooManyConditionalBranchActions, next));
            }
            let action = if let Some(local) = self.local_record()? {
                ConditionalAssignmentAction::Local(local)
            } else if let Some(assignment) = self.assignment_record()? {
                ConditionalAssignmentAction::Assignment(assignment)
            } else if let Some(return_statement) = self.return_record()? {
                ConditionalAssignmentAction::Return(return_statement)
            } else if let Some(expression) = self.expression_statement_record()? {
                ConditionalAssignmentAction::Expression(expression)
            } else {
                return Ok(None);
            };
            actions[action_count] = Some(action);
            action_count += 1;
        }
    }

    fn parse_conditional_assignment<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        let Some(if_token) = self.peek()?.filter(|token| token.text == "if") else {
            return Ok(false);
        };
        let mut probe = self.clone();
        probe.take()?;
        let mut branches = [None; MAX_CONDITIONAL_ASSIGNMENT_BRANCHES];
        let mut branch_count = 0usize;
        let else_actions;
        let else_action_count;
        loop {
            if branch_count == MAX_CONDITIONAL_ASSIGNMENT_BRANCHES {
                let next = probe.peek()?;
                return Err(probe.error(ParseErrorKind::TooManyConditionalAssignmentBranches, next));
            }
            if probe
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::OpenBrace)
            {
                return Ok(false);
            }
            let (condition_span, _) = probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
            let Some((actions, action_count)) = probe.conditional_assignment_block()? else {
                return Ok(false);
            };
            branches[branch_count] = Some(ConditionalAssignmentBranch {
                condition: &self.source[condition_span.start..condition_span.end],
                condition_span,
                actions,
                action_count,
            });
            branch_count += 1;
            if !probe.peek()?.is_some_and(|token| token.text == "else") {
                else_actions = [None; MAX_CONDITIONAL_BRANCH_ACTIONS];
                else_action_count = 0;
                break;
            }
            probe.take()?;
            if probe.peek()?.is_some_and(|token| token.text == "if") {
                probe.take()?;
                continue;
            }
            let else_open = probe.take()?;
            if !else_open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                return Ok(false);
            }
            let Some((actions, action_count)) = probe.conditional_assignment_block()? else {
                return Ok(false);
            };
            else_actions = actions;
            else_action_count = action_count;
            break;
        }
        if body.conditional_assignment_count == MAX_BODY_CONDITIONAL_ASSIGNMENTS {
            return Err(self.error(
                ParseErrorKind::TooManyConditionalAssignments,
                Some(if_token),
            ));
        }
        if !body.push_statement(BodyStatement::ConditionalAssignment(
            body.conditional_assignment_count,
        )) {
            return Err(self.error(
                ParseErrorKind::TooManyConditionalAssignments,
                Some(if_token),
            ));
        }
        body.conditional_assignments[body.conditional_assignment_count] =
            Some(ConditionalAssignment {
                branches,
                branch_count,
                else_actions,
                else_action_count,
            });
        body.conditional_assignment_count += 1;
        *self = probe;
        Ok(true)
    }

    fn parse_conditional_return<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        if !self.peek()?.is_some_and(|token| token.text == "if") {
            return Ok(false);
        }
        let mut probe = self.clone();
        probe.take()?;
        if probe
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::OpenBrace)
        {
            return Ok(false);
        }
        let (condition_span, _) = probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
        let Some(return_token) = probe.take()? else {
            return Ok(false);
        };
        if return_token.text != "return" {
            return Ok(false);
        }
        let (value, value_span) = probe.return_value()?;
        let close = probe.take()?;
        if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
            return Err(probe.error(ParseErrorKind::UnexpectedClosingDelimiter, close));
        }
        if probe.peek()?.is_some_and(|token| token.text == "else") {
            return Ok(false);
        }
        if body.conditional_return_count == MAX_LOCALS {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(return_token)));
        }
        let conditional_return = ConditionalReturn {
            condition: &self.source[condition_span.start..condition_span.end],
            condition_span,
            value,
            value_span,
        };
        if !body.push_statement(BodyStatement::ConditionalReturn(
            body.conditional_return_count,
        )) {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(return_token)));
        }
        body.conditional_returns[body.conditional_return_count] = Some(conditional_return);
        body.conditional_return_count += 1;
        *self = probe;
        Ok(true)
    }

    fn parse_conditional_return_else<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        if !self.peek()?.is_some_and(|token| token.text == "if") {
            return Ok(false);
        }
        let mut probe = self.clone();
        let if_token = probe.take()?.unwrap();
        let mut branches = [None; MAX_CONDITIONAL_RETURN_BRANCHES];
        let mut branch_count = 0usize;
        let else_value;
        loop {
            if branch_count == MAX_CONDITIONAL_RETURN_BRANCHES {
                let next = probe.peek()?;
                return Err(probe.error(ParseErrorKind::TooManyConditionalReturnBranches, next));
            }
            if probe
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::OpenBrace)
            {
                return Ok(false);
            }
            let (condition_span, _) = probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
            let Some(_branch_return) = probe.take()?.filter(|token| token.text == "return") else {
                return Ok(false);
            };
            let (value, value_span) = probe.return_value()?;
            let close = probe.take()?;
            if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                return Err(probe.error(ParseErrorKind::UnexpectedClosingDelimiter, close));
            }
            branches[branch_count] = Some(ConditionalReturn {
                condition: &self.source[condition_span.start..condition_span.end],
                condition_span,
                value,
                value_span,
            });
            branch_count += 1;
            if !probe.peek()?.is_some_and(|token| token.text == "else") {
                if branch_count == 1 {
                    return Ok(false);
                }
                else_value = None;
                break;
            }
            probe.take()?;
            if probe.peek()?.is_some_and(|token| token.text == "if") {
                probe.take()?;
                continue;
            }
            let else_open = probe.take()?;
            if !else_open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                return Err(probe.error(ParseErrorKind::ExpectedBody, else_open));
            }
            let Some(_else_return) = probe.take()?.filter(|token| token.text == "return") else {
                return Ok(false);
            };
            let (value, value_span) = probe.return_value()?;
            let else_close = probe.take()?;
            if !else_close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                return Err(probe.error(ParseErrorKind::UnexpectedClosingDelimiter, else_close));
            }
            else_value = Some(LoopReturn { value, value_span });
            break;
        }
        if body.conditional_return_else_count == MAX_LOCALS {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(if_token)));
        }
        if !body.push_statement(BodyStatement::ConditionalReturnElse(
            body.conditional_return_else_count,
        )) {
            return Err(probe.error(ParseErrorKind::TooManyLocals, Some(if_token)));
        }
        body.conditional_return_elses[body.conditional_return_else_count] =
            Some(ConditionalReturnElse {
                branches,
                branch_count,
                else_value,
            });
        body.conditional_return_else_count += 1;
        *self = probe;
        Ok(true)
    }

    fn parse_expression_statement<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        let Some(first) = self.peek()? else {
            return Ok(false);
        };
        if first.kind == TokenKind::Semicolon {
            if body.expression_statement_count == MAX_BODY_EXPRESSION_STATEMENTS {
                return Err(self.error(ParseErrorKind::TooManyExpressionStatements, Some(first)));
            }
            self.take()?;
            if !body.push_statement(BodyStatement::Expression(body.expression_statement_count)) {
                return Err(self.error(ParseErrorKind::TooManyExpressionStatements, Some(first)));
            }
            body.expression_statements[body.expression_statement_count] =
                Some(ExpressionStatement {
                    expression: "",
                    span: Span {
                        start: first.span.start,
                        end: first.span.start,
                    },
                    unsafe_context: false,
                    terminal: false,
                });
            body.expression_statement_count += 1;
            return Ok(true);
        }
        if matches!(
            first.text,
            "let" | "while" | "loop" | "return" | "break" | "continue"
        ) {
            return Ok(false);
        }
        if first.text == "unsafe" {
            let mut probe = self.clone();
            if let Some(statement) = probe.expression_statement_record()? {
                if body.expression_statement_count == MAX_BODY_EXPRESSION_STATEMENTS {
                    return Err(
                        self.error(ParseErrorKind::TooManyExpressionStatements, Some(first))
                    );
                }
                if !body.push_statement(BodyStatement::Expression(body.expression_statement_count))
                {
                    return Err(
                        self.error(ParseErrorKind::TooManyExpressionStatements, Some(first))
                    );
                }
                body.expression_statements[body.expression_statement_count] = Some(statement);
                body.expression_statement_count += 1;
                *self = probe;
                return Ok(true);
            }
        }
        if first.identifier().is_some() {
            let mut assignment_probe = self.clone();
            let name = assignment_probe.take()?.unwrap();
            assignment_probe.assignment_projection(name.span.end)?;
            if assignment_probe
                .peek()?
                .is_some_and(|token| AssignmentOperator::from_text(token.text).is_some())
            {
                return Ok(false);
            }
        }
        let mut probe = self.clone();
        let span = match probe.delimited_until(";", ParseErrorKind::ExpectedSemicolon) {
            Ok((span, _)) => span,
            Err(error) if error.kind == ParseErrorKind::ExpectedSemicolon => return Ok(false),
            Err(error) => return Err(error),
        };
        if body.expression_statement_count == MAX_BODY_EXPRESSION_STATEMENTS {
            return Err(self.error(ParseErrorKind::TooManyExpressionStatements, Some(first)));
        }
        if !body.push_statement(BodyStatement::Expression(body.expression_statement_count)) {
            return Err(self.error(ParseErrorKind::TooManyExpressionStatements, Some(first)));
        }
        body.expression_statements[body.expression_statement_count] = Some(ExpressionStatement {
            expression: &self.source[span.start..span.end],
            span,
            unsafe_context: false,
            terminal: false,
        });
        body.expression_statement_count += 1;
        *self = probe;
        Ok(true)
    }

    fn parse_return<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<bool, ParseError> {
        let Some(return_token) = self.peek()?.filter(|token| token.text == "return") else {
            return Ok(false);
        };
        let mut probe = self.clone();
        probe.take()?;
        let (value, value_span) = match probe.return_value() {
            Ok(value) => value,
            Err(error) if error.kind == ParseErrorKind::ExpectedSemicolon => return Ok(false),
            Err(error) => return Err(error),
        };
        if body.return_count == MAX_BODY_RETURNS {
            return Err(self.error(ParseErrorKind::TooManyReturns, Some(return_token)));
        }
        if !body.push_statement(BodyStatement::Return(body.return_count)) {
            return Err(self.error(ParseErrorKind::TooManyReturns, Some(return_token)));
        }
        body.returns[body.return_count] = Some(LoopReturn { value, value_span });
        body.return_count += 1;
        *self = probe;
        Ok(true)
    }

    fn parse_non_loop_statements<const MAX_LOCALS: usize>(
        &mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<(), ParseError> {
        // Restart at the more specific forms after each statement.
        while self.parse_local(body)?
            || self.parse_assignment(body)?
            || self.parse_conditional_return_else(body)?
            || self.parse_conditional_return(body)?
            || self.parse_conditional_assignment(body)?
            || self.parse_return(body)?
            || self.parse_expression_statement(body)?
        {}
        Ok(())
    }

    fn parse<const MAX_LOCALS: usize, const MAX_EXPRESSION_NODES: usize>(
        self,
    ) -> Result<FunctionBody<'source, MAX_LOCALS>, ParseError> {
        let mut body = FunctionBody::empty();
        self.parse_into::<MAX_LOCALS, MAX_EXPRESSION_NODES>(&mut body)?;
        Ok(body)
    }

    // The caller supplies fresh empty storage and discards it on failure.
    fn parse_into<const MAX_LOCALS: usize, const MAX_EXPRESSION_NODES: usize>(
        mut self,
        body: &mut FunctionBody<'source, MAX_LOCALS>,
    ) -> Result<(), ParseError> {
        let tail = loop {
            self.parse_non_loop_statements(body)?;
            let tail = self.peek()?;
            let Some(header) =
                tail.filter(|token| matches!(token.text, "while" | "loop") || token.is_lifetime())
            else {
                break tail;
            };
            if header.text == "loop" || header.is_lifetime() {
                let tail_end = self.source.trim_end().len();
                let candidate = &self.source[header.span.start..tail_end];
                if ExpressionParser::<MAX_EXPRESSION_NODES>::new(candidate)
                    .parse()
                    .is_ok()
                {
                    body.tail_span = Span {
                        start: header.span.start,
                        end: tail_end,
                    };
                    body.tail_expression = candidate;
                    return Ok(());
                }
            }
            let mut probe = self.clone();
            let label = if probe.peek()?.is_some_and(Token::is_lifetime) {
                let label = probe.take_loop_label()?;
                let colon = probe.take()?;
                if !colon.is_some_and(|token| token.kind == TokenKind::Colon) {
                    return Err(probe.error(ParseErrorKind::ExpectedColon, colon));
                }
                Some(label.text)
            } else {
                None
            };
            let loop_token = probe
                .take()?
                .ok_or_else(|| probe.error(ParseErrorKind::ExpectedBody, probe.lookahead))?;
            if !matches!(loop_token.text, "while" | "loop") {
                return Err(probe.error(ParseErrorKind::ExpectedBody, Some(loop_token)));
            }
            let condition_span = if loop_token.text == "while" {
                probe.delimited_until("{", ParseErrorKind::ExpectedBody)?.0
            } else {
                let open = probe.take()?;
                if !open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                    return Err(probe.error(ParseErrorKind::ExpectedBody, open));
                }
                Span {
                    start: loop_token.span.end,
                    end: loop_token.span.end,
                }
            };
            let mut operations = [None; MAX_LOOP_OPERATIONS];
            let mut operation_count = 0usize;
            let mut assignment_count = 0usize;
            let mut conditional_blocks = [None; MAX_LOOP_OPERATIONS];
            let mut conditional_block_count = 0usize;
            let mut conditional_else_arms = [None; MAX_CONDITIONAL_LOOP_ELSE_ARMS];
            let mut conditional_else_arm_count = 0usize;
            let mut nested_blocks = [None; MAX_NESTED_LOOP_BLOCKS];
            let mut nested_block_count = 0usize;
            loop {
                let next = probe.peek()?;
                if next.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                    probe.take()?;
                    break;
                }
                if operation_count == MAX_LOOP_OPERATIONS {
                    return Err(probe.error(ParseErrorKind::TooManyLoopOperations, next));
                }
                if next.is_some_and(|token| {
                    matches!(token.text, "loop" | "while") || token.is_lifetime()
                }) {
                    let inner_label = if probe.peek()?.is_some_and(Token::is_lifetime) {
                        let label = probe.take_loop_label()?;
                        let colon = probe.take()?;
                        if !colon.is_some_and(|token| token.kind == TokenKind::Colon) {
                            return Err(probe.error(ParseErrorKind::ExpectedColon, colon));
                        }
                        Some(label.text)
                    } else {
                        None
                    };
                    let inner_loop = probe.take()?.ok_or_else(|| {
                        probe.error(ParseErrorKind::ExpectedBody, probe.lookahead)
                    })?;
                    if !matches!(inner_loop.text, "loop" | "while") {
                        return Err(probe.error(ParseErrorKind::ExpectedBody, Some(inner_loop)));
                    }
                    let entry_condition = if inner_loop.text == "while" {
                        let (span, _) = probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
                        Some(ConditionalLoopControl {
                            condition: &self.source[span.start..span.end],
                            condition_span: span,
                        })
                    } else {
                        let open = probe.take()?;
                        if !open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                            return Err(probe.error(ParseErrorKind::ExpectedBody, open));
                        }
                        None
                    };
                    let mut actions = [None; MAX_NESTED_LOOP_ACTIONS];
                    let mut action_count = 0usize;
                    let mut nested_conditional_blocks = [None; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS];
                    let mut nested_conditional_block_action_indices =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS];
                    let mut nested_conditional_block_control_orders =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_BLOCKS];
                    let mut nested_conditional_block_count = 0usize;
                    let mut conditional_breaks = [None; MAX_NESTED_LOOP_CONDITIONAL_BREAKS];
                    let mut conditional_break_action_indices =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_BREAKS];
                    let mut conditional_break_control_orders =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_BREAKS];
                    let mut conditional_break_targets =
                        [NestedLoopControlTarget::Inner; MAX_NESTED_LOOP_CONDITIONAL_BREAKS];
                    let mut conditional_break_count = 0usize;
                    let mut conditional_continues = [None; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES];
                    let mut conditional_continue_action_indices =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES];
                    let mut conditional_continue_control_orders =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES];
                    let mut conditional_continue_targets =
                        [NestedLoopControlTarget::Inner; MAX_NESTED_LOOP_CONDITIONAL_CONTINUES];
                    let mut conditional_continue_count = 0usize;
                    let mut control_order = 0usize;
                    let mut conditional_returns = [None; MAX_NESTED_LOOP_CONDITIONAL_RETURNS];
                    let mut conditional_return_action_indices =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_RETURNS];
                    let mut conditional_return_control_orders =
                        [0usize; MAX_NESTED_LOOP_CONDITIONAL_RETURNS];
                    let mut conditional_return_count = 0usize;
                    let mut unconditional_controls = [None; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS];
                    let mut unconditional_control_action_indices =
                        [0usize; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS];
                    let mut unconditional_control_orders =
                        [0usize; MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS];
                    let mut unconditional_control_count = 0usize;
                    loop {
                        let next = probe.peek()?;
                        if next.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                            probe.take()?;
                            break;
                        }
                        if next.is_some_and(|token| token.text == "break") {
                            probe.take()?;
                            let target = probe.nested_loop_control_target(inner_label, label)?;
                            let semicolon = probe.take()?;
                            if !semicolon.is_some_and(|token| token.kind == TokenKind::Semicolon) {
                                return Err(
                                    probe.error(ParseErrorKind::ExpectedSemicolon, semicolon)
                                );
                            }
                            if unconditional_control_count == MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS
                            {
                                return Err(probe.error(
                                    ParseErrorKind::TooManyNestedLoopUnconditionalControls,
                                    next,
                                ));
                            }
                            unconditional_controls[unconditional_control_count] =
                                Some(NestedLoopUnconditionalControl::Break(target));
                            unconditional_control_action_indices[unconditional_control_count] =
                                action_count;
                            unconditional_control_orders[unconditional_control_count] =
                                control_order;
                            unconditional_control_count += 1;
                            control_order += 1;
                            continue;
                        }
                        if next.is_some_and(|token| token.text == "continue") {
                            probe.take()?;
                            let target = probe.nested_loop_control_target(inner_label, label)?;
                            let semicolon = probe.take()?;
                            if !semicolon.is_some_and(|token| token.kind == TokenKind::Semicolon) {
                                return Err(
                                    probe.error(ParseErrorKind::ExpectedSemicolon, semicolon)
                                );
                            }
                            if unconditional_control_count == MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS
                            {
                                return Err(probe.error(
                                    ParseErrorKind::TooManyNestedLoopUnconditionalControls,
                                    next,
                                ));
                            }
                            unconditional_controls[unconditional_control_count] =
                                Some(NestedLoopUnconditionalControl::Continue(target));
                            unconditional_control_action_indices[unconditional_control_count] =
                                action_count;
                            unconditional_control_orders[unconditional_control_count] =
                                control_order;
                            unconditional_control_count += 1;
                            control_order += 1;
                            continue;
                        }
                        if next.is_some_and(|token| token.text == "return") {
                            probe.take()?;
                            let (value, value_span) = probe.return_value()?;
                            if unconditional_control_count == MAX_NESTED_LOOP_UNCONDITIONAL_CONTROLS
                            {
                                return Err(probe.error(
                                    ParseErrorKind::TooManyNestedLoopUnconditionalControls,
                                    next,
                                ));
                            }
                            unconditional_controls[unconditional_control_count] =
                                Some(NestedLoopUnconditionalControl::Return(LoopReturn {
                                    value,
                                    value_span,
                                }));
                            unconditional_control_action_indices[unconditional_control_count] =
                                action_count;
                            unconditional_control_orders[unconditional_control_count] =
                                control_order;
                            unconditional_control_count += 1;
                            control_order += 1;
                            continue;
                        }
                        if next.is_some_and(|token| token.text == "if") {
                            probe.take()?;
                            let (condition_span, _) =
                                probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
                            let primary = probe.nested_loop_conditional_arm(
                                &mut assignment_count,
                                inner_label,
                                label,
                            )?;
                            let mut else_arms = [None; MAX_NESTED_LOOP_CONDITIONAL_ELSE_ARMS];
                            let mut else_arm_count = 0usize;
                            while probe.peek()?.is_some_and(|token| token.text == "else") {
                                probe.take()?;
                                if else_arm_count == MAX_NESTED_LOOP_CONDITIONAL_ELSE_ARMS {
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyConditionalLoopElseArms,
                                        probe.lookahead,
                                    ));
                                }
                                let else_condition_span = if probe
                                    .peek()?
                                    .is_some_and(|token| token.text == "if")
                                {
                                    probe.take()?;
                                    Some(
                                        probe.delimited_until("{", ParseErrorKind::ExpectedBody)?.0,
                                    )
                                } else {
                                    let open = probe.take()?;
                                    if !open.is_some_and(|token| token.kind == TokenKind::OpenBrace)
                                    {
                                        return Err(probe.error(ParseErrorKind::ExpectedBody, open));
                                    }
                                    None
                                };
                                let mut arm = probe.nested_loop_conditional_arm(
                                    &mut assignment_count,
                                    inner_label,
                                    label,
                                )?;
                                if let Some(span) = else_condition_span {
                                    arm.condition = Some(&self.source[span.start..span.end]);
                                    arm.condition_span = span;
                                }
                                else_arms[else_arm_count] = Some(arm);
                                else_arm_count += 1;
                                if arm.condition.is_none() {
                                    break;
                                }
                            }
                            let condition = ConditionalLoopControl {
                                condition: &self.source[condition_span.start..condition_span.end],
                                condition_span,
                            };
                            let this_control_order = control_order;
                            control_order += 1;
                            if primary.action_count != 0 || else_arm_count != 0 {
                                if nested_conditional_block_count
                                    == MAX_NESTED_LOOP_CONDITIONAL_BLOCKS
                                {
                                    let error_token = probe.peek()?;
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyNestedLoopConditionalBlocks,
                                        error_token,
                                    ));
                                }
                                nested_conditional_blocks[nested_conditional_block_count] =
                                    Some(NestedLoopConditionalBlock {
                                        condition: &self.source
                                            [condition_span.start..condition_span.end],
                                        condition_span,
                                        actions: primary.actions,
                                        action_count: primary.action_count,
                                        terminal: primary.terminal,
                                        else_arms,
                                        else_arm_count,
                                    });
                                nested_conditional_block_action_indices
                                    [nested_conditional_block_count] = action_count;
                                nested_conditional_block_control_orders
                                    [nested_conditional_block_count] = this_control_order;
                                nested_conditional_block_count += 1;
                                continue;
                            }
                            if let NestedLoopUnconditionalControl::Continue(control_target) =
                                primary.terminal
                            {
                                if conditional_continue_count
                                    == MAX_NESTED_LOOP_CONDITIONAL_CONTINUES
                                {
                                    let error_token = probe.peek()?;
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyNestedLoopConditionalContinues,
                                        error_token,
                                    ));
                                }
                                conditional_continues[conditional_continue_count] = Some(condition);
                                conditional_continue_action_indices[conditional_continue_count] =
                                    action_count;
                                conditional_continue_control_orders[conditional_continue_count] =
                                    this_control_order;
                                conditional_continue_targets[conditional_continue_count] =
                                    control_target;
                                conditional_continue_count += 1;
                                continue;
                            }
                            if let NestedLoopUnconditionalControl::Return(return_value) =
                                primary.terminal
                            {
                                if conditional_return_count == MAX_NESTED_LOOP_CONDITIONAL_RETURNS {
                                    let error_token = probe.peek()?;
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyNestedLoopConditionalReturns,
                                        error_token,
                                    ));
                                }
                                conditional_returns[conditional_return_count] =
                                    Some(ConditionalReturn {
                                        condition: condition.condition,
                                        condition_span,
                                        value: return_value.value,
                                        value_span: return_value.value_span,
                                    });
                                conditional_return_action_indices[conditional_return_count] =
                                    action_count;
                                conditional_return_control_orders[conditional_return_count] =
                                    this_control_order;
                                conditional_return_count += 1;
                                continue;
                            }
                            if conditional_break_count == MAX_NESTED_LOOP_CONDITIONAL_BREAKS {
                                let error_token = probe.peek()?;
                                return Err(probe.error(
                                    ParseErrorKind::TooManyNestedLoopConditionalBreaks,
                                    error_token,
                                ));
                            }
                            let NestedLoopUnconditionalControl::Break(control_target) =
                                primary.terminal
                            else {
                                let error_token = probe.peek()?;
                                return Err(probe.error(ParseErrorKind::ExpectedBody, error_token));
                            };
                            conditional_breaks[conditional_break_count] = Some(condition);
                            conditional_break_action_indices[conditional_break_count] =
                                action_count;
                            conditional_break_control_orders[conditional_break_count] =
                                this_control_order;
                            conditional_break_targets[conditional_break_count] = control_target;
                            conditional_break_count += 1;
                            continue;
                        }
                        if action_count == MAX_NESTED_LOOP_ACTIONS {
                            return Err(probe.error(ParseErrorKind::TooManyNestedLoopActions, next));
                        }
                        let action = if let Some(local) = probe.local_record()? {
                            ConditionalLoopAction::Local(local)
                        } else {
                            let assignment_name = probe.peek()?;
                            if let Some(assignment) = probe.assignment_record()? {
                                if assignment_count == MAX_LOOP_ASSIGNMENTS {
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyLoopAssignments,
                                        assignment_name,
                                    ));
                                }
                                assignment_count += 1;
                                ConditionalLoopAction::Assignment(assignment)
                            } else if let Some(expression) = probe.expression_statement_record()? {
                                ConditionalLoopAction::Expression(expression)
                            } else {
                                return Err(probe.error(ParseErrorKind::ExpectedBody, next));
                            }
                        };
                        actions[action_count] = Some(action);
                        action_count += 1;
                    }
                    operations[operation_count] = Some(
                        if entry_condition.is_none()
                            && action_count == 0
                            && unconditional_control_count == 1
                            && matches!(
                                unconditional_controls[0],
                                Some(NestedLoopUnconditionalControl::Break(
                                    NestedLoopControlTarget::Inner
                                ))
                            )
                            && conditional_break_count == 0
                            && conditional_continue_count == 0
                            && conditional_return_count == 0
                        {
                            LoopOperation::NestedUnitLoop
                        } else {
                            if nested_block_count == MAX_NESTED_LOOP_BLOCKS {
                                return Err(probe.error(
                                    ParseErrorKind::TooManyNestedLoopBlocks,
                                    probe.lookahead,
                                ));
                            }
                            nested_blocks[nested_block_count] = Some(NestedLoopBlock {
                                label: inner_label,
                                entry_condition,
                                actions,
                                action_count,
                                conditional_blocks: nested_conditional_blocks,
                                conditional_block_action_indices:
                                    nested_conditional_block_action_indices,
                                conditional_block_control_orders:
                                    nested_conditional_block_control_orders,
                                conditional_block_count: nested_conditional_block_count,
                                unconditional_controls,
                                unconditional_control_action_indices,
                                unconditional_control_orders,
                                unconditional_control_count,
                                conditional_breaks,
                                conditional_break_action_indices,
                                conditional_break_control_orders,
                                conditional_break_targets,
                                conditional_break_count,
                                conditional_continues,
                                conditional_continue_action_indices,
                                conditional_continue_control_orders,
                                conditional_continue_targets,
                                conditional_continue_count,
                                conditional_returns,
                                conditional_return_action_indices,
                                conditional_return_control_orders,
                                conditional_return_count,
                            });
                            let index = nested_block_count;
                            nested_block_count += 1;
                            LoopOperation::NestedBlock(index)
                        },
                    );
                    operation_count += 1;
                    continue;
                }
                if next.is_some_and(|token| token.text == "if") {
                    probe.take()?;
                    let (condition_span, _) =
                        probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
                    let mut actions = [None; MAX_CONDITIONAL_LOOP_ACTIONS];
                    let mut action_count = 0usize;
                    let (control, terminal) = loop {
                        let next = probe.peek()?;
                        if next.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                            probe.take()?;
                            break (None, None);
                        }
                        if next.is_some_and(|token| {
                            matches!(token.text, "break" | "continue" | "return")
                        }) {
                            let control = probe.take()?.ok_or_else(|| {
                                probe.error(ParseErrorKind::ExpectedBody, probe.lookahead)
                            })?;
                            let terminal = if control.text == "return" {
                                let (value, value_span) = probe.return_value()?;
                                ConditionalLoopTerminal::Return(LoopReturn { value, value_span })
                            } else {
                                probe.matching_loop_control_label(label)?;
                                let semicolon = probe.take()?;
                                if !semicolon
                                    .is_some_and(|token| token.kind == TokenKind::Semicolon)
                                {
                                    return Err(
                                        probe.error(ParseErrorKind::ExpectedSemicolon, semicolon)
                                    );
                                }
                                if control.text == "break" {
                                    ConditionalLoopTerminal::Break
                                } else {
                                    ConditionalLoopTerminal::Continue
                                }
                            };
                            break (Some(control), Some(terminal));
                        }
                        if action_count == MAX_CONDITIONAL_LOOP_ACTIONS {
                            return Err(
                                probe.error(ParseErrorKind::TooManyConditionalLoopActions, next)
                            );
                        }
                        let action = if let Some(local) = probe.local_record()? {
                            ConditionalLoopAction::Local(local)
                        } else {
                            let assignment_name = probe.peek()?;
                            if let Some(assignment) = probe.assignment_record()? {
                                if assignment_count == MAX_LOOP_ASSIGNMENTS {
                                    return Err(probe.error(
                                        ParseErrorKind::TooManyLoopAssignments,
                                        assignment_name,
                                    ));
                                }
                                assignment_count += 1;
                                ConditionalLoopAction::Assignment(assignment)
                            } else if let Some(expression) = probe.expression_statement_record()? {
                                ConditionalLoopAction::Expression(expression)
                            } else {
                                return Err(probe.error(ParseErrorKind::ExpectedBody, next));
                            }
                        };
                        actions[action_count] = Some(action);
                        action_count += 1;
                    };
                    if control.is_some() {
                        let close = probe.take()?;
                        if !close.is_some_and(|token| token.kind == TokenKind::CloseBrace) {
                            return Err(
                                probe.error(ParseErrorKind::UnexpectedClosingDelimiter, close)
                            );
                        }
                    }
                    let else_arm_start = conditional_else_arm_count;
                    while probe.peek()?.is_some_and(|token| token.text == "else") {
                        probe.take()?;
                        if conditional_else_arm_count == MAX_CONDITIONAL_LOOP_ELSE_ARMS {
                            return Err(probe.error(
                                ParseErrorKind::TooManyConditionalLoopElseArms,
                                probe.lookahead,
                            ));
                        }
                        let (arm_condition, arm_condition_span) =
                            if probe.peek()?.is_some_and(|token| token.text == "if") {
                                probe.take()?;
                                let (span, _) =
                                    probe.delimited_until("{", ParseErrorKind::ExpectedBody)?;
                                (Some(&self.source[span.start..span.end]), span)
                            } else {
                                let open = probe.take()?;
                                if !open.is_some_and(|token| token.kind == TokenKind::OpenBrace) {
                                    return Err(probe.error(ParseErrorKind::ExpectedBody, open));
                                }
                                (None, Span { start: 0, end: 0 })
                            };
                        let mut arm = probe.conditional_loop_arm(&mut assignment_count, label)?;
                        arm.condition = arm_condition;
                        arm.condition_span = arm_condition_span;
                        conditional_else_arms[conditional_else_arm_count] = Some(arm);
                        conditional_else_arm_count += 1;
                        if arm.condition.is_none() {
                            break;
                        }
                    }
                    let else_arm_count = conditional_else_arm_count - else_arm_start;
                    let else_arm = (else_arm_count != 0).then_some(else_arm_start);
                    let conditional = ConditionalLoopControl {
                        condition: &self.source[condition_span.start..condition_span.end],
                        condition_span,
                    };
                    operations[operation_count] =
                        Some(if action_count != 0 || else_arm.is_some() {
                            conditional_blocks[conditional_block_count] =
                                Some(ConditionalLoopBlock {
                                    condition: conditional.condition,
                                    condition_span: conditional.condition_span,
                                    actions,
                                    action_count,
                                    terminal,
                                    else_arm,
                                    else_arm_count,
                                });
                            let index = conditional_block_count;
                            conditional_block_count += 1;
                            LoopOperation::ConditionalBlock(index)
                        } else if control.is_some_and(|control| control.text == "break") {
                            LoopOperation::ConditionalBreak(conditional)
                        } else if control.is_some_and(|control| control.text == "continue") {
                            LoopOperation::ConditionalContinue(conditional)
                        } else {
                            let Some(ConditionalLoopTerminal::Return(LoopReturn {
                                value,
                                value_span,
                            })) = terminal
                            else {
                                return Err(
                                    probe.error(ParseErrorKind::ExpectedInitializer, control)
                                );
                            };
                            LoopOperation::ConditionalReturn(ConditionalReturn {
                                condition: conditional.condition,
                                condition_span: conditional.condition_span,
                                value,
                                value_span,
                            })
                        });
                    operation_count += 1;
                    continue;
                }
                if next.is_some_and(|token| matches!(token.text, "break" | "continue" | "return")) {
                    let control = probe.take()?.ok_or_else(|| {
                        probe.error(ParseErrorKind::ExpectedBody, probe.lookahead)
                    })?;
                    if control.text == "return" {
                        let (value, value_span) = probe.return_value()?;
                        operations[operation_count] =
                            Some(LoopOperation::Return(LoopReturn { value, value_span }));
                    } else {
                        probe.matching_loop_control_label(label)?;
                        let semicolon = probe.take()?;
                        if !semicolon.is_some_and(|token| token.kind == TokenKind::Semicolon) {
                            return Err(probe.error(ParseErrorKind::ExpectedSemicolon, semicolon));
                        }
                        operations[operation_count] = Some(if control.text == "break" {
                            LoopOperation::Break
                        } else {
                            LoopOperation::Continue
                        });
                    }
                    operation_count += 1;
                    continue;
                }
                if let Some(local) = probe.local_record()? {
                    operations[operation_count] = Some(LoopOperation::Local(local));
                    operation_count += 1;
                    continue;
                }
                let assignment_name = probe.peek()?;
                if let Some(assignment) = probe.assignment_record()? {
                    if assignment_count == MAX_LOOP_ASSIGNMENTS {
                        return Err(
                            probe.error(ParseErrorKind::TooManyLoopAssignments, assignment_name)
                        );
                    }
                    operations[operation_count] = Some(LoopOperation::Assignment(assignment));
                    operation_count += 1;
                    assignment_count += 1;
                    continue;
                }
                if let Some(expression) = probe.expression_statement_record()? {
                    operations[operation_count] = Some(LoopOperation::Expression(expression));
                    operation_count += 1;
                    continue;
                }
                let name = probe.peek()?;
                return Err(probe.error(ParseErrorKind::ExpectedIdentifier, name));
            }
            if body.while_loop_count == MAX_LOCALS {
                return Err(probe.error(ParseErrorKind::TooManyLocals, Some(loop_token)));
            }
            let loop_statement = WhileLoop {
                label,
                condition: (loop_token.text == "while")
                    .then_some(&self.source[condition_span.start..condition_span.end]),
                condition_span,
                operations,
                operation_count,
                assignment_count,
                conditional_blocks,
                conditional_block_count,
                conditional_else_arms,
                conditional_else_arm_count,
                nested_blocks,
                nested_block_count,
            };
            if !body.push_statement(BodyStatement::Loop(body.while_loop_count)) {
                return Err(probe.error(ParseErrorKind::TooManyLocals, Some(loop_token)));
            }
            body.while_loops[body.while_loop_count] = Some(loop_statement);
            body.while_loop_count += 1;
            self = probe;
        };
        let tail_end = self.source.trim_end().len();
        if let Some(tail) = tail {
            body.tail_span = Span {
                start: tail.span.start,
                end: tail_end,
            };
            body.tail_expression = &self.source[body.tail_span.start..body.tail_span.end];
        } else {
            body.tail_span = Span {
                start: tail_end,
                end: tail_end,
            };
            if let Some(BodyStatement::Expression(index)) = body.statements[..body.statement_count]
                .iter()
                .flatten()
                .next_back()
                .copied()
                && let Some(statement) = body.expression_statements[index].as_mut()
            {
                statement.terminal = true;
            }
            let last_loop_diverges = body.while_loops[..body.while_loop_count]
                .iter()
                .flatten()
                .next_back()
                .is_some_and(|loop_statement| {
                    loop_statement.condition.is_none()
                        && !loop_statement
                            .operations()
                            .iter()
                            .flatten()
                            .any(|operation| {
                                matches!(
                                    operation,
                                    LoopOperation::Break | LoopOperation::ConditionalBreak(_)
                                ) || matches!(
                                    operation,
                                    LoopOperation::ConditionalBlock(index)
                                        if loop_statement.conditional_blocks()[*index]
                                            .is_some_and(|block| {
                                                block.terminal
                                                    == Some(ConditionalLoopTerminal::Break)
                                            })
                                )
                            })
                });
            let exhaustive_chain_diverges = body.conditional_return_elses
                [..body.conditional_return_else_count]
                .iter()
                .flatten()
                .any(|conditional| conditional.else_value.is_some());
            if body.return_count != 0 || exhaustive_chain_diverges || last_loop_diverges {
                body.tail_expression = "";
                body.tail_diverges = true;
            } else {
                body.tail_expression = "()";
                body.implicit_unit = true;
            }
        }
        Ok(())
    }
}

impl<'source> Parser<'source> {
    pub const fn new(source: &'source str) -> Self {
        Self {
            source,
            lexer: Lexer::new(source),
            lookahead: None,
            configuration_target: None,
            configuration_features: None,
        }
    }

    pub(crate) const fn with_target_layout(mut self, target: crate::TargetLayout) -> Self {
        self.configuration_target = Some(target);
        self
    }

    fn lexical(error: LexError) -> ParseError {
        ParseError {
            kind: ParseErrorKind::Lexical(error),
            span: error.span,
        }
    }

    fn peek(&mut self) -> Result<Option<Token<'source>>, ParseError> {
        if self.lookahead.is_none() {
            self.lookahead = self.lexer.next_token().map_err(Self::lexical)?;
        }
        Ok(self.lookahead)
    }

    fn take(&mut self) -> Result<Option<Token<'source>>, ParseError> {
        if let Some(token) = self.lookahead.take() {
            Ok(Some(token))
        } else {
            self.lexer.next_token().map_err(Self::lexical)
        }
    }

    fn eof_span(&self) -> Span {
        Span {
            start: self.source.len(),
            end: self.source.len(),
        }
    }

    fn error(&self, kind: ParseErrorKind, token: Option<Token<'source>>) -> ParseError {
        ParseError {
            kind,
            span: token.map_or_else(|| self.eof_span(), |value| value.span),
        }
    }

    fn take_text(&mut self, text: &str) -> Result<Option<Token<'source>>, ParseError> {
        if self.peek()?.is_some_and(|token| token.text == text) {
            self.take()
        } else {
            Ok(None)
        }
    }

    fn identifier(&mut self) -> Result<Token<'source>, ParseError> {
        let token = self.take()?;
        match token {
            Some(value) if value.kind == TokenKind::Identifier => Ok(value),
            _ => Err(self.error(ParseErrorKind::ExpectedIdentifier, token)),
        }
    }

    fn local_trait_reference(&mut self) -> Result<Token<'source>, ParseError> {
        if let Some(absolute) = self.take_text("::")? {
            let root = self.named_identifier()?;
            if root.text != "core" {
                return Err(self.error(ParseErrorKind::UnsupportedTraitPath, Some(root)));
            }
            self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::ExpectedIdentifier)?;
            return self
                .core_trait_reference(absolute.span.start, true);
        }
        let first = self.peek()?;
        if let Some(first) = first.filter(|token| matches!(token.text, "self" | "crate")) {
            self.take()?;
            self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::ExpectedIdentifier)?;
            let member = self.named_identifier()?;
            return Ok(Token {
                span: Span {
                    start: first.span.start,
                    end: member.span.end,
                },
                ..member
            });
        }
        let name = self.named_identifier()?;
        if name.text == "core"
            && self.take_text("::")?.is_some()
            && !self.peek()?.is_some_and(|token| token.text == "<")
        {
            return self.core_trait_reference(name.span.start, false);
        }
        Ok(name)
    }

    fn core_trait_reference(
        &mut self,
        start: usize,
        absolute: bool,
    ) -> Result<Token<'source>, ParseError> {
        let namespace = self.named_identifier()?;
        if !matches!(namespace.text, "marker" | "clone") {
            return Err(self.error(ParseErrorKind::UnsupportedTraitPath, Some(namespace)));
        }
        self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::ExpectedIdentifier)?;
        let member = self.named_identifier()?;
        let text = match (namespace.text, member.text, absolute) {
            ("marker", "Sized", true) => SizedMarkerPath::AbsoluteCore.canonical_name(),
            ("marker", "Sized", false) => SizedMarkerPath::RelativeCore.canonical_name(),
            ("clone", "Clone", true) => "::core::clone::Clone",
            ("clone", "Clone", false) => "core::clone::Clone",
            _ => return Err(self.error(ParseErrorKind::UnsupportedTraitPath, Some(member))),
        };
        Ok(Token {
            text,
            span: Span {
                start,
                end: member.span.end,
            },
            ..member
        })
    }

    fn trait_reference_is_unqualified(&self, name: &str, span: Span) -> bool {
        !name.contains("::")
            && self
                .source
                .get(span.start..span.end)
                .is_some_and(|spelling| spelling.strip_prefix("r#").unwrap_or(spelling) == name)
    }

    fn validate_trait_reference_scope(
        &self,
        name: &str,
        span: Span,
        parameters: &[Option<&str>],
    ) -> Result<(), ParseError> {
        if parameters.contains(&Some(name)) && self.trait_reference_is_unqualified(name, span) {
            return Err(ParseError { kind: ParseErrorKind::TypeParameterUsedAsTrait, span });
        }
        Ok(())
    }

    fn validate_trait_bound_scopes(
        &self,
        bounds: &[Option<TraitImplementationWherePredicate<'source>>],
        parameters: &[Option<&str>],
    ) -> Result<(), ParseError> {
        for bound in bounds.iter().flatten() {
            self.validate_trait_reference_scope(bound.trait_name(), bound.trait_name_span(), parameters)?;
        }
        Ok(())
    }

    fn expect_kind(
        &mut self,
        kind: TokenKind,
        error: ParseErrorKind,
    ) -> Result<Token<'source>, ParseError> {
        let token = self.take()?;
        match token {
            Some(value) if value.kind == kind => Ok(value),
            _ => Err(self.error(error, token)),
        }
    }

    fn type_until(&mut self, terminators: &[TokenKind]) -> Result<TypeRef<'source>, ParseError> {
        self.scan_delimited_type(terminators, TypeScanMode::Plain)
    }

    fn scan_delimited_type(
        &mut self,
        terminators: &[TokenKind],
        mode: TypeScanMode<'_>,
    ) -> Result<TypeRef<'source>, ParseError> {
        let terminator_text = match mode {
            TypeScanMode::UntilText(text) => Some(text),
            TypeScanMode::Return | TypeScanMode::MethodReturn => Some("where"),
            _ => None,
        };
        let is_terminator = |token: Token<'source>| {
            terminators.contains(&token.kind) || terminator_text == Some(token.text)
        };
        let Some(first) = self.peek()? else {
            return Err(self.error(ParseErrorKind::ExpectedType, None));
        };
        if is_terminator(first) {
            return Err(self.error(ParseErrorKind::ExpectedType, Some(first)));
        }
        let start = first.span.start;
        let mut end = start;
        let mut angle_depth = 0usize;
        let mut delimiter_depth = 0usize;
        let mut brace_depth = 0usize;
        let mut bracket_depth = 0usize;
        let diagnose_tuple_alias_close =
            matches!(mode, TypeScanMode::TupleAlias) && first.kind == TokenKind::OpenParen;
        let mut tuple_element_start = false;
        let field_separator_error = match mode {
            TypeScanMode::NamedField(error) => Some(error),
            _ => None,
        };
        let mut nested_argument_separator_error = match mode {
            TypeScanMode::NamedField(_) => Some(ParseErrorKind::ExpectedNestedFieldTypeArgumentSeparator),
            TypeScanMode::Parameter => Some(ParseErrorKind::ExpectedNestedParameterTypeArgumentSeparator),
            TypeScanMode::ReferenceAlias => {
                Some(ParseErrorKind::ExpectedNestedReferenceAliasTypeArgumentSeparator)
            }
            TypeScanMode::TupleAlias if diagnose_tuple_alias_close => {
                Some(ParseErrorKind::ExpectedNestedTupleAliasTypeArgumentSeparator)
            }
            TypeScanMode::Return => Some(ParseErrorKind::ExpectedNestedReturnTypeArgumentSeparator),
            TypeScanMode::MethodReturn => Some(ParseErrorKind::ExpectedNestedMethodReturnTypeArgumentSeparator),
            _ => None,
        };
        let mut tuple_group_depth = 0usize;
        let mut previous_kind = None;
        let mut previous_is_type_name = false;
        let mut nested_named_type = false;
        loop {
            let tuple_open = diagnose_tuple_alias_close
                && delimiter_depth != 0
                && angle_depth == 0
                && bracket_depth == 0;
            let Some(token) = self.peek()? else {
                if matches!(mode, TypeScanMode::Return) && angle_depth == 0 && delimiter_depth == 0 {
                    break;
                }
                let kind = if tuple_open {
                    ParseErrorKind::ExpectedTupleAliasClose
                } else {
                    ParseErrorKind::UnterminatedDelimiter
                };
                return Err(self.error(kind, None));
            };
            if tuple_open {
                if matches!(token.kind, TokenKind::Semicolon | TokenKind::CloseBracket) {
                    return Err(self.error(ParseErrorKind::ExpectedTupleAliasClose, Some(token)));
                }
                if self.type_alias_followed_by_item(end, token) {
                    return Err(ParseError {
                        kind: ParseErrorKind::ExpectedTupleAliasClose,
                        span: Span { start: end, end },
                    });
                }
            }
            let outer_tuple = tuple_open && delimiter_depth == 1;
            if outer_tuple && tuple_element_start {
                // Look ahead from the start of an element, keeping qualified names together.
                let mut lexer = self.lexer.clone();
                if take_tuple_alias_element_name(token, &mut lexer).map_err(Self::lexical)?.is_some()
                    && let Some(next) = lexer.next_token().map_err(Self::lexical)?
                    && let Some(span) =
                        take_tuple_alias_element_name(next, &mut lexer).map_err(Self::lexical)?
                {
                    return Err(ParseError { kind: ParseErrorKind::ExpectedTupleAliasSeparator, span });
                }
            }
            tuple_element_start = token.span.start == start
                || (outer_tuple && token.kind == TokenKind::Comma);

            if angle_depth == 0 && delimiter_depth == 0 {
                if is_terminator(token) {
                    break;
                }
                // A name followed by a single colon starts another named field at this level.
                if let Some(error) = field_separator_error
                    && brace_depth == 0
                    && end != start
                    && token.value_identifier().is_some_and(|name| name.text != "_")
                    && self
                        .lexer
                        .clone()
                        .next_token()
                        .map_err(Self::lexical)?
                        .is_some_and(|next| next.kind == TokenKind::Colon)
                {
                    return Err(self.error(error, Some(token)));
                }
            }
            if let Some(error) = nested_argument_separator_error
                && delimiter_depth == tuple_group_depth
                && nested_named_type
                && matches!((token.text, angle_depth), (">", 2) | (">>", 3))
            {
                let mut lexer = self.lexer.clone();
                if let Some(next) = lexer.next_token().map_err(Self::lexical)?
                    && next.value_identifier().is_some()
                    && !lexer.next_token().map_err(Self::lexical)?
                        .is_some_and(|after| after.kind == TokenKind::Colon)
                {
                    return Err(self.error(error, Some(next)));
                }
            }
            match token.text {
                "<" => {
                    if angle_depth == 1 {
                        // A named type can end here. A binder such as for<'a> cannot.
                        nested_named_type =
                            delimiter_depth == tuple_group_depth && previous_is_type_name;
                    }
                    angle_depth = angle_depth.saturating_add(1);
                }
                ">" if angle_depth != 0 => angle_depth -= 1,
                ">>" if angle_depth != 0 => angle_depth = angle_depth.saturating_sub(2),
                _ => {}
            }
            match token.kind {
                TokenKind::OpenBrace => {
                    if field_separator_error.is_some() {
                        brace_depth += 1;
                    }
                    // Braced const arguments may contain comparison operators.
                    nested_argument_separator_error = None;
                }
                TokenKind::CloseBrace if brace_depth != 0 => brace_depth -= 1,
                TokenKind::OpenBracket if diagnose_tuple_alias_close => {
                    bracket_depth += 1;
                    delimiter_depth += 1;
                }
                TokenKind::CloseBracket if diagnose_tuple_alias_close && bracket_depth != 0 => {
                    bracket_depth -= 1;
                    delimiter_depth = delimiter_depth.saturating_sub(1);
                }
                TokenKind::OpenParen | TokenKind::OpenBracket => {
                    // Only parentheses at a tuple element boundary group its type.
                    if diagnose_tuple_alias_close
                        && token.kind == TokenKind::OpenParen
                        && angle_depth == 0
                        && delimiter_depth == tuple_group_depth
                        && (delimiter_depth == 0
                            || matches!(previous_kind, Some(TokenKind::OpenParen | TokenKind::Comma)))
                    {
                        tuple_group_depth += 1;
                    }
                    delimiter_depth = delimiter_depth.saturating_add(1);
                }
                TokenKind::CloseParen | TokenKind::CloseBracket if delimiter_depth != 0 => {
                    if delimiter_depth == tuple_group_depth {
                        tuple_group_depth -= 1;
                    }
                    delimiter_depth -= 1;
                }
                _ => {}
            }
            previous_kind = Some(token.kind);
            previous_is_type_name = nested_argument_separator_error.is_some()
                && token.value_identifier().is_some_and(|name| name.text != "_");
            end = token.span.end;
            self.take()?;
        }
        let text = self.source[start..end].trim_end();
        Ok(TypeRef {
            text,
            span: Span {
                start,
                end: start + text.len(),
            },
        })
    }

    fn type_until_kind_or_text(
        &mut self,
        terminator_kind: TokenKind,
        terminator_text: &str,
    ) -> Result<TypeRef<'source>, ParseError> {
        self.type_until_kinds_or_text(&[terminator_kind], terminator_text)
    }

    fn type_until_kinds_or_text(
        &mut self,
        terminator_kinds: &[TokenKind],
        terminator_text: &str,
    ) -> Result<TypeRef<'source>, ParseError> {
        self.scan_delimited_type(terminator_kinds, TypeScanMode::UntilText(terminator_text))
    }

    fn type_until_text(&mut self, terminator: &str) -> Result<TypeRef<'source>, ParseError> {
        let Some(first) = self.peek()? else {
            return Err(self.error(ParseErrorKind::ExpectedType, None));
        };
        if first.text == terminator {
            return Err(self.error(ParseErrorKind::ExpectedType, Some(first)));
        }
        let start = first.span.start;
        let mut end = start;
        let mut angle_depth = 0usize;
        let mut delimiters = [TokenKind::OpenParen; 64];
        let mut delimiter_depth = 0usize;
        loop {
            let Some(token) = self.peek()? else {
                return Err(self.error(ParseErrorKind::UnterminatedDelimiter, None));
            };
            if angle_depth == 0 && delimiter_depth == 0 && token.text == terminator {
                break;
            }
            match token.text {
                "<" => angle_depth = angle_depth.saturating_add(1),
                ">" if angle_depth != 0 => angle_depth -= 1,
                ">>" if angle_depth != 0 => angle_depth = angle_depth.saturating_sub(2),
                _ => {}
            }
            let open = match token.kind {
                TokenKind::OpenParen => Some(TokenKind::OpenParen),
                TokenKind::OpenBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(open) = open {
                if delimiter_depth == delimiters.len() {
                    return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(token)));
                }
                delimiters[delimiter_depth] = open;
                delimiter_depth += 1;
            }
            let expected = match token.kind {
                TokenKind::CloseParen => Some(TokenKind::OpenParen),
                TokenKind::CloseBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(expected) = expected {
                if delimiter_depth == 0 || delimiters[delimiter_depth - 1] != expected {
                    return Err(self.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token)));
                }
                delimiter_depth -= 1;
            }
            end = token.span.end;
            self.take()?;
        }
        if angle_depth != 0 || delimiter_depth != 0 {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::UnterminatedDelimiter, token));
        }
        let text = self.source[start..end].trim_end();
        Ok(TypeRef {
            text,
            span: Span {
                start,
                end: start + text.len(),
            },
        })
    }

    fn type_until_comma_or_generic_close(
        &mut self,
        mut diagnose_trait_argument_separator: bool,
    ) -> Result<(TypeRef<'source>, bool), ParseError> {
        let Some(first) = self.peek()? else {
            return Err(self.error(ParseErrorKind::ExpectedType, None));
        };
        if first.text == "," || first.text == ">" || first.text == ">>" {
            return Err(self.error(ParseErrorKind::ExpectedType, Some(first)));
        }
        let start = first.span.start;
        let mut end = start;
        let mut angle_depth = 0usize;
        let mut delimiters = [TokenKind::OpenParen; MAX_DELIMITER_DEPTH];
        let mut delimiter_depth = 0usize;
        let mut consumed_generic_close = false;
        let mut previous_is_type_name = false;
        let mut inside_named_application = false;
        loop {
            let token = self
                .peek()?
                .ok_or_else(|| self.error(ParseErrorKind::UnterminatedDelimiter, None))?;
            if delimiter_depth == 0 {
                if angle_depth == 0 && matches!(token.text, "," | ">" | ">>") {
                    break;
                }
                if angle_depth == 1 && token.text == ">>" {
                    end = token.span.start + 1;
                    self.take()?;
                    consumed_generic_close = true;
                    break;
                }
                if diagnose_trait_argument_separator
                    && inside_named_application
                    && matches!((token.text, angle_depth), (">", 1) | (">>", 2))
                    && let Some(next) = self.lexer.clone().next_token().map_err(Self::lexical)?
                    && next.value_identifier().is_some()
                {
                    return Err(self.error(ParseErrorKind::ExpectedNestedTraitArgumentSeparator, Some(next)));
                }
            }
            match token.text {
                "<" => {
                    if angle_depth == 0 {
                        // A named application can end a type argument. A binder such as
                        // for<'a> or the leading angle of a qualified type cannot.
                        inside_named_application = delimiter_depth == 0 && previous_is_type_name;
                    }
                    angle_depth += 1;
                }
                ">" if angle_depth != 0 => angle_depth -= 1,
                ">>" if angle_depth > 1 => angle_depth -= 2,
                _ => {}
            }
            match token.kind {
                open @ (TokenKind::OpenParen | TokenKind::OpenBracket) => {
                    let slot = delimiters.get_mut(delimiter_depth).ok_or_else(|| {
                        self.error(ParseErrorKind::NestingLimitExceeded, Some(token))
                    })?;
                    *slot = open;
                    delimiter_depth += 1;
                }
                close @ (TokenKind::CloseParen | TokenKind::CloseBracket) => {
                    let open = if close == TokenKind::CloseParen {
                        TokenKind::OpenParen
                    } else {
                        TokenKind::OpenBracket
                    };
                    if delimiter_depth == 0 || delimiters[delimiter_depth - 1] != open {
                        return Err(
                            self.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token))
                        );
                    }
                    delimiter_depth -= 1;
                }
                _ => {}
            }
            // Braced const arguments may contain comparison operators.
            if token.kind == TokenKind::OpenBrace {
                diagnose_trait_argument_separator = false;
            }
            previous_is_type_name = token.value_identifier().is_some_and(|name| name.text != "_");
            end = token.span.end;
            self.take()?;
        }
        let text = self.source[start..end].trim_end();
        Ok((
            TypeRef {
                text,
                span: Span {
                    start,
                    end: start + text.len(),
                },
            },
            consumed_generic_close,
        ))
    }

    fn source_trait_arguments(
        &mut self,
    ) -> Result<
        (
            [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
            usize,
            bool,
        ),
        ParseError,
    > {
        let mut arguments = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut count = 0usize;
        let separator = self.take_text("::")?;
        if self.take_text("<")?.is_none() {
            if let Some(separator) = separator {
                return Err(self.error(ParseErrorKind::UnsupportedTraitPath, Some(separator)));
            }
            return Ok((arguments, count, false));
        }
        loop {
            let next = self.peek()?;
            if let Some(close) = next.filter(|token| matches!(token.text, ">" | ">>")) {
                self.take()?;
                return Ok((arguments, count, close.text == ">>"));
            }
            if count == MAX_SOURCE_TRAIT_ARGUMENTS {
                return Err(self.error(ParseErrorKind::TooManyGenericArguments, next));
            }
            if next.is_none() {
                return Err(self.error(ParseErrorKind::UnterminatedDelimiter, None));
            }
            let (argument, consumed_generic_close) = self.type_until_comma_or_generic_close(true)?;
            arguments[count] = Some(argument);
            count += 1;
            if consumed_generic_close {
                return Ok((arguments, count, false));
            }
            if self.take_text(",")?.is_some() {
                continue;
            }
            let close = self.take()?;
            if !close.is_some_and(|token| token.text == ">" || token.text == ">>") {
                return Err(self.error(ParseErrorKind::UnterminatedDelimiter, close));
            }
            return Ok((arguments, count, close.unwrap().text == ">>"));
        }
    }

    fn initializer(&mut self) -> Result<(&'source str, Span), ParseError> {
        let initializer = self.initializer_until(&[TokenKind::Semicolon], ParseErrorKind::ExpectedSemicolon)?;
        self.take()?;
        Ok(initializer)
    }

    fn initializer_until(
        &mut self,
        terminators: &[TokenKind],
        missing_terminator: ParseErrorKind,
    ) -> Result<(&'source str, Span), ParseError> {
        let Some(first) = self.peek()? else {
            return Err(self.error(ParseErrorKind::ExpectedInitializer, None));
        };
        if terminators.contains(&first.kind) {
            return Err(self.error(ParseErrorKind::ExpectedInitializer, Some(first)));
        }
        let start = first.span.start;
        let mut end = start;
        let mut delimiters = [TokenKind::OpenParen; 64];
        let mut depth = 0usize;
        loop {
            let Some(token) = self.peek()? else {
                return Err(self.error(missing_terminator, None));
            };
            if depth == 0 && terminators.contains(&token.kind) {
                let text = self.source[start..end].trim_end();
                return Ok((
                    text,
                    Span {
                        start,
                        end: start + text.len(),
                    },
                ));
            }
            let open = match token.kind {
                TokenKind::OpenParen => Some(TokenKind::OpenParen),
                TokenKind::OpenBrace => Some(TokenKind::OpenBrace),
                TokenKind::OpenBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(open) = open {
                if depth == delimiters.len() {
                    return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(token)));
                }
                delimiters[depth] = open;
                depth += 1;
            }
            let expected = match token.kind {
                TokenKind::CloseParen => Some(TokenKind::OpenParen),
                TokenKind::CloseBrace => Some(TokenKind::OpenBrace),
                TokenKind::CloseBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(expected) = expected {
                if depth == 0 || delimiters[depth - 1] != expected {
                    return Err(self.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token)));
                }
                depth -= 1;
            }
            end = token.span.end;
            self.take()?;
        }
    }

    fn body(&mut self) -> Result<Span, ParseError> {
        let open = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedBody)?;
        self.delimited_group(open)
    }

    fn delimited_group(&mut self, open: Token<'source>) -> Result<Span, ParseError> {
        let mut delimiters = [TokenKind::OpenBrace; MAX_DELIMITER_DEPTH];
        delimiters[0] = open.kind;
        let mut depth = 1usize;
        while let Some(token) = self.take()? {
            let matching_open = match token.kind {
                TokenKind::OpenParen => Some(TokenKind::OpenParen),
                TokenKind::OpenBrace => Some(TokenKind::OpenBrace),
                TokenKind::OpenBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(kind) = matching_open {
                if depth == delimiters.len() {
                    return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(token)));
                }
                delimiters[depth] = kind;
                depth += 1;
                continue;
            }
            let expected = match token.kind {
                TokenKind::CloseParen => Some(TokenKind::OpenParen),
                TokenKind::CloseBrace => Some(TokenKind::OpenBrace),
                TokenKind::CloseBracket => Some(TokenKind::OpenBracket),
                _ => None,
            };
            if let Some(expected) = expected {
                if delimiters[depth - 1] != expected {
                    return Err(self.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token)));
                }
                depth -= 1;
                if depth == 0 {
                    return Ok(Span {
                        start: open.span.start,
                        end: token.span.end,
                    });
                }
            }
        }
        Err(self.error(ParseErrorKind::UnterminatedDelimiter, None))
    }

    fn parameter_groups(&mut self) -> Result<(usize, Option<Token<'source>>), ParseError> {
        let mut groups = 0;
        let mut first = None;
        while let Some(opening) = self.take_text("(")? {
            if groups == MAX_DELIMITER_DEPTH {
                return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(opening)));
            }
            first.get_or_insert(opening);
            groups += 1;
        }
        Ok((groups, first))
    }

    fn parameter_after_name(
        &mut self,
        name: Token<'source>,
        groups: usize,
    ) -> Result<Parameter<'source>, ParseError> {
        for _ in 0..groups {
            self.expect_kind(TokenKind::CloseParen, ParseErrorKind::UnterminatedDelimiter)?;
        }
        self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedParameterSeparator)?;
        let ty = self.scan_delimited_type(
            &[TokenKind::Comma, TokenKind::CloseParen],
            TypeScanMode::Parameter,
        )?;
        Ok(Parameter {
            name: name.text,
            span: Span {
                start: name.span.start,
                end: ty.span.end,
            },
            ty,
        })
    }

    fn external_function_abi(&mut self) -> Result<FunctionAbi, ParseError> {
        let token = self.take()?;
        let abi = match token.and_then(string_literal_name) {
            Some("Rust") => FunctionAbi::Rust,
            Some("C") => FunctionAbi::C,
            _ => return Err(self.error(ParseErrorKind::UnsupportedAbi, token)),
        };
        let keyword = self.take()?;
        if !keyword.is_some_and(|token| token.text == "fn") {
            return Err(self.error(ParseErrorKind::ExpectedItem, keyword));
        }
        Ok(abi)
    }

    fn foreign_c_function(&mut self) -> Result<ForeignCFunction<'source>, ParseError> {
        let error = ParseErrorKind::UnsupportedForeignCDeclaration;
        for qualifier in ["safe", "fn"] {
            let token = self.take()?;
            if !token.is_some_and(|token| token.text == qualifier) {
                return Err(self.error(error, token));
            }
        }
        let name = self.named_identifier()?;
        self.expect_kind(TokenKind::OpenParen, error)?;
        self.expect_kind(TokenKind::CloseParen, error)?;
        self.expect_kind(TokenKind::Arrow, error)?;
        let return_type = self.type_until(&[TokenKind::Semicolon, TokenKind::CloseBrace])?;
        self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
        self.expect_kind(TokenKind::CloseBrace, error)?;
        Ok(ForeignCFunction { name: name.text, name_span: name.span, return_type })
    }

    fn function_generic_parameters(&mut self) -> Result<&'source str, ParseError> {
        let Some(opening) = self.take_text("<")? else {
            return Ok("");
        };
        let invalid = ParseErrorKind::UnsupportedFunctionGenericParameter;
        let lifetime_name = |token: Token<'source>| {
            token.lifetime_identifier().filter(|name| !matches!(*name, "static" | "_"))
        };
        let mut names = [None; 8];
        let mut seen_const = false;
        for index in 0..names.len() {
            let parameter = self.take()?;
            let (name, lifetime) = if parameter.is_some_and(|token| token.text == "const") {
                seen_const = true;
                let name = self.named_identifier()?;
                self.expect_kind(TokenKind::Colon, invalid)?;
                let ty = self.take()?;
                if !ty.is_some_and(|token| {
                    crate::IntegerType::from_name(token.text).is_some()
                        || matches!(token.text, "bool" | "char")
                }) {
                    return Err(self.error(ParseErrorKind::UnsupportedConstGenericParameterType, ty));
                }
                (name.text, false)
            } else {
                let name = parameter.and_then(lifetime_name)
                    .filter(|_| !seen_const)
                    .ok_or_else(|| self.error(invalid, parameter))?;
                (name, true)
            };
            if names[..index].contains(&Some((name, lifetime))) {
                return Err(self.error(ParseErrorKind::DuplicateFunctionGenericParameter, parameter));
            }
            names[index] = Some((name, lifetime));
            if let Some(close) = self.take_text(">")? {
                return Ok(&self.source[opening.span.end..close.span.start]);
            }
            let separator = self.take()?;
            if !separator.is_some_and(|token| token.kind == TokenKind::Comma) {
                let error = if separator.is_some_and(|token| {
                    token.text == "const" || (!seen_const && lifetime_name(token).is_some())
                }) {
                    ParseErrorKind::ExpectedFunctionGenericParameterSeparator
                } else {
                    invalid
                };
                return Err(self.error(error, separator));
            }
            if let Some(close) = self.take_text(">")? {
                return Ok(&self.source[opening.span.end..close.span.start]);
            }
        }
        let parameter = self.peek()?;
        Err(self.error(ParseErrorKind::TooManyFunctionGenericParameters, parameter))
    }

    fn function<const MAX_PARAMETERS: usize>(
        &mut self,
        public: bool,
        constant: bool,
        unsafe_function: bool,
        abi: FunctionAbi,
        no_mangle: bool,
        naked: bool,
    ) -> Result<Function<'source, MAX_PARAMETERS>, ParseError> {
        self.require_declaration_name(TokenKind::OpenParen, ParseErrorKind::ExpectedFunctionName)?;
        let name = self.value_identifier()?;
        let generic_parameters = self.function_generic_parameters()?;
        self.expect_kind(
            TokenKind::OpenParen,
            ParseErrorKind::ExpectedFunctionParameterListOpen,
        )?;
        let mut parameters = [None; MAX_PARAMETERS];
        let mut parameter_count = 0usize;
        if self
            .peek()?
            .is_some_and(|token| token.kind != TokenKind::CloseParen)
        {
            loop {
                let enabled = self.cfg_attributes_enabled()?;
                if enabled && parameter_count == MAX_PARAMETERS {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::TooManyParameters, token));
                }
                let (groups, _) = self.parameter_groups()?;
                let name = self.value_identifier()?;
                let parameter = self.parameter_after_name(name, groups)?;
                if enabled {
                    parameters[parameter_count] = Some(parameter);
                    parameter_count += 1;
                }
                if self.take_text(",")?.is_some() {
                    if self
                        .peek()?
                        .is_some_and(|token| token.kind == TokenKind::CloseParen)
                    {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect_kind(
            TokenKind::CloseParen,
            ParseErrorKind::ExpectedFunctionParameterListClose,
        )?;
        let return_type = if self.take_text("->")?.is_some() {
            Some(
                self.scan_delimited_type(&[TokenKind::OpenBrace], TypeScanMode::Return)
                    .map_err(|mut error| {
                        if error.kind == ParseErrorKind::ExpectedType {
                            error.kind = ParseErrorKind::ExpectedFunctionReturnType;
                        }
                        error
                    })?,
            )
        } else {
            None
        };
        let (where_predicates, where_predicate_count) =
            self.where_predicates(ParseErrorKind::ExpectedType, None)?;
        let open = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedFunctionBody)?;
        let body = self.delimited_group(open)?;
        let untrimmed = &self.source[body.start + 1..body.end - 1];
        let body_expression = untrimmed.trim();
        let body_expression_start =
            body.start + 1 + (untrimmed.len() - untrimmed.trim_start().len());
        Ok(Function {
            public,
            generic_parameters,
            constant,
            unsafe_function,
            abi,
            no_mangle,
            naked,
            name: name.text,
            name_span: name.span,
            export_name: None,
            parameters,
            parameter_count,
            return_type,
            where_predicates,
            where_predicate_count,
            body,
            body_expression,
            body_expression_span: Span {
                start: body_expression_start,
                end: body_expression_start + body_expression.len(),
            },
        })
    }

    #[cfg(test)]
    fn parser_at_top_level_declaration(self, span: Span) -> Result<Self, ParseError> {
        let unsupported = ParseErrorKind::ExpectedItem;
        let prefix = self.source.get(..span.end)
            .filter(|text| text.get(span.start..).is_some() && span.start < span.end)
            .ok_or_else(|| self.error(unsupported, None))?;
        let mut parser = Self::new(prefix);
        parser.configuration_target = self.configuration_target;
        parser.configuration_features = self.configuration_features;
        parser.lexer.skip_source_header();
        let mut item_boundary = true;
        while let Some(token) = parser.peek()? {
            if token.span.start >= span.start {
                break;
            }
            parser.take()?;
            item_boundary = match token.kind {
                TokenKind::OpenParen | TokenKind::OpenBrace | TokenKind::OpenBracket => {
                    parser.delimited_group(token)?;
                    token.kind == TokenKind::OpenBrace
                }
                TokenKind::CloseParen | TokenKind::CloseBrace | TokenKind::CloseBracket => {
                    return Err(parser.error(ParseErrorKind::UnexpectedClosingDelimiter, Some(token)));
                }
                TokenKind::Semicolon => true,
                _ => false,
            };
        }

        let start = parser.peek()?;
        if !item_boundary || !start.is_some_and(|token| token.span.start == span.start) {
            return Err(parser.error(unsupported, start));
        }
        Ok(parser)
    }

    /// Parses one exact caller-selected declaration without admitting any other
    /// item in its unit. The prefix walk only proves a lexical item boundary.
    #[cfg(test)]
    pub(crate) fn observe_public_function_declaration<const MAX_PARAMETERS: usize>(
        self,
        span: Span,
        expected_name: &str,
    ) -> Result<PublicFunctionDeclarationSyntax<'source, MAX_PARAMETERS>, ParseError> {
        let unsupported = ParseErrorKind::ExpectedItem;
        let mut parser = self.parser_at_top_level_declaration(span)?;
        let start = parser.peek()?;
        if parser.parse_visibility()? != ParsedVisibility::Public {
            return Err(parser.error(unsupported, start));
        }
        let keyword = parser.take()?;
        if !keyword.is_some_and(|token| token.text == "fn") {
            return Err(parser.error(unsupported, keyword));
        }
        let function = parser.function::<MAX_PARAMETERS>(
            true, false, false, FunctionAbi::Rust, false, false,
        )?;
        if function.name != expected_name || function.body.end != span.end {
            return Err(ParseError { kind: unsupported, span: function.name_span });
        }
        Ok(PublicFunctionDeclarationSyntax { span, function })
    }

    /// Reads one complete nominal declaration out of an explicitly supplied unit.
    /// An isolated declaration cannot establish the unit's type namespace.
    #[cfg(test)]
    pub(crate) fn observe_public_nominal_candidate(
        self,
        owner_name: &'source str,
        span: Span,
        kind: NominalTypeKind,
        target: crate::TargetLayout,
    ) -> Result<PublicNominalTypeCandidate<'source>, ParseError> {
        let parser = self.parser_at_top_level_declaration(span)?;
        let source = &parser.source[span.start..span.end];
        let (name, relative_span, lifetime_parameters) = match kind {
            NominalTypeKind::Record => {
                let record = ExternalRecord::parse(owner_name, source, target)
                    .map_err(|error| Self::offset_declaration_error(error, span.start))?;
                (record.declaration.name, record.declaration.name_span, record.lifetime_count)
            }
            NominalTypeKind::Enum => {
                let enumeration = ExternalUnitEnum::parse_hosted(owner_name, source, target)
                    .map_err(|error| Self::offset_declaration_error(error, span.start))?;
                (enumeration.declaration.name, enumeration.declaration.name_span, enumeration.has_lifetime as usize)
            }
        };
        // The standalone parsers compute name spans inside the supplied slice.
        let name_span = Span {
            start: span.start + relative_span.start,
            end: span.start + relative_span.end,
        };
        Ok(PublicNominalTypeCandidate {
            name: TypeRef { text: name, span: name_span },
            declaration: span,
            kind,
            lifetime_parameters,
        })
    }

    #[cfg(test)]
    fn offset_declaration_error(mut error: ParseError, start: usize) -> ParseError {
        error.span.start += start;
        error.span.end += start;
        error
    }

    fn crate_attributes(&mut self) -> Result<(), ParseError> {
        while self
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::Pound)
        {
            let mut probe = self.lexer.clone();
            let Some(bang) = probe.next_token().map_err(Self::lexical)? else {
                break;
            };
            if bang.kind != TokenKind::Bang {
                break;
            }
            self.take()?;
            self.take()?;
            self.expect_kind(
                TokenKind::OpenBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
            let attribute = self.named_identifier()?;
            self.freestanding_crate_attribute(attribute, 0)?;
            let closing = self.take()?;
            match closing {
                Some(token) if token.kind == TokenKind::CloseBracket => {}
                Some(token)
                    if matches!(attribute.text, "no_std" | "no_main") && token.text == "=" =>
                {
                    return Err(self.error(ParseErrorKind::UnexpectedCrateFlagValue, Some(token)));
                }
                _ => {
                    return Err(self.error(ParseErrorKind::ExpectedAttributeDelimiter, closing));
                }
            }
        }
        Ok(())
    }

    fn freestanding_crate_attribute(
        &mut self,
        attribute: Token<'source>,
        depth: usize,
    ) -> Result<(), ParseError> {
        match attribute.text {
            "no_std" | "no_main" => Ok(()),
            "cfg_attr" => self.conditional_attributes(attribute, depth, |parser, selected| {
                parser.freestanding_crate_attribute(selected, depth + 1)
            }),
            _ => Err(self.error(ParseErrorKind::UnsupportedAttribute, Some(attribute))),
        }
    }

    fn representation_alignment(&mut self) -> Result<u32, ParseError> {
        self.expect_kind(TokenKind::OpenParen, ParseErrorKind::InvalidRepresentationAlignment)?;
        let token = self.take()?;
        let value = token
            .filter(|token| token.kind == TokenKind::Integer)
            .and_then(|token| crate::expression::decode_integer(token).ok())
            .filter(|literal| literal.suffix.is_none())
            .and_then(|literal| u32::try_from(literal.value).ok())
            .filter(|value| value.is_power_of_two() && *value <= MAX_REPRESENTATION_ALIGNMENT)
            .ok_or_else(|| self.error(ParseErrorKind::InvalidRepresentationAlignment, token))?;
        self.expect_kind(TokenKind::CloseParen, ParseErrorKind::InvalidRepresentationAlignment)?;
        Ok(value)
    }

    fn item_representation(
        &mut self,
        attribute: Token<'source>,
        attributes: &mut ItemAttributes<'source>,
    ) -> Result<(), ParseError> {
        self.expect_kind(TokenKind::OpenParen, ParseErrorKind::ExpectedStructRepresentation)?;
        loop {
            let hint = self.take()?;
            match hint.and_then(Token::identifier).map(|hint| hint.text) {
                Some("C") => attributes.c_repr = true,
                Some("Rust") => attributes.repr_rust = true,
                Some("transparent") => {
                    if attributes.repr_transparent {
                        return Err(self.error(
                            ParseErrorKind::ConflictingTransparentRepresentation,
                            hint,
                        ));
                    }
                    attributes.repr_transparent = true;
                }
                Some("align") => {
                    let alignment = self.representation_alignment()?;
                    attributes.repr_align = Some(attributes.repr_align.unwrap_or(1).max(alignment));
                }
                Some("packed") => {
                    let alignment = if self
                        .peek()?
                        .is_some_and(|token| token.kind == TokenKind::OpenParen)
                    {
                        self.representation_alignment()?
                    } else {
                        1
                    };
                    if attributes.repr_pack.is_some_and(|previous| previous != alignment) {
                        return Err(self.error(
                            ParseErrorKind::ConflictingPackedRepresentation,
                            hint,
                        ));
                    }
                    attributes.repr_pack = Some(alignment);
                }
                Some(name) => {
                    // Parsing checks pointer-sized literals against the largest supported
                    // width. Semantic validation checks the selected target's width.
                    let representation = crate::IntegerType::from_name(name)
                        .and_then(|ty| ty.bits(64).map(|bits| (ty, bits)))
                        .ok_or_else(|| self.error(ParseErrorKind::ExpectedStructRepresentation, hint))?;
                    if attributes.enum_repr.is_some_and(|previous| previous != representation) {
                        return Err(self.error(ParseErrorKind::ConflictingEnumRepresentation, hint));
                    }
                    attributes.enum_repr = Some(representation);
                }
                None => return Err(self.error(ParseErrorKind::ExpectedStructRepresentation, hint)),
            }
            if attributes.repr_transparent
                && (attributes.c_repr
                    || attributes.repr_rust
                    || attributes.repr_align.is_some()
                    || attributes.repr_pack.is_some()
                    || attributes.enum_repr.is_some())
            {
                return Err(self.error(ParseErrorKind::ConflictingTransparentRepresentation, hint));
            }
            if attributes.repr_rust && (attributes.c_repr || attributes.enum_repr.is_some()) {
                return Err(self.error(ParseErrorKind::ConflictingDefaultRepresentation, hint));
            }
            if attributes.enum_repr.is_some() {
                if attributes.repr_pack.is_some() {
                    return Err(self.error(ParseErrorKind::ConflictingEnumRepresentation, hint));
                }
                if attributes.c_repr && attributes.combined_enum_repr.is_none() {
                    attributes.combined_enum_repr = hint;
                }
            }
            if attributes.repr_align.is_some() && attributes.repr_pack.is_some() {
                return Err(self.error(
                    ParseErrorKind::ConflictingPackedAndAlignedRepresentation,
                    hint,
                ));
            }
            if self.take_text(")")?.is_some() {
                break;
            }
            self.expect_kind(TokenKind::Comma, ParseErrorKind::ExpectedStructRepresentation)?;
            if self.take_text(")")?.is_some() {
                break;
            }
        }
        attributes.representation = Some(attribute);
        Ok(())
    }

    fn parse_optimization_hint(
        &mut self,
        name: Token<'source>,
        in_attribute_list: bool,
    ) -> Result<bool, ParseError> {
        match name.text {
            "inline" => {
                if self.take_text("(")?.is_some() {
                    let mode = self.take()?;
                    if !mode
                        .and_then(Token::identifier)
                        .is_some_and(|mode| matches!(mode.text, "always" | "never"))
                    {
                        return Err(self.error(ParseErrorKind::InvalidInlineMode, mode));
                    }
                    self.take_text(",")?;
                    let close = self.take()?;
                    if !close.is_some_and(|token| token.kind == TokenKind::CloseParen) {
                        let kind = if !in_attribute_list
                            && close.is_none_or(|token| token.kind == TokenKind::CloseBracket)
                        {
                            ParseErrorKind::ExpectedInlineModeClose
                        } else {
                            ParseErrorKind::InvalidInlineMode
                        };
                        return Err(self.error(kind, close));
                    }
                }
            }
            "cold" => {
                let next = self.peek()?;
                let terminated = next.is_some_and(|token| {
                    if in_attribute_list {
                        matches!(token.kind, TokenKind::Comma | TokenKind::CloseParen)
                    } else {
                        token.kind == TokenKind::CloseBracket
                    }
                });
                if !terminated {
                    return Err(self.error(ParseErrorKind::InvalidColdHint, next));
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn configuration_string_operand(
        &mut self,
        operand_error: ParseErrorKind,
    ) -> Result<Token<'source>, ParseError> {
        let invalid = ParseErrorKind::InvalidConfigurationPredicate;
        let equals = self.take()?;
        if !equals.is_some_and(|token| token.text == "=") {
            return Err(self.error(invalid, equals));
        }
        self.expect_kind(TokenKind::String, operand_error)
    }

    fn configuration_predicate(&mut self, depth: usize) -> Result<bool, ParseError> {
        let token = self.take()?;
        if depth == MAX_DELIMITER_DEPTH {
            return Err(self.error(ParseErrorKind::NestingLimitExceeded, token));
        }
        match token.map(|token| token.text) {
            Some("true") => return Ok(true),
            Some("false") => return Ok(false),
            _ => {}
        }
        let invalid = ParseErrorKind::InvalidConfigurationPredicate;
        let name = token
            .and_then(Token::value_identifier)
            .ok_or_else(|| self.error(invalid, token))?;
        match name.text {
            "test" => Ok(false),
            "feature" => {
                let Some(features) = self.configuration_features else {
                    return Err(self.error(
                        ParseErrorKind::UnsupportedConfigurationPredicate,
                        Some(name),
                    ));
                };
                let value =
                    self.configuration_string_operand(ParseErrorKind::ExpectedFeatureString)?;
                features
                    .matches_literal(value)
                    .ok_or_else(|| self.error(invalid, Some(value)))
            }
            "windows" | "unix" => {
                let os = self
                    .configuration_target
                    .and_then(crate::TargetLayout::operating_system)
                    .ok_or_else(|| {
                        self.error(ParseErrorKind::ConfigurationTargetRequired, Some(name))
                    })?;
                Ok(os.family() == name.text)
            }
            "target_pointer_width"
            | "target_arch"
            | "target_endian"
            | "target_os"
            | "target_family" => {
                let value = self.configuration_string_operand(invalid)?;
                let actual = unescaped_string_literal(value)
                    .ok_or_else(|| self.error(invalid, Some(value)))?;
                let expected = self
                    .configuration_target
                    .and_then(|target| match name.text {
                        "target_arch" => target.architecture_name(),
                        "target_endian" => target.endianness_name(),
                        "target_os" => target.operating_system().map(|os| os.name()),
                        "target_family" => target.operating_system().map(|os| os.family()),
                        _ => match target.pointer_bits() {
                            16 => Some("16"),
                            32 => Some("32"),
                            64 => Some("64"),
                            _ => None,
                        },
                    })
                    .ok_or_else(|| {
                        self.error(ParseErrorKind::ConfigurationTargetRequired, Some(name))
                    })?;
                Ok(actual == expected)
            }
            "not" => {
                self.expect_kind(TokenKind::OpenParen, invalid)?;
                let value = self.configuration_predicate(depth + 1)?;
                self.take_text(",")?;
                self.expect_kind(TokenKind::CloseParen, invalid)?;
                Ok(!value)
            }
            "all" | "any" => {
                self.expect_kind(TokenKind::OpenParen, invalid)?;
                let all = name.text == "all";
                let mut enabled = all;
                while self.take_text(")")?.is_none() {
                    let value = self.configuration_predicate(depth + 1)?;
                    enabled = if all {
                        enabled && value
                    } else {
                        enabled || value
                    };
                    if self.take_text(",")?.is_none() {
                        self.expect_kind(
                            TokenKind::CloseParen,
                            ParseErrorKind::ExpectedConfigurationPredicateSeparator,
                        )?;
                        break;
                    }
                }
                Ok(enabled)
            }
            _ => Err(self.error(
                ParseErrorKind::UnsupportedConfigurationPredicate,
                Some(name),
            )),
        }
    }

    pub(crate) fn parse_configuration_expression(
        mut self,
        lexer: Lexer<'source>,
        closing: &str,
    ) -> Result<(bool, Token<'source>, Lexer<'source>), ParseError> {
        self.lexer = lexer;
        let enabled = self.configuration_predicate(0)?;
        self.take_text(",")?;
        let token = self.take()?;
        let close = token
            .filter(|token| token.text == closing)
            .ok_or_else(|| self.error(ParseErrorKind::InvalidConfigurationPredicate, token))?;
        Ok((enabled, close, self.lexer))
    }

    fn cfg_attribute_condition(&mut self) -> Result<bool, ParseError> {
        let invalid = ParseErrorKind::InvalidConfigurationPredicate;
        self.expect_kind(TokenKind::OpenParen, invalid)?;
        let enabled = self.configuration_predicate(0)?;
        self.take_text(",")?;
        self.expect_kind(TokenKind::CloseParen, invalid)?;
        Ok(enabled)
    }

    fn configurable_item_attribute(
        &mut self,
        namespace: Token<'source>,
        attributes: &mut ItemAttributes<'source>,
        depth: usize,
    ) -> Result<bool, ParseError> {
        match namespace.text {
            "cfg" => attributes.disabled |= !self.cfg_attribute_condition()?,
            "cfg_attr" => {
                self.conditional_attributes(namespace, depth, |parser, attribute| {
                    if !parser.configurable_item_attribute(attribute, attributes, depth + 1)? {
                        return Err(
                            parser.error(ParseErrorKind::UnsupportedAttribute, Some(attribute))
                        );
                    }
                    Ok(())
                })?;
            }
            "repr" => self.item_representation(namespace, attributes)?,
            "derive" => self.derive_attribute(namespace, attributes)?,
            _ => {
                if !self.parse_optimization_hint(namespace, depth != 0)? {
                    return Ok(false);
                }
                if namespace.text == "inline" {
                    attributes.inline_hint = Some(namespace);
                } else {
                    attributes.cold_hint = Some(namespace);
                }
            }
        }
        Ok(true)
    }

    fn derive_attribute(
        &mut self,
        name: Token<'source>,
        attributes: &mut ItemAttributes<'source>,
    ) -> Result<(), ParseError> {
        let mut input = if let Some(open) = self.take_text("(")? {
            if self.take_text(")")?.is_some() {
                DeriveInput::Empty
            } else {
                let group = self.delimited_group(open)?;
                Self::derive_input(&self.source[open.span.end..group.end - 1])
            }
        } else {
            let invalid = ParseErrorKind::InvalidDeriveAttribute;
            self.skip_attribute_input(
                &[TokenKind::Comma, TokenKind::CloseParen, TokenKind::CloseBracket],
                invalid,
            )?;
            DeriveInput::Error(invalid)
        };

        // Configuration can remove the entire item, including invalid derives.
        if let Some(previous) = &attributes.derive {
            match (previous.input, input) {
                (DeriveInput::Error(_), _) | (_, DeriveInput::Empty) => return Ok(()),
                (DeriveInput::Clone, DeriveInput::Clone) => {
                    input = DeriveInput::Error(ParseErrorKind::DuplicateCloneImplementation);
                }
                _ => {}
            }
        }
        attributes.derive = Some(DeriveAttribute { name, input });
        Ok(())
    }

    fn derive_input(text: &str) -> DeriveInput {
        // The enclosing parser has already checked the group's delimiters.
        let mut tokens = Lexer::new(text);
        let unsupported = DeriveInput::Error(ParseErrorKind::UnsupportedDeriveExpansion);
        if !tokens.next_token().ok().flatten().and_then(Token::identifier)
            .is_some_and(|token| token.text == "Clone")
        {
            return unsupported;
        }
        match tokens.next_token() {
            Ok(None) => DeriveInput::Clone,
            Ok(Some(comma)) if comma.kind == TokenKind::Comma => match tokens.next_token() {
                Ok(None) => DeriveInput::Clone,
                Ok(Some(second)) if second.identifier().is_some_and(|token| token.text == "Clone") => {
                    DeriveInput::Error(ParseErrorKind::DuplicateCloneImplementation)
                }
                _ => unsupported,
            },
            _ => unsupported,
        }
    }

    fn conditional_attributes(
        &mut self,
        attribute: Token<'source>,
        depth: usize,
        mut apply: impl FnMut(&mut Self, Token<'source>) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if depth == MAX_DELIMITER_DEPTH {
            return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(attribute)));
        }
        let invalid = ParseErrorKind::InvalidConditionalAttribute;
        self.expect_kind(TokenKind::OpenParen, invalid)?;
        let active = self.configuration_predicate(0)?;
        self.expect_kind(TokenKind::Comma, invalid)?;
        while self.take_text(")")?.is_none() {
            let token = self.take()?;
            let namespace = token
                .and_then(Token::identifier)
                .ok_or_else(|| self.error(invalid, token))?;
            if active {
                apply(self, namespace)?;
            } else {
                self.skip_attribute_input(&[TokenKind::Comma, TokenKind::CloseParen], invalid)?;
            }
            if self.take_text(",")?.is_none() {
                self.expect_kind(TokenKind::CloseParen, invalid)?;
                break;
            }
        }
        Ok(())
    }

    fn skip_attribute_input(
        &mut self,
        terminators: &[TokenKind],
        invalid: ParseErrorKind,
    ) -> Result<(), ParseError> {
        while self.take_text("::")?.is_some() {
            let token = self.take()?;
            if token.and_then(Token::identifier).is_none() {
                return Err(self.error(invalid, token));
            }
        }
        if self.take_text("=")?.is_some() {
            self.initializer_until(terminators, invalid)?;
        } else if let Some(open) = self.peek()?.filter(|token| {
            matches!(
                token.kind,
                TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace
            )
        }) {
            self.take()?;
            self.delimited_group(open)?;
        }
        Ok(())
    }

    fn item_attributes(&mut self) -> Result<ItemAttributes<'source>, ParseError> {
        let mut attributes = ItemAttributes::default();
        while self.take_text("#")?.is_some() {
            self.expect_kind(
                TokenKind::OpenBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
            let namespace = self.identifier()?;
            if namespace.text == "mrml_abi" {
                let separator = self.take()?;
                if !separator.is_some_and(|token| token.text == "::") {
                    return Err(self.error(ParseErrorKind::UnsupportedAttribute, separator));
                }
                let attribute = self.identifier()?;
                if attribute.text != "export" || attributes.export_abi.is_some() {
                    return Err(self.error(ParseErrorKind::UnsupportedAttribute, Some(attribute)));
                }
                self.expect_kind(
                    TokenKind::OpenParen,
                    ParseErrorKind::ExpectedAttributeDelimiter,
                )?;
                let version = self.identifier()?;
                if version.text != "version" {
                    return Err(self.error(ParseErrorKind::UnsupportedAttribute, Some(version)));
                }
                let equals = self.take()?;
                if !equals.is_some_and(|token| token.text == "=") {
                    return Err(self.error(ParseErrorKind::UnsupportedAttribute, equals));
                }
                let value = self.take()?;
                if !value.is_some_and(|token| token.text == "1") {
                    return Err(self.error(ParseErrorKind::UnsupportedAbi, value));
                }
                self.expect_kind(
                    TokenKind::CloseParen,
                    ParseErrorKind::ExpectedAttributeDelimiter,
                )?;
                attributes.export_abi = Some(FunctionAbi::MrmlV1);
            } else if !self.configurable_item_attribute(namespace, &mut attributes, 0)? {
                if namespace.text != "unsafe" {
                    return Err(
                        self.error(ParseErrorKind::UnsupportedAttribute, Some(namespace))
                    );
                }
                self.expect_kind(
                    TokenKind::OpenParen,
                    ParseErrorKind::ExpectedAttributeDelimiter,
                )?;
                let attribute = self.identifier()?;
                match attribute.text {
                    "no_mangle" if !attributes.no_mangle => attributes.no_mangle = true,
                    "export_name" if attributes.export_name.is_none() => {
                        if self.take_text("=")?.is_none() {
                            let next = self.peek()?;
                            return Err(self.error(ParseErrorKind::InvalidExportName, next));
                        }
                        let value = self.take()?;
                        let Some((token, text)) =
                            value.and_then(|token| Some((token, string_literal_name(token)?)))
                        else {
                            return Err(self.error(ParseErrorKind::InvalidExportName, value));
                        };
                        attributes.export_name = Some(Token { text, ..token });
                    }
                    "export_name" => {
                        return Err(
                            self.error(ParseErrorKind::ConflictingExportName, Some(attribute))
                        );
                    }
                    "naked" if !attributes.naked => attributes.naked = true,
                    _ => {
                        return Err(
                            self.error(ParseErrorKind::UnsupportedAttribute, Some(attribute))
                        );
                    }
                }
                self.expect_kind(
                    TokenKind::CloseParen,
                    ParseErrorKind::ExpectedAttributeDelimiter,
                )?;
            }
            let closing_error = if namespace.text == "inline" {
                ParseErrorKind::ExpectedInlineAttributeClose
            } else {
                ParseErrorKind::ExpectedAttributeDelimiter
            };
            self.expect_kind(TokenKind::CloseBracket, closing_error)?;
        }
        if attributes.naked
            && let Some(hint) = attributes.inline_hint
        {
            return Err(self.error(ParseErrorKind::InlineOnNakedFunction, Some(hint)));
        }
        if attributes.export_abi.is_some() && let Some(name) = attributes.export_name {
            return Err(self.error(ParseErrorKind::ConflictingExportName, Some(name)));
        }
        Ok(attributes)
    }

    fn type_alias_followed_by_item(&self, end: usize, next: Token<'source>) -> bool {
        matches!(
            next.text,
            "const" | "enum" | "mod" | "pub" | "static" | "struct" | "trait" | "type" | "use"
        ) && self.source[end..next.span.start].contains('\n')
    }

    fn type_alias(&mut self, public: bool) -> Result<TypeAlias<'source>, ParseError> {
        let name = self.value_identifier()?;
        if name.text == "_" || is_primitive_type_name(name.text) {
            return Err(self.error(ParseErrorKind::UnsupportedScalarTypeAlias, Some(name)));
        }
        if let Some(open) = self.peek()?
            && open.text == "<"
        {
            return Err(self.error(
                ParseErrorKind::UnsupportedGenericTypeAlias,
                Some(open),
            ));
        }
        let Some(equals) = self.take_text("=")? else {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::ExpectedTypeAliasEquals, token));
        };
        let first = self.peek()?;
        if first.is_some_and(|next| self.type_alias_followed_by_item(equals.span.end, next)) {
            return Err(ParseError {
                kind: ParseErrorKind::ExpectedTypeAliasTarget,
                span: Span { start: equals.span.end, end: equals.span.end },
            });
        }
        let mode = if first.is_some_and(|token| token.text == "&") {
            TypeScanMode::ReferenceAlias
        } else {
            TypeScanMode::TupleAlias
        };
        let target = self
            .scan_delimited_type(&[TokenKind::Semicolon], mode)
            .map_err(|mut error| {
                if error.kind == ParseErrorKind::ExpectedType {
                    error.kind = ParseErrorKind::ExpectedTypeAliasTarget;
                }
                error
            })?;
        self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
        let target_type = ungrouped_type(target.text);
        if flat_type_name(target_type).is_none()
            && record_lifetime_application(target_type).is_none()
            && core_primitive_path(target_type).is_none()
            && !is_unit_type(target_type)
            && target.tuple_type_fields().is_none()
            && fixed_array_type(target_type).is_none()
            && slice_type(target_type).is_none()
            && raw_pointer_type(target_type).is_none()
            && reference_type(target_type).is_none()
            && scalar_function_pointer_syntax(target_type).is_none()
            && !has_trait_object_type_syntax(target_type)
        {
            return Err(ParseError {
                kind: ParseErrorKind::UnsupportedScalarTypeAlias,
                span: target.span,
            });
        }
        Ok(TypeAlias {
            public,
            name: name.text,
            name_span: name.span,
            target,
        })
    }

    fn const_item(&mut self, public: bool) -> Result<ConstItem<'source>, ParseError> {
        let name = self.value_identifier()?;
        self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedType)?;
        let ty = self.type_until_text("=")?;
        if self.take_text("=")?.is_none() {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::ExpectedEquals, token));
        }
        let (initializer, initializer_span) = self.initializer()?;
        Ok(ConstItem {
            public,
            name: name.text,
            name_span: name.span,
            ty,
            initializer,
            initializer_span,
        })
    }

    fn parse_relaxed_sized_bound(
        &mut self,
        question: Token<'source>,
        parameter: usize,
        relaxed_sized: &mut RelaxedSizedBounds,
    ) -> Result<(), ParseError> {
        let bound = self.local_trait_reference()?;
        let bit = 1u8 << parameter;
        let path = SizedMarkerPath::from_reference(
            bound.text,
            self.trait_reference_is_unqualified(bound.text, bound.span),
        );
        if relaxed_sized.parameters & bit != 0 {
            return Err(self.error(ParseErrorKind::UnsupportedRelaxedTraitBound, Some(bound)));
        }
        relaxed_sized.parameters |= bit;
        if let Some(path) = path {
            relaxed_sized.marker_scopes.require(
                path,
                Span {
                    start: question.span.start,
                    end: bound.span.end,
                },
            );
        } else {
            relaxed_sized.named_marker_spans[parameter] = Some(bound.span);
        }
        Ok(())
    }

    fn where_predicates(
        &mut self,
        projection_equals_error: ParseErrorKind,
        mut relaxed_sized: Option<(&[Option<&'source str>], &mut RelaxedSizedBounds)>,
    ) -> Result<
        (
            [Option<TraitImplementationWherePredicate<'source>>; MAX_FUNCTION_WHERE_PREDICATES],
            usize,
        ),
        ParseError,
    > {
        let mut where_predicates = [None; MAX_FUNCTION_WHERE_PREDICATES];
        let mut where_predicate_count = 0usize;
        if self.take_text("where")?.is_none() {
            return Ok((where_predicates, where_predicate_count));
        }
        loop {
            if let Some(binder) = self.peek()?.filter(|token| token.text == "for") {
                return Err(self.error(
                    ParseErrorKind::UnsupportedHigherRankedWherePredicate,
                    Some(binder),
                ));
            }
            let predicate = if let Some(open) = self.take_text("<")? {
                if where_predicate_count == MAX_FUNCTION_WHERE_PREDICATES {
                    return Err(self.error(ParseErrorKind::TooManyWherePredicates, Some(open)));
                }
                let predicate_self = self.type_until_text("as")?;
                let as_token = self.take()?;
                if !as_token.is_some_and(|token| token.text == "as") {
                    return Err(self.error(ParseErrorKind::ExpectedIdentifier, as_token));
                }
                let predicate_trait = self.local_trait_reference()?;
                let (trait_arguments, trait_argument_count, consumed_projection_close) =
                    self.source_trait_arguments()?;
                if !consumed_projection_close {
                    let close = self.take()?;
                    if !close.is_some_and(|token| token.text == ">") {
                        return Err(self.error(ParseErrorKind::ExpectedType, close));
                    }
                }
                let separator = self.take()?;
                if !separator.is_some_and(|token| token.text == "::") {
                    return Err(self.error(ParseErrorKind::ExpectedIdentifier, separator));
                }
                let associated_type = self.named_identifier()?;
                let equals = self.take()?;
                if !equals.is_some_and(|token| token.text == "=") {
                    return Err(self.error(projection_equals_error, equals));
                }
                let expected_type = self.type_until_kind_or_text(TokenKind::OpenBrace, ",")?;
                Some(TraitImplementationWherePredicate::ProjectionEquality {
                    self_type: predicate_self,
                    trait_name: predicate_trait.text,
                    trait_name_span: predicate_trait.span,
                    trait_arguments,
                    trait_argument_count,
                    associated_type: associated_type.text,
                    associated_type_span: associated_type.span,
                    expected_type,
                })
            } else {
                let predicate_self = self.type_until(&[TokenKind::Colon])?;
                self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedColon)?;
                loop {
                    if let Some(question) = self.take_text("?")? {
                        let Some((parameters, bounds)) = relaxed_sized.as_mut() else {
                            return Err(self.error(
                                ParseErrorKind::UnsupportedRelaxedTraitBound,
                                Some(question),
                            ));
                        };
                        let subject = predicate_self
                            .text
                            .strip_prefix("r#")
                            .unwrap_or(predicate_self.text);
                        let parameter = parameters.iter().position(|name| {
                            name.is_some_and(|name| {
                                name.strip_prefix("r#").unwrap_or(name) == subject
                            })
                        });
                        let Some(parameter) = parameter else {
                            return Err(self.error(
                                ParseErrorKind::UnsupportedRelaxedTraitBound,
                                Some(question),
                            ));
                        };
                        self.parse_relaxed_sized_bound(question, parameter, bounds)?;
                    } else {
                        let predicate_trait = self.local_trait_reference()?;
                        let (trait_arguments, trait_argument_count, consumed_outer_close) =
                            self.source_trait_arguments()?;
                        if consumed_outer_close {
                            let token = self.peek()?;
                            return Err(self.error(ParseErrorKind::ExpectedBody, token));
                        }
                        self.push_implemented_trait_bound(
                            predicate_self,
                            predicate_trait,
                            trait_arguments,
                            trait_argument_count,
                            &mut where_predicates,
                            &mut where_predicate_count,
                        )?;
                    }
                    if self.take_text("+")?.is_none()
                        || self.peek()?.is_some_and(|token| {
                            token.text == "," || token.kind == TokenKind::OpenBrace
                        })
                    {
                        break;
                    }
                }
                None
            };
            if let Some(predicate) = predicate {
                where_predicates[where_predicate_count] = Some(predicate);
                where_predicate_count += 1;
            }
            if self.take_text(",")?.is_none() {
                break;
            }
            if self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::OpenBrace)
            {
                break;
            }
        }
        Ok((where_predicates, where_predicate_count))
    }

    fn push_implemented_trait_bound(
        &self,
        self_type: TypeRef<'source>,
        bound: Token<'source>,
        trait_arguments: [Option<TypeRef<'source>>; MAX_SOURCE_TRAIT_ARGUMENTS],
        trait_argument_count: usize,
        predicates: &mut [Option<TraitImplementationWherePredicate<'source>>;
                 MAX_FUNCTION_WHERE_PREDICATES],
        predicate_count: &mut usize,
    ) -> Result<(), ParseError> {
        let has_binding = trait_arguments[..trait_argument_count]
            .iter()
            .flatten()
            .any(|argument| argument.text.contains('='));
        if !has_binding {
            if *predicate_count == MAX_FUNCTION_WHERE_PREDICATES {
                return Err(self.error(ParseErrorKind::TooManyWherePredicates, None));
            }
            predicates[*predicate_count] = Some(TraitImplementationWherePredicate::Implemented {
                self_type,
                trait_name: bound.text,
                trait_name_span: bound.span,
                unqualified: self.trait_reference_is_unqualified(bound.text, bound.span),
                trait_arguments,
                trait_argument_count,
            });
            *predicate_count += 1;
            return Ok(());
        }
        let mut positional_arguments = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut positional_argument_count = 0usize;
        let binding_count = trait_arguments[..trait_argument_count]
            .iter()
            .flatten()
            .filter(|argument| argument.text.contains('='))
            .count();
        for argument in trait_arguments[..trait_argument_count].iter().flatten() {
            if !argument.text.contains('=') {
                positional_arguments[positional_argument_count] = Some(*argument);
                positional_argument_count += 1;
            }
        }
        if *predicate_count + 1 + binding_count > MAX_FUNCTION_WHERE_PREDICATES {
            return Err(self.error(ParseErrorKind::TooManyWherePredicates, None));
        }
        predicates[*predicate_count] = Some(TraitImplementationWherePredicate::Implemented {
            self_type,
            trait_name: bound.text,
            trait_name_span: bound.span,
            unqualified: self.trait_reference_is_unqualified(bound.text, bound.span),
            trait_arguments: positional_arguments,
            trait_argument_count: positional_argument_count,
        });
        *predicate_count += 1;
        for argument in trait_arguments[..trait_argument_count].iter().flatten() {
            if !argument.text.contains('=') {
                continue;
            }
            let Some(equals) = argument.text.find('=') else {
                unreachable!()
            };
            if argument.text[equals + 1..].contains('=') {
                return Err(self.error(ParseErrorKind::ExpectedType, None));
            }
            let name_text = argument.text[..equals].trim();
            let expected_text = argument.text[equals + 1..].trim();
            let Some((associated_type, false)) = flat_type_name(name_text)
                .filter(|_| !expected_text.is_empty())
            else {
                return Err(self.error(ParseErrorKind::ExpectedType, None));
            };
            let name_offset = argument.text[..equals].find(name_text).unwrap();
            let expected_offset =
                equals + 1 + argument.text[equals + 1..].find(expected_text).unwrap();
            predicates[*predicate_count] =
                Some(TraitImplementationWherePredicate::ProjectionEquality {
                    self_type,
                    trait_name: bound.text,
                    trait_name_span: bound.span,
                    trait_arguments: positional_arguments,
                    trait_argument_count: positional_argument_count,
                    associated_type,
                    associated_type_span: Span {
                        start: argument.span.start + name_offset,
                        end: argument.span.start + name_offset + name_text.len(),
                    },
                    expected_type: TypeRef {
                        text: expected_text,
                        span: Span {
                            start: argument.span.start + expected_offset,
                            end: argument.span.start + expected_offset + expected_text.len(),
                        },
                    },
                });
            *predicate_count += 1;
        }
        Ok(())
    }

    fn parse_type_parameter_bounds(
        &mut self,
        parameter: Token<'source>,
        parameter_index: usize,
        relaxed_sized: &mut RelaxedSizedBounds,
        predicates: &mut [Option<TraitImplementationWherePredicate<'source>>;
                 MAX_FUNCTION_WHERE_PREDICATES],
        predicate_count: &mut usize,
    ) -> Result<bool, ParseError> {
        if self.take_text(":")?.is_none() {
            return Ok(false);
        }
        loop {
            if let Some(question) = self.take_text("?")? {
                self.parse_relaxed_sized_bound(question, parameter_index, relaxed_sized)?;
            } else {
                let bound = self.local_trait_reference()?;
                let (trait_arguments, trait_argument_count, consumed_outer_close) =
                    self.source_trait_arguments()?;
                self.push_implemented_trait_bound(
                    TypeRef {
                        text: parameter.text,
                        span: parameter.span,
                    },
                    bound,
                    trait_arguments,
                    trait_argument_count,
                    predicates,
                    predicate_count,
                )?;
                if consumed_outer_close {
                    return Ok(true);
                }
            }
            if self.take_text("+")?.is_none() {
                return Ok(false);
            }
        }
    }

    fn associated_type_receiver_bound(
        &mut self,
    ) -> Result<Option<(TypeRef<'source>, bool)>, ParseError> {
        if self.take_text("where")?.is_none() {
            return Ok(None);
        }
        let receiver = self.take()?;
        if !receiver.is_some_and(|token| token.text == "Self") {
            return Err(self.error(ParseErrorKind::UnsupportedTraitBody, receiver));
        }
        let colon = self.take()?;
        if !colon.is_some_and(|token| token.text == ":") {
            return Err(self.error(ParseErrorKind::UnsupportedTraitBody, colon));
        }
        let bound = self.local_trait_reference()?;
        let unqualified = self.trait_reference_is_unqualified(bound.text, bound.span);
        self.take_text(",")?;
        Ok(Some((
            TypeRef {
                text: bound.text,
                span: bound.span,
            },
            unqualified,
        )))
    }

    fn check_method_lifetime(
        &self,
        lifetime: Token<'source>,
        names: &[Option<&'source str>],
    ) -> Result<(), ParseError> {
        if lifetime
            .reference_lifetime_name()
            .is_some_and(|name| matches!(name, "static" | "_") || names.contains(&Some(name)))
        {
            return Ok(());
        }
        Err(self.error(ParseErrorKind::UnknownMethodLifetime, Some(lifetime)))
    }

    fn method_reference_lifetimes(
        &self,
        mut ty: TypeRef<'source>,
        names: &[Option<&'source str>],
    ) -> Result<(usize, bool, Option<Span>), ParseError> {
        let mut references = 0;
        let mut elided = None;
        while let Some((reference, lifetime)) = reference_type_parts(ty.text) {
            references += 1;
            if trait_object_pointee_has_ambiguous_bounds(reference.pointee) {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedTraitBody,
                    span: ty.span,
                });
            }
            if let Some(mut token) = lifetime {
                token.span.start += ty.span.start;
                token.span.end += ty.span.start;
                self.check_method_lifetime(token, names)?;
                if token.text == "'_" {
                    elided.get_or_insert(token.span);
                }
            } else {
                elided.get_or_insert(Span {
                    start: ty.span.start,
                    end: ty.span.start + 1,
                });
            }
            ty = ty.referent_or_self();
        }
        let mut lexer = Lexer::new(ty.text);
        let mut nested = false;
        while let Ok(Some(token)) = lexer.next_token() {
            if token.is_lifetime() || matches!(token.text, "&" | "&&") {
                nested = true;
                break;
            }
        }
        Ok((references, nested, elided))
    }

    fn method_body(
        &mut self,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
        lifetime_names: &[Option<&'source str>],
    ) -> Result<TraitMethodBody<'source>, ParseError> {
        let open = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedBody)?;
        while let Some(token) = self.peek()? {
            if token.kind == TokenKind::CloseBrace {
                break;
            }
            if self.take_text(";")?.is_some() {
                continue;
            }
            if self.take_text("let")?.is_some() {
                return self
                    .method_local_body(has_receiver, parameter_names, lifetime_names)
                    .map(|(branch, _)| TraitMethodBody::Branch(branch));
            }
            let explicit_return = self.take_text("return")?;
            let token = if let Some(keyword) = explicit_return {
                let value = self
                    .peek()?
                    .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
                if matches!(value.kind, TokenKind::Semicolon | TokenKind::CloseBrace) {
                    self.close_method_body_tail(true)?;
                    return Ok(TraitMethodBody::Branch(TraitMethodBranch::Value(
                        TraitMethodValue::Unit(keyword.span),
                    )));
                }
                value
            } else {
                token
            };
            if token.text == "if" {
                self.take()?;
                let condition = self
                    .peek()?
                    .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
                let condition = self.method_body_value(condition, has_receiver, parameter_names)?;
                let (then_branch, then_returns) =
                    self.method_conditional_arm(has_receiver, parameter_names, lifetime_names)?;
                let (else_branch, else_returns) = if self.take_text("else")?.is_some() {
                    let (branch, returns) =
                        self.method_conditional_arm(has_receiver, parameter_names, lifetime_names)?;
                    (Some(branch), returns)
                } else {
                    (None, false)
                };
                if else_branch.is_none() && then_returns && explicit_return.is_none() {
                    while self.take_text(";")?.is_some() {}
                    if self
                        .peek()?
                        .is_some_and(|token| token.kind != TokenKind::CloseBrace)
                    {
                        // Only the false path can reach the remaining method body.
                        let (continuation, _) =
                            self.method_branch_tail(has_receiver, parameter_names, lifetime_names)?;
                        return Ok(TraitMethodBody::Conditional {
                            if_span: token.span,
                            condition,
                            then_branch,
                            else_branch: Some(continuation),
                        });
                    }
                }
                let unit_arms = matches!(
                    then_branch,
                    TraitMethodBranch::Value(TraitMethodValue::Unit(_))
                ) && matches!(
                    else_branch,
                    Some(TraitMethodBranch::Value(TraitMethodValue::Unit(_)))
                );
                self.close_method_body_tail(
                    explicit_return.is_some()
                        || else_branch.is_none()
                        || unit_arms
                        || (then_returns && else_returns),
                )?;
                return Ok(TraitMethodBody::Conditional {
                    if_span: token.span,
                    condition,
                    then_branch,
                    else_branch,
                });
            }
            let value = self.method_body_value(token, has_receiver, parameter_names)?;
            if explicit_return.is_none() && matches!(value, TraitMethodValue::Unit(_)) {
                if self.take_text(";")?.is_some() {
                    continue;
                }
                break;
            }
            self.close_method_body_tail(explicit_return.is_some())?;
            return Ok(TraitMethodBody::Branch(TraitMethodBranch::Value(value)));
        }
        let close = self.expect_kind(
            TokenKind::CloseBrace,
            ParseErrorKind::UnsupportedTraitDefaultBody,
        )?;
        Ok(TraitMethodBody::Branch(TraitMethodBranch::Value(
            TraitMethodValue::Unit(Span {
                start: open.span.start,
                end: close.span.end,
            }),
        )))
    }

    fn method_local_body(
        &mut self,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
        lifetime_names: &[Option<&'source str>],
    ) -> Result<(TraitMethodBranch<'source>, bool), ParseError> {
        let name = self.value_identifier()?;
        if name.text == "_" {
            return Err(self.error(ParseErrorKind::ExpectedIdentifier, Some(name)));
        }
        let ty = if self.take_text(":")?.is_some() {
            let ty = self.type_until_kinds_or_text(&[TokenKind::Semicolon], "=")?;
            self.method_reference_lifetimes(ty, lifetime_names)?;
            Some(ty)
        } else {
            None
        };
        if self.take_text("=")?.is_none() {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::ExpectedEquals, token));
        }
        let token = self
            .peek()?
            .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
        let initializer = self.method_body_value(token, has_receiver, parameter_names)?;
        self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
        while self.take_text(";")?.is_some() {}
        let explicit_return = self.take_text("return")?.is_some();
        let token = self
            .peek()?
            .ok_or_else(|| self.error(ParseErrorKind::MethodLocalMustBeReturned, None))?;
        let returned = self.method_body_value(token, false, &[Some(name.text)])?;
        if !matches!(
            returned,
            TraitMethodValue::Input {
                source: TraitMethodBodyInput::Parameter(0),
                ..
            }
        ) {
            return Err(ParseError {
                kind: ParseErrorKind::MethodLocalMustBeReturned,
                span: returned.span(),
            });
        }
        self.close_method_body_tail(explicit_return)?;
        let branch = if let Some(ty) = ty {
            TraitMethodBranch::TypedLocal {
                ty,
                initializer,
                return_span: returned.span(),
            }
        } else {
            // A sole returned use supplies the result expectation to an inferred local.
            TraitMethodBranch::Value(initializer)
        };
        Ok((branch, explicit_return))
    }

    fn method_conditional_arm(
        &mut self,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
        lifetime_names: &[Option<&'source str>],
    ) -> Result<(TraitMethodBranch<'source>, bool), ParseError> {
        let open = self.expect_kind(
            TokenKind::OpenBrace,
            ParseErrorKind::UnsupportedTraitDefaultBody,
        )?;
        if let Some(close) = self.take_text("}")? {
            return Ok((
                TraitMethodBranch::Value(TraitMethodValue::Unit(Span {
                    start: open.span.start,
                    end: close.span.end,
                })),
                false,
            ));
        }
        self.method_branch_tail(has_receiver, parameter_names, lifetime_names)
    }

    fn method_branch_tail(
        &mut self,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
        lifetime_names: &[Option<&'source str>],
    ) -> Result<(TraitMethodBranch<'source>, bool), ParseError> {
        if self.take_text("let")?.is_some() {
            return self.method_local_body(has_receiver, parameter_names, lifetime_names);
        }
        let explicit_return = self.take_text("return")?;
        let token = self
            .peek()?
            .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
        let value = match explicit_return {
            Some(keyword) if matches!(token.kind, TokenKind::Semicolon | TokenKind::CloseBrace) => {
                TraitMethodValue::Unit(keyword.span)
            }
            _ => self.method_body_value(token, has_receiver, parameter_names)?,
        };
        self.close_method_body_tail(explicit_return.is_some())?;
        Ok((TraitMethodBranch::Value(value), explicit_return.is_some()))
    }

    fn method_body_input(
        token: Token<'source>,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
    ) -> Option<TraitMethodBodyInput> {
        if token.text == "self" && has_receiver {
            return Some(TraitMethodBodyInput::Receiver);
        }
        token
            .value_identifier()
            .filter(|name| name.text != "_")
            .and_then(|name| {
                parameter_names
                    .iter()
                    .position(|bound| *bound == Some(name.text))
            })
            .map(TraitMethodBodyInput::Parameter)
    }

    fn method_body_atom(
        &mut self,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
    ) -> Result<TraitMethodValue<'source>, ParseError> {
        let prefix = if let Some(not) = self.take_text("!")? {
            Some((TraitMethodUnaryOp::Not, not))
        } else {
            self.take_text("-")?
                .map(|minus| (TraitMethodUnaryOp::Negate, minus))
        };
        let token = self
            .peek()?
            .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
        let mut value = if token.kind == TokenKind::Integer {
            self.take()?;
            let span = Span {
                start: prefix.map_or(token.span.start, |(_, sign)| sign.span.start),
                end: token.span.end,
            };
            TraitMethodValue::Integer {
                literal: &self.source[span.start..span.end],
                span,
            }
        } else if matches!(token.kind, TokenKind::Character | TokenKind::ByteCharacter)
            || matches!(token.text, "true" | "false")
        {
            self.take()?;
            TraitMethodValue::ScalarLiteral {
                literal: token.text,
                span: token.span,
            }
        } else {
            let source =
                Self::method_body_input(token, has_receiver, parameter_names).ok_or_else(|| {
                    self.error(ParseErrorKind::UnsupportedTraitDefaultBody, Some(token))
                })?;
            self.take()?;
            TraitMethodValue::Input {
                source,
                span: token.span,
            }
        };
        if let Some((operator, prefix)) = prefix {
            match value {
                TraitMethodValue::Input { source, span } => {
                    value = TraitMethodValue::UnaryInput {
                        operator,
                        source,
                        span: Span {
                            start: prefix.span.start,
                            end: span.end,
                        },
                    };
                }
                TraitMethodValue::Integer { .. } if operator == TraitMethodUnaryOp::Negate => {}
                _ => {
                    return Err(
                        self.error(ParseErrorKind::UnsupportedTraitDefaultBody, Some(token))
                    );
                }
            }
        }
        Ok(value)
    }

    fn open_method_body_groups(&mut self, existing: usize) -> Result<usize, ParseError> {
        let mut depth = existing;
        while let Some(open) = self.take_text("(")? {
            if depth == MAX_DELIMITER_DEPTH {
                return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(open)));
            }
            depth += 1;
        }
        Ok(depth - existing)
    }

    fn take_method_body_group_closings(
        &mut self,
        groups: &mut usize,
        end: &mut usize,
    ) -> Result<(), ParseError> {
        while *groups != 0 {
            let Some(close) = self.take_text(")")? else {
                break;
            };
            *end = close.span.end;
            *groups -= 1;
        }
        Ok(())
    }

    fn close_method_body_groups(
        &mut self,
        groups: usize,
        mut end: usize,
    ) -> Result<usize, ParseError> {
        for _ in 0..groups {
            end = self
                .expect_kind(
                    TokenKind::CloseParen,
                    ParseErrorKind::UnsupportedTraitDefaultBody,
                )?
                .span
                .end;
        }
        Ok(end)
    }

    fn method_body_operator(
        &mut self,
    ) -> Result<Option<(Token<'source>, crate::BinaryOperator)>, ParseError> {
        Ok(self.peek()?.and_then(|token| {
            let (operator, _) = crate::expression::binary_operator(token.text)?;
            Some((token, operator))
        }))
    }

    fn method_body_binary_value(
        &mut self,
        first: Token<'source>,
        existing_groups: usize,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
    ) -> Result<(TraitMethodValue<'source>, usize, usize), ParseError> {
        let mut groups = self.open_method_body_groups(existing_groups)?;
        let mut value = if groups != 0
            && self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::CloseParen)
        {
            TraitMethodValue::Unit(first.span)
        } else {
            self.method_body_atom(has_receiver, parameter_names)?
        };
        let mut end = value.span().end;
        self.take_method_body_group_closings(&mut groups, &mut end)?;
        if let Some((operator_token, operator)) = self.method_body_operator()?
            && matches!(
                operator,
                crate::BinaryOperator::Equal
                    | crate::BinaryOperator::NotEqual
                    | crate::BinaryOperator::Less
                    | crate::BinaryOperator::LessEqual
                    | crate::BinaryOperator::Greater
                    | crate::BinaryOperator::GreaterEqual
                    | crate::BinaryOperator::Add
                    | crate::BinaryOperator::Subtract
                    | crate::BinaryOperator::Multiply
                    | crate::BinaryOperator::Divide
                    | crate::BinaryOperator::Remainder
            )
        {
            let left = value.binary_operand().ok_or_else(|| {
                self.error(
                    ParseErrorKind::UnsupportedTraitDefaultBody,
                    Some(operator_token),
                )
            })?;
            self.take()?;
            let right_groups = self.open_method_body_groups(existing_groups + groups)?;
            let right_token = self.peek()?;
            let right_value = self.method_body_atom(has_receiver, parameter_names)?;
            let right = right_value.binary_operand().ok_or_else(|| {
                self.error(ParseErrorKind::UnsupportedTraitDefaultBody, right_token)
            })?;
            end = self.close_method_body_groups(right_groups, right_value.span().end)?;
            let expression = TraitMethodBinaryExpression {
                left,
                right,
                operator,
                span: Span {
                    start: value.span().start,
                    end,
                },
            };
            value = if matches!(
                operator,
                crate::BinaryOperator::Add
                    | crate::BinaryOperator::Subtract
                    | crate::BinaryOperator::Multiply
                    | crate::BinaryOperator::Divide
                    | crate::BinaryOperator::Remainder
            ) {
                TraitMethodValue::Arithmetic(expression)
            } else {
                TraitMethodValue::Comparison(expression)
            };
            self.take_method_body_group_closings(&mut groups, &mut end)?;
        }
        Ok((value, groups, end))
    }

    fn method_body_value(
        &mut self,
        first: Token<'source>,
        has_receiver: bool,
        parameter_names: &[Option<&str>],
    ) -> Result<TraitMethodValue<'source>, ParseError> {
        let (mut value, groups, mut end) =
            self.method_body_binary_value(first, 0, has_receiver, parameter_names)?;
        if let Some((operator_token, operator)) = self.method_body_operator()?
            && matches!(
                operator,
                crate::BinaryOperator::LogicalAnd | crate::BinaryOperator::LogicalOr
            )
        {
            let left = value.logical_operand().ok_or_else(|| {
                self.error(
                    ParseErrorKind::UnsupportedTraitDefaultBody,
                    Some(operator_token),
                )
            })?;
            self.take()?;
            let first = self
                .peek()?
                .ok_or_else(|| self.error(ParseErrorKind::UnsupportedTraitDefaultBody, None))?;
            let (right_value, right_groups, right_end) =
                self.method_body_binary_value(first, groups, has_receiver, parameter_names)?;
            let right = right_value.logical_operand().ok_or_else(|| {
                self.error(ParseErrorKind::UnsupportedTraitDefaultBody, Some(first))
            })?;
            end = self.close_method_body_groups(right_groups, right_end)?;
            value = TraitMethodValue::Logical {
                left,
                right,
                operator,
                span: Span {
                    start: value.span().start,
                    end,
                },
            };
        }
        end = self.close_method_body_groups(groups, end)?;
        if let TraitMethodValue::Unit(span) = &mut value {
            span.end = end;
        }
        Ok(value)
    }

    fn close_method_body_tail(&mut self, allow_semicolons: bool) -> Result<(), ParseError> {
        if allow_semicolons {
            while self.take_text(";")?.is_some() {}
        }
        self.expect_kind(
            TokenKind::CloseBrace,
            ParseErrorKind::UnsupportedTraitDefaultBody,
        )
        .map(|_| ())
    }

    fn trait_method_signature(
        &mut self,
        trait_parameters: &[Option<&'source str>],
    ) -> Result<TraitMethodSignature<'source>, ParseError> {
        let name = self.value_identifier()?;
        let mut generic_parameters = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut generic_parameter_count = 0;
        let mut lifetime_parameters = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut lifetime_parameter_count = 0;
        if self.take_text("<")?.is_some() {
            loop {
                if generic_parameter_count + lifetime_parameter_count == generic_parameters.len() {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::TooManyGenericArguments, token));
                }
                if self.peek()?.is_some_and(Token::is_lifetime) {
                    let lifetime = self.take()?.unwrap();
                    if generic_parameter_count != 0 {
                        return Err(self.error(
                            ParseErrorKind::MethodLifetimeParameterAfterType,
                            Some(lifetime),
                        ));
                    }
                    let Some(name) = lifetime
                        .lifetime_identifier()
                        .filter(|name| *name != "static")
                    else {
                        return Err(self.error(
                            ParseErrorKind::InvalidMethodLifetimeParameter,
                            Some(lifetime),
                        ));
                    };
                    if lifetime_parameters[..lifetime_parameter_count].contains(&Some(name)) {
                        return Err(self.error(
                            ParseErrorKind::DuplicateMethodGenericParameter,
                            Some(lifetime),
                        ));
                    }
                    lifetime_parameters[lifetime_parameter_count] = Some(name);
                    lifetime_parameter_count += 1;
                } else {
                    let parameter = self.named_identifier()?;
                    let spelling = Some(parameter.text);
                    if trait_parameters.contains(&spelling)
                        || generic_parameters[..generic_parameter_count].contains(&spelling)
                    {
                        return Err(self.error(
                            ParseErrorKind::DuplicateMethodGenericParameter,
                            Some(parameter),
                        ));
                    }
                    generic_parameters[generic_parameter_count] = spelling;
                    generic_parameter_count += 1;
                }
                if self.take_text(">")?.is_some() {
                    break;
                }
                self.expect_kind(TokenKind::Comma, ParseErrorKind::ExpectedParameterSeparator)?;
                if self.take_text(">")?.is_some() {
                    break;
                }
            }
        }
        self.expect_kind(
            TokenKind::OpenParen,
            ParseErrorKind::ExpectedParameterSeparator,
        )?;
        let mut borrowed = self.take_text("&")?.is_some();
        let mut mutable = false;
        let mut receiver_lifetime = None;
        let lifetime_names = &lifetime_parameters[..lifetime_parameter_count];
        if borrowed {
            if self.peek()?.is_some_and(Token::is_lifetime) {
                let lifetime = self.take()?.unwrap();
                self.check_method_lifetime(lifetime, lifetime_names)?;
                receiver_lifetime = Some(lifetime.text);
            }
            mutable = self.take_text("mut")?.is_some();
        }
        let mut parameter_mut = if borrowed {
            None
        } else {
            self.take_text("mut")?
        };
        let receiver = self.take_text("self")?.is_some();
        let mut first_mutable_binding = if receiver { parameter_mut.take() } else { None };
        if borrowed && !receiver {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::UnsupportedTraitBody, token));
        }
        if receiver && !borrowed && self.take_text(":")?.is_some() {
            let ty = self.type_until(&[TokenKind::Comma, TokenKind::CloseParen])?;
            self.method_reference_lifetimes(ty, lifetime_names)?;
            if let Some((reference, lifetime)) = reference_type_parts(ty.text) {
                borrowed = true;
                mutable = reference.mutable;
                receiver_lifetime = lifetime.map(|token| token.text);
            }
            if ungrouped_type(ty.referent_or_self().text) != "Self" {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedTraitBody,
                    span: ty.span,
                });
            }
        }
        if receiver
            && !self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::CloseParen)
        {
            self.expect_kind(TokenKind::Comma, ParseErrorKind::ExpectedParameterSeparator)?;
        }
        let mut parameters: [Option<TypeRef<'source>>; MAX_TRAIT_METHOD_PARAMETERS] =
            [None; MAX_TRAIT_METHOD_PARAMETERS];
        let mut parameter_names = [None; MAX_TRAIT_METHOD_PARAMETERS];
        let mut first_grouped_binding = None;
        let mut duplicate_parameter = None;
        let mut parameter_count = 0;
        while parameter_mut.is_some()
            || self
                .peek()?
                .is_some_and(|token| token.kind != TokenKind::CloseParen)
        {
            let enabled = parameter_mut.is_some() || self.cfg_attributes_enabled()?;
            if enabled && parameter_count == parameters.len() {
                let token = self.peek()?;
                return Err(self.error(ParseErrorKind::TooManyParameters, token));
            }
            let mut binding = match parameter_mut.take() {
                Some(binding) => Some(binding),
                None => self.take_text("mut")?,
            };
            let (groups, opening) = if binding.is_none() {
                self.parameter_groups()?
            } else {
                (0, None)
            };
            if groups != 0 {
                binding = self.take_text("mut")?;
            }
            let name = self.value_identifier()?;
            let parameter = self.parameter_after_name(name, groups)?;
            if let Some(binding) = binding
                && parameter.name == "_"
            {
                return Err(self.error(
                    ParseErrorKind::MutableWildcardMethodParameter,
                    Some(binding),
                ));
            }
            if enabled {
                first_grouped_binding = first_grouped_binding.or(opening);
                first_mutable_binding = first_mutable_binding.or(binding);
                if parameter.name != "_"
                    && parameter_names[..parameter_count].contains(&Some(parameter.name))
                {
                    duplicate_parameter.get_or_insert(name.span);
                }
                parameter_names[parameter_count] = Some(parameter.name);
                parameters[parameter_count] = Some(parameter.ty);
                parameter_count += 1;
            }
            if self.take_text(",")?.is_none() {
                break;
            }
        }
        self.expect_kind(
            TokenKind::CloseParen,
            ParseErrorKind::ExpectedParameterSeparator,
        )?;
        let return_type =
            if self.take_text("->")?.is_some() {
                Some(self.scan_delimited_type(
                    &[TokenKind::Semicolon, TokenKind::OpenBrace],
                    TypeScanMode::MethodReturn,
                )?)
            } else {
                None
            };
        let receiver_bound = self.associated_type_receiver_bound()?;
        if let Some(span) = duplicate_parameter {
            return Err(ParseError {
                kind: ParseErrorKind::DuplicateMethodParameterBinding,
                span,
            });
        }
        let body = if self
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::OpenBrace)
        {
            Some(self.method_body(
                receiver,
                &parameter_names[..parameter_count],
                lifetime_names,
            )?)
        } else {
            if let Some(binding) = first_grouped_binding {
                return Err(self.error(
                    ParseErrorKind::GroupedMethodBindingRequiresBody,
                    Some(binding),
                ));
            }
            if let Some(binding) = first_mutable_binding {
                return Err(self.error(
                    ParseErrorKind::MutableMethodBindingRequiresBody,
                    Some(binding),
                ));
            }
            self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
            None
        };
        let mut input_references = 0;
        let mut nested_input_lifetime = false;
        for ty in parameters.iter().flatten().copied() {
            let (references, nested, _) = self.method_reference_lifetimes(ty, lifetime_names)?;
            input_references += references;
            nested_input_lifetime |= nested;
        }
        if let Some(ty) = return_type {
            let (_, _, elided) = self.method_reference_lifetimes(ty, lifetime_names)?;
            if let Some(span) = elided
                && !borrowed
                && (input_references != 1 || nested_input_lifetime)
            {
                return Err(ParseError {
                    kind: ParseErrorKind::MethodResultLifetimeRequired,
                    span,
                });
            }
        }
        let receiver = receiver.then_some(if borrowed {
            TraitMethodReceiver::Borrowed {
                mutable,
                lifetime: receiver_lifetime.filter(|name| *name != "'_"),
            }
        } else {
            TraitMethodReceiver::Value
        });
        let method = TraitMethodSignature {
            name: name.text,
            name_span: name.span,
            receiver,
            generic_parameters,
            generic_parameter_count,
            parameters,
            return_type,
            body,
            receiver_bound,
        };
        for ty in method.non_receiver_types() {
            if let Ok(Some(projection)) = ty.referent_or_self().parse_trait_projection() {
                self.validate_trait_reference_scope(
                    projection.trait_name,
                    projection.trait_name_span,
                    trait_parameters,
                )?;
                self.validate_trait_reference_scope(
                    projection.trait_name,
                    projection.trait_name_span,
                    method.generic_parameters(),
                )?;
            }
        }
        Ok(method)
    }

    fn trait_constant_item(
        &mut self,
        constants: &mut [Option<TraitAssociatedConstant<'source>>; MAX_TRAIT_ASSOCIATED_CONSTANTS],
        count: &mut usize,
        methods: &[Option<TraitMethodSignature<'source>>],
        trait_parameters: &[Option<&'source str>],
        requires_initializer: bool,
        enabled: bool,
    ) -> Result<(), ParseError> {
        let name = self.value_identifier()?;
        let error = |kind| ParseError {
            kind,
            span: name.span,
        };
        if enabled {
            if *count == constants.len() {
                return Err(error(ParseErrorKind::TooManyAssociatedConstants));
            }
            if constants[..*count]
                .iter()
                .flatten()
                .any(|item| item.name == name.text)
                || methods.iter().flatten().any(|item| item.name == name.text)
            {
                return Err(error(ParseErrorKind::DuplicateTraitValue));
            }
        }
        self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedType)?;
        let ty = self.type_until_kinds_or_text(&[TokenKind::Semicolon], "=")?;
        if enabled && let Ok(Some(projection)) = ty.parse_trait_projection() {
            self.validate_trait_reference_scope(
                projection.trait_name,
                projection.trait_name_span,
                trait_parameters,
            )?;
        }
        let initializer = if self.take_text("=")?.is_some() {
            Some(self.initializer()?)
        } else {
            if requires_initializer {
                let token = self.peek()?;
                return Err(self.error(ParseErrorKind::ExpectedEquals, token));
            }
            self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
            None
        };
        if enabled {
            constants[*count] = Some(TraitAssociatedConstant {
                name: name.text,
                name_span: name.span,
                ty,
                initializer,
            });
            *count += 1;
        }
        Ok(())
    }

    fn trait_item_attribute(
        &mut self,
        name: Token<'source>,
        depth: usize,
        enabled: &mut bool,
        hint: &mut Option<Token<'source>>,
    ) -> Result<(), ParseError> {
        match name.text {
            "cfg" => *enabled &= self.cfg_attribute_condition()?,
            "cfg_attr" => {
                self.conditional_attributes(name, depth, |parser, attribute| {
                    parser.trait_item_attribute(attribute, depth + 1, enabled, hint)
                })?;
            }
            _ if self.parse_optimization_hint(name, depth != 0)? => {
                hint.get_or_insert(name);
            }
            _ => return Err(self.error(ParseErrorKind::UnsupportedAttribute, Some(name))),
        }
        Ok(())
    }

    fn trait_item_attributes(&mut self) -> Result<(bool, Option<Token<'source>>), ParseError> {
        let mut enabled = true;
        let mut hint = None;
        while self.take_text("#")?.is_some() {
            self.expect_kind(
                TokenKind::OpenBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
            let name = self.identifier()?;
            self.trait_item_attribute(name, 0, &mut enabled, &mut hint)?;
            self.expect_kind(
                TokenKind::CloseBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
        }
        Ok((enabled, hint))
    }

    fn trait_method_item(
        &mut self,
        methods: &mut [Option<TraitMethodSignature<'source>>; MAX_TRAIT_METHODS],
        method_count: &mut usize,
        constants: &[Option<TraitAssociatedConstant<'source>>],
        parameters: &[Option<&'source str>],
        requires_body: bool,
        attributes: (bool, Option<Token<'source>>),
    ) -> Result<(), ParseError> {
        let (enabled, hint) = attributes;
        self.take()?;

        let method = self.trait_method_signature(parameters)?;
        if !enabled {
            return Ok(());
        }
        if method.body.is_none() && hint.is_some() {
            return Err(self.error(ParseErrorKind::OptimizationHintRequiresMethodBody, hint));
        }
        let error = |kind| ParseError {
            kind,
            span: method.name_span,
        };
        if *method_count == methods.len() {
            return Err(error(ParseErrorKind::TooManyTraitMethods));
        }
        if methods[..*method_count]
            .iter()
            .flatten()
            .any(|known| known.name == method.name)
        {
            return Err(error(ParseErrorKind::DuplicateTraitMethod));
        }
        if constants
            .iter()
            .flatten()
            .any(|item| item.name == method.name)
        {
            return Err(error(ParseErrorKind::DuplicateTraitValue));
        }
        if requires_body && method.body.is_none() {
            return Err(error(ParseErrorKind::ExpectedBody));
        }
        methods[*method_count] = Some(method);
        *method_count += 1;
        Ok(())
    }

    fn trait_declaration(&mut self, public: bool) -> Result<TraitDeclaration<'source>, ParseError> {
        self.require_declaration_name(TokenKind::OpenBrace, ParseErrorKind::ExpectedTraitName)?;
        let name = self.named_identifier()?;
        let mut generic_parameters = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut generic_parameter_defaults = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut generic_parameter_count = 0usize;
        let mut relaxed_sized = RelaxedSizedBounds::default();
        let mut where_predicates = [None; MAX_FUNCTION_WHERE_PREDICATES];
        let mut where_predicate_count = 0usize;
        if self.take_text("<")?.is_some() {
            loop {
                if generic_parameter_count == MAX_SOURCE_TRAIT_ARGUMENTS {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::TooManyGenericArguments, token));
                }
                let parameter = self.named_identifier()?;
                generic_parameters[generic_parameter_count] = Some(parameter.text);
                generic_parameter_count += 1;
                if self.parse_type_parameter_bounds(
                    parameter,
                    generic_parameter_count - 1,
                    &mut relaxed_sized,
                    &mut where_predicates,
                    &mut where_predicate_count,
                )? {
                    break;
                }
                if self.take_text("=")?.is_some() {
                    let (default, consumed_generic_close) =
                        self.type_until_comma_or_generic_close(false)?;
                    generic_parameter_defaults[generic_parameter_count - 1] = Some(default);
                    if consumed_generic_close {
                        break;
                    }
                }
                if self.take_text(",")?.is_some() {
                    continue;
                }
                let close = self.take()?;
                if !close.is_some_and(|token| token.text == ">") {
                    return Err(self.error(ParseErrorKind::UnterminatedDelimiter, close));
                }
                break;
            }
        }
        let mut supertraits = [None; MAX_TRAIT_SUPERTRAITS];
        let mut supertrait_count = 0usize;
        if self.take_text(":")?.is_some() {
            loop {
                if supertrait_count == MAX_TRAIT_SUPERTRAITS {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::TooManySupertraits, token));
                }
                let supertrait = self.local_trait_reference()?;
                self.validate_trait_reference_scope(
                    supertrait.text,
                    supertrait.span,
                    &generic_parameters[..generic_parameter_count],
                )?;
                let (mut arguments, mut argument_count, consumed_outer_close) =
                    self.source_trait_arguments()?;
                if consumed_outer_close {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::ExpectedBody, token));
                }
                if arguments[..argument_count]
                    .iter()
                    .flatten()
                    .any(|argument| argument.text.contains('='))
                {
                    let mut desugared = [None; MAX_FUNCTION_WHERE_PREDICATES];
                    let mut desugared_count = 0usize;
                    self.push_implemented_trait_bound(
                        TypeRef {
                            text: "Self",
                            span: name.span,
                        },
                        supertrait,
                        arguments,
                        argument_count,
                        &mut desugared,
                        &mut desugared_count,
                    )?;
                    let Some(TraitImplementationWherePredicate::Implemented {
                        trait_arguments,
                        trait_argument_count,
                        ..
                    }) = desugared[0]
                    else {
                        unreachable!()
                    };
                    arguments = trait_arguments;
                    argument_count = trait_argument_count;
                    if where_predicate_count + desugared_count - 1 > MAX_FUNCTION_WHERE_PREDICATES {
                        return Err(
                            self.error(ParseErrorKind::TooManyWherePredicates, Some(supertrait))
                        );
                    }
                    for predicate in desugared[1..desugared_count].iter().flatten() {
                        where_predicates[where_predicate_count] = Some(*predicate);
                        where_predicate_count += 1;
                    }
                }
                supertraits[supertrait_count] = Some(TraitSupertrait {
                    name: supertrait.text,
                    span: supertrait.span,
                    unqualified: self
                        .trait_reference_is_unqualified(supertrait.text, supertrait.span),
                    arguments,
                    argument_count,
                });
                supertrait_count += 1;
                if self.take_text("+")?.is_none() {
                    break;
                }
            }
        }
        let (explicit_predicates, explicit_predicate_count) = self.where_predicates(
            ParseErrorKind::ExpectedEquals,
            Some((
                &generic_parameters[..generic_parameter_count],
                &mut relaxed_sized,
            )),
        )?;
        if where_predicate_count + explicit_predicate_count > MAX_FUNCTION_WHERE_PREDICATES {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::TooManyWherePredicates, token));
        }
        where_predicates[where_predicate_count..where_predicate_count + explicit_predicate_count]
            .copy_from_slice(&explicit_predicates[..explicit_predicate_count]);
        where_predicate_count += explicit_predicate_count;
        self.validate_trait_bound_scopes(
            &where_predicates[..where_predicate_count],
            &generic_parameters[..generic_parameter_count],
        )?;
        let open = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedBody)?;
        let mut associated_types = [None; MAX_TRAIT_ASSOCIATED_TYPES];
        let mut associated_type_count = 0usize;
        let mut methods: [Option<TraitMethodSignature<'source>>; MAX_TRAIT_METHODS] =
            [None; MAX_TRAIT_METHODS];
        let mut method_count = 0;
        let mut associated_constants = [None; MAX_TRAIT_ASSOCIATED_CONSTANTS];
        let mut associated_constant_count = 0;
        let close = loop {
            if self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::CloseBrace)
            {
                break self.take()?.unwrap();
            }
            let attributes = self.trait_item_attributes()?;
            let (enabled, hint) = attributes;
            if self.peek()?.is_some_and(|token| token.text == "fn") {
                self.trait_method_item(
                    &mut methods,
                    &mut method_count,
                    &associated_constants[..associated_constant_count],
                    &generic_parameters[..generic_parameter_count],
                    false,
                    attributes,
                )?;
                continue;
            }
            if enabled && let Some(hint) = hint {
                return Err(self.error(
                    ParseErrorKind::OptimizationHintRequiresMethodBody,
                    Some(hint),
                ));
            }
            if self.take_text("const")?.is_some() {
                self.trait_constant_item(
                    &mut associated_constants,
                    &mut associated_constant_count,
                    &methods[..method_count],
                    &generic_parameters[..generic_parameter_count],
                    false,
                    enabled,
                )?;
                continue;
            }
            if enabled && associated_type_count == MAX_TRAIT_ASSOCIATED_TYPES {
                let token = self.peek()?;
                return Err(self.error(ParseErrorKind::TooManyAssociatedTypes, token));
            }
            let keyword = self.take()?;
            if !keyword.is_some_and(|token| token.text == "type") {
                return Err(self.error(ParseErrorKind::UnsupportedTraitBody, keyword));
            }
            let associated = self.named_identifier()?;
            let mut relaxed_sized = RelaxedSizedBounds::default();
            let mut explicit_sized = false;
            let mut named_sized_requirements: Option<Span> = None;
            if self.take_text(":")?.is_some() {
                loop {
                    if let Some(question) = self.take_text("?")? {
                        self.parse_relaxed_sized_bound(question, 0, &mut relaxed_sized)?;
                    } else {
                        let bound = self.local_trait_reference()?;
                        let path = SizedMarkerPath::from_reference(
                            bound.text,
                            self.trait_reference_is_unqualified(bound.text, bound.span),
                        );
                        explicit_sized = true;
                        if let Some(path) = path {
                            relaxed_sized.marker_scopes.require(path, bound.span);
                        } else {
                            // Resolve these names once the module import bindings are known.
                            named_sized_requirements.get_or_insert(bound.span).end = bound.span.end;
                        }
                    }
                    if self.take_text("+")?.is_none() {
                        break;
                    }
                }
            }
            let leading_bound = self.associated_type_receiver_bound()?;
            let default = if self.take_text("=")?.is_some() {
                Some(self.type_until_kind_or_text(TokenKind::Semicolon, "where")?)
            } else {
                None
            };
            let receiver_bound = match leading_bound {
                Some(bound) => Some(bound),
                None => self.associated_type_receiver_bound()?,
            };
            self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
            if enabled {
                associated_types[associated_type_count] = Some(TraitAssociatedTypeDeclaration {
                    name: associated.text,
                    span: associated.span,
                    default,
                    receiver_bound,
                    requires_sized: explicit_sized || relaxed_sized.parameters == 0,
                    sized_marker_scopes: relaxed_sized.marker_scopes,
                    named_sized_relaxation: relaxed_sized.named_marker_spans[0],
                    named_sized_requirements,
                });
                associated_type_count += 1;
            }
        };
        Ok(TraitDeclaration {
            public,
            name: name.text,
            name_span: name.span,
            generic_parameters,
            generic_parameter_defaults,
            generic_parameter_count,
            relaxed_sized,
            supertraits,
            supertrait_count,
            where_predicates,
            where_predicate_count,
            associated_types,
            associated_type_count,
            associated_constants,
            associated_constant_count,
            methods,
            method_count,
            body: Span {
                start: open.span.start,
                end: close.span.end,
            },
        })
    }

    fn trait_implementation(
        &mut self,
    ) -> Result<(TraitImplementation<'source>, Option<ParseError>), ParseError> {
        let mut generic_parameters = [None; MAX_SOURCE_TRAIT_ARGUMENTS];
        let mut generic_parameter_count = 0usize;
        let mut relaxed_sized = RelaxedSizedBounds::default();
        let mut where_predicates = [None; MAX_FUNCTION_WHERE_PREDICATES];
        let mut where_predicate_count = 0usize;
        if self.take_text("<")?.is_some() {
            loop {
                if generic_parameter_count == MAX_SOURCE_TRAIT_ARGUMENTS {
                    let token = self.peek()?;
                    return Err(self.error(ParseErrorKind::TooManyGenericArguments, token));
                }
                let parameter = self.named_identifier()?;
                generic_parameters[generic_parameter_count] = Some(parameter.text);
                generic_parameter_count += 1;
                if self.parse_type_parameter_bounds(
                    parameter,
                    generic_parameter_count - 1,
                    &mut relaxed_sized,
                    &mut where_predicates,
                    &mut where_predicate_count,
                )? {
                    break;
                }
                if self.take_text(",")?.is_some() {
                    continue;
                }
                match self.take()? {
                    Some(close) if close.text == ">" => break,
                    Some(token) => {
                        return Err(self.error(
                            ParseErrorKind::ExpectedImplGenericParameterSeparator,
                            Some(token),
                        ));
                    }
                    None => return Err(self.error(ParseErrorKind::UnterminatedDelimiter, None)),
                }
            }
        }
        let trait_name = self.local_trait_reference()?;
        self.validate_trait_reference_scope(
            trait_name.text,
            trait_name.span,
            &generic_parameters[..generic_parameter_count],
        )?;
        let (trait_arguments, trait_argument_count, consumed_outer_close) =
            self.source_trait_arguments()?;
        if consumed_outer_close {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::ExpectedFor, token));
        }
        let for_keyword = self.take()?;
        if !for_keyword.is_some_and(|token| token.text == "for") {
            return Err(self.error(ParseErrorKind::ExpectedFor, for_keyword));
        }
        let self_type = self.type_until_kind_or_text(TokenKind::OpenBrace, "where")?;
        let (explicit_predicates, explicit_predicate_count) = self.where_predicates(
            ParseErrorKind::ExpectedEquals,
            Some((
                &generic_parameters[..generic_parameter_count],
                &mut relaxed_sized,
            )),
        )?;
        if where_predicate_count + explicit_predicate_count > MAX_FUNCTION_WHERE_PREDICATES {
            let token = self.peek()?;
            return Err(self.error(ParseErrorKind::TooManyWherePredicates, token));
        }
        where_predicates[where_predicate_count..where_predicate_count + explicit_predicate_count]
            .copy_from_slice(&explicit_predicates[..explicit_predicate_count]);
        where_predicate_count += explicit_predicate_count;
        self.validate_trait_bound_scopes(
            &where_predicates[..where_predicate_count],
            &generic_parameters[..generic_parameter_count],
        )?;
        let open = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedBody)?;
        let clone_body = matches!(trait_name.text, "Clone" | "core::clone::Clone" | "::core::clone::Clone")
            .then(|| (self.lexer.clone(), self.lookahead));
        let mut associated_types = [None; MAX_TRAIT_ASSOCIATED_TYPES];
        let mut associated_type_count = 0usize;
        let mut methods = [None; MAX_TRAIT_METHODS];
        let mut method_count = 0;
        let mut associated_constants = [None; MAX_TRAIT_ASSOCIATED_CONSTANTS];
        let mut associated_constant_count = 0;
        let (body_end, deferred_method_error) = loop {
            if self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::CloseBrace)
            {
                break (self.take()?.unwrap().span.end, None);
            }
            let attributes = self.trait_item_attributes()?;
            let (enabled, hint) = attributes;
            if self.peek()?.is_some_and(|token| token.text == "fn") {
                if let Err(error) = self.trait_method_item(
                    &mut methods,
                    &mut method_count,
                    &associated_constants[..associated_constant_count],
                    &generic_parameters[..generic_parameter_count],
                    true,
                    attributes,
                ) {
                    let Some((lexer, lookahead)) = clone_body else {
                        return Err(error);
                    };
                    // Check coherence after import and alias resolution, even if
                    // the explicit clone method uses an unsupported body form.
                    self.lexer = lexer;
                    self.lookahead = lookahead;
                    break (self.delimited_group(open)?.end, Some(error));
                }
                continue;
            }
            if enabled && let Some(hint) = hint {
                return Err(self.error(
                    ParseErrorKind::OptimizationHintRequiresMethodBody,
                    Some(hint),
                ));
            }
            if self.take_text("const")?.is_some() {
                self.trait_constant_item(
                    &mut associated_constants,
                    &mut associated_constant_count,
                    &methods[..method_count],
                    &generic_parameters[..generic_parameter_count],
                    true,
                    enabled,
                )?;
                continue;
            }
            if enabled && associated_type_count == MAX_TRAIT_ASSOCIATED_TYPES {
                let token = self.peek()?;
                return Err(self.error(ParseErrorKind::TooManyAssociatedTypes, token));
            }
            let keyword = self.take()?;
            if !keyword.is_some_and(|token| token.text == "type") {
                return Err(self.error(ParseErrorKind::UnsupportedTraitImplementationBody, keyword));
            }
            let associated = self.named_identifier()?;
            let leading_bound = self.associated_type_receiver_bound()?;
            let equals = self.take()?;
            if !equals.is_some_and(|token| token.text == "=") {
                return Err(self.error(ParseErrorKind::ExpectedEquals, equals));
            }
            let value = self.type_until_kind_or_text(TokenKind::Semicolon, "where")?;
            let receiver_bound = match leading_bound {
                Some(bound) => Some(bound),
                None => self.associated_type_receiver_bound()?,
            };
            if enabled
                && generic_parameter_count != 0
                && let Ok(Some(projection)) = value.parse_trait_projection()
            {
                self.validate_trait_reference_scope(
                    projection.trait_name,
                    projection.trait_name_span,
                    &generic_parameters[..generic_parameter_count],
                )?;
            }
            self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
            if enabled {
                associated_types[associated_type_count] = Some(TraitAssociatedTypeImplementation {
                    name: associated.text,
                    name_span: associated.span,
                    value,
                    receiver_bound,
                });
                associated_type_count += 1;
            }
        };
        let implementation = TraitImplementation {
            generic_parameters,
            generic_parameter_count,
            relaxed_sized,
            trait_name: trait_name.text,
            trait_name_span: trait_name.span,
            trait_arguments,
            trait_argument_count,
            self_type,
            where_predicates,
            where_predicate_count,
            associated_types,
            associated_type_count,
            associated_constants,
            associated_constant_count,
            methods,
            method_count,
            body: Span {
                start: open.span.start,
                end: body_end,
            },
        };
        Ok((implementation, deferred_method_error))
    }

    // A restricted visibility is explicit, but does not create a public export.
    fn visibility(&mut self) -> Result<Option<bool>, ParseError> {
        Ok(self.parse_visibility()?.legacy())
    }

    fn parse_visibility(&mut self) -> Result<ParsedVisibility, ParseError> {
        if self.take_text("pub")?.is_none() {
            return Ok(ParsedVisibility::Inherited);
        }
        if self.take_text("(")?.is_none() {
            return Ok(ParsedVisibility::Public);
        }
        self.take_text("in")?;
        let scope = self.take()?;
        let visibility = match scope.map(|token| token.text) {
            Some("crate") => ParsedVisibility::Crate,
            Some("self") => ParsedVisibility::SelfModule,
            _ => return Err(self.error(ParseErrorKind::UnsupportedVisibilityScope, scope)),
        };
        self.expect_kind(
            TokenKind::CloseParen,
            ParseErrorKind::ExpectedVisibilityDelimiter,
        )?;
        Ok(visibility)
    }

    fn member_cfg_condition(
        &mut self,
        attribute: Token<'source>,
        depth: usize,
    ) -> Result<bool, ParseError> {
        match attribute.text {
            "cfg" => self.cfg_attribute_condition(),
            "cfg_attr" => {
                let mut enabled = true;
                self.conditional_attributes(attribute, depth, |parser, child| {
                    enabled &= parser.member_cfg_condition(child, depth + 1)?;
                    Ok(())
                })?;
                Ok(enabled)
            }
            _ => Err(self.error(ParseErrorKind::UnsupportedAttribute, Some(attribute))),
        }
    }

    fn cfg_attributes_enabled(&mut self) -> Result<bool, ParseError> {
        let mut enabled = true;
        while self.take_text("#")?.is_some() {
            self.expect_kind(
                TokenKind::OpenBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
            let attribute = self.identifier()?;
            enabled &= self.member_cfg_condition(attribute, 0)?;
            self.expect_kind(
                TokenKind::CloseBracket,
                ParseErrorKind::ExpectedAttributeDelimiter,
            )?;
        }
        Ok(enabled)
    }

    fn struct_fields(
        &mut self,
        declaration: &mut StructDeclaration<'source>,
        named: bool,
    ) -> Result<(), ParseError> {
        let (closing_kind, closing_text) = if named {
            (TokenKind::CloseBrace, "}")
        } else {
            (TokenKind::CloseParen, ")")
        };
        while self.take_text(closing_text)?.is_none() {
            let field = self.peek()?;
            let enabled = self.cfg_attributes_enabled()?;
            if enabled && declaration.field_count == MAX_STRUCT_FIELDS {
                return Err(self.error(ParseErrorKind::TooManyStructFields, field));
            }
            let public = self.visibility()?.unwrap_or(false);
            let name = if named {
                let name = self.value_identifier()?;
                if name.text == "_" {
                    return Err(self.error(ParseErrorKind::ExpectedIdentifier, Some(name)));
                }
                self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedStructFieldColon)?;
                if enabled
                    && declaration
                        .fields()
                        .iter()
                        .flatten()
                        .any(|prior| prior.name == Some(name.text))
                {
                    return Err(self.error(ParseErrorKind::DuplicateStructField, Some(name)));
                }
                Some(name)
            } else {
                None
            };
            let ty = self.scan_delimited_type(
                &[TokenKind::Comma, closing_kind],
                named.then_some(ParseErrorKind::ExpectedStructFieldSeparator)
                    .map_or(TypeScanMode::Plain, TypeScanMode::NamedField),
            )?;
            if enabled {
                declaration.fields[declaration.field_count] = Some(StructField {
                    public,
                    name: name.map(|name| name.text),
                    name_span: name.map(|name| name.span),
                    ty,
                });
                declaration.field_count += 1;
            }
            if self.take_text(closing_text)?.is_some() {
                return Ok(());
            }
            self.expect_kind(TokenKind::Comma, ParseErrorKind::ExpectedStructFieldSeparator)?;
        }
        Ok(())
    }

    fn enum_discriminant(
        &mut self,
        representation: crate::IntegerType,
        zero: u128,
        maximum: u128,
    ) -> Result<(u128, bool), ParseError> {
        use crate::expression::IntegerAssociatedConstant;
        use crate::{CastType, ExprKind, IntegerType, UnaryOperator};

        let (text, span) = self.initializer_until(
            &[TokenKind::Comma, TokenKind::CloseBrace],
            ParseErrorKind::ExpectedEnumVariantSeparator,
        )?;
        let absolute = |relative: Span| Span {
            start: span.start + relative.start,
            end: span.start + relative.end,
        };
        let mut literal = Self::new(text);
        let literal_value = literal.enum_literal_discriminant(representation, zero, maximum);
        if literal.peek()?.is_none() {
            return literal_value
                .map(|value| (value, false))
                .map_err(|error| ParseError {
                    span: absolute(error.span),
                    ..error
                });
        }

        let invalid = |relative: Span| ParseError {
            kind: ParseErrorKind::InvalidEnumDiscriminantExpression,
            span: absolute(relative),
        };
        let expression = crate::ExpressionParser::<MAX_ENUM_DISCRIMINANT_NODES>::new(text)
            .without_block_bindings()
            .parse()
            .map_err(|error| invalid(error.span))?;
        let mut uses_pointer_width =
            matches!(representation, IntegerType::Isize | IntegerType::Usize);
        for node in expression.nodes().iter().flatten() {
            uses_pointer_width |= match node.kind {
                ExprKind::Integer(literal) => matches!(literal.suffix, Some("isize" | "usize")),
                ExprKind::IntegerAssociatedConstant {
                    integer_type,
                    constant:
                        IntegerAssociatedConstant::Minimum
                        | IntegerAssociatedConstant::Maximum
                        | IntegerAssociatedConstant::Bits,
                }
                | ExprKind::Cast {
                    target: CastType::Integer(integer_type),
                    ..
                } => matches!(integer_type, IntegerType::Isize | IntegerType::Usize),
                ExprKind::Bool(_)
                | ExprKind::Char(_)
                | ExprKind::ByteChar(_)
                | ExprKind::Unary {
                    operator: UnaryOperator::Negate | UnaryOperator::Not,
                    ..
                }
                | ExprKind::Binary { .. }
                | ExprKind::InlineConst { .. } => false,
                _ => return Err(invalid(node.span)),
            };
        }
        let invalid_result = ParseError {
            kind: ParseErrorKind::InvalidEnumDiscriminantExpression,
            span,
        };
        let bits = crate::semantics::evaluate_closed_integer(&expression, representation)
            .map_err(|_| invalid_result)?;
        // The sign bit maps a signed integer's representation to the ordered discriminant.
        let value = bits ^ zero;
        (value <= maximum)
            .then_some((value, uses_pointer_width))
            .ok_or(invalid_result)
    }

    fn enum_literal_discriminant(
        &mut self,
        representation: crate::IntegerType,
        zero: u128,
        maximum: u128,
    ) -> Result<u128, ParseError> {
        let minus = self.take_text("-")?;
        if minus.is_some() && !representation.is_signed() {
            return Err(self.error(ParseErrorKind::InvalidEnumDiscriminant, minus));
        }
        let token = self.take()?;
        let literal = token
            .and_then(|token| match token.kind {
                TokenKind::Integer => crate::expression::decode_integer(token)
                    .ok()
                    .filter(|literal| {
                        literal
                            .suffix
                            .is_none_or(|suffix| suffix == representation.name())
                    })
                    .map(|literal| literal.value),
                TokenKind::ByteCharacter if representation == crate::IntegerType::U8 => {
                    crate::expression::decode_byte_character(token)
                        .ok()
                        .map(u128::from)
                }
                _ => None,
            })
            .ok_or_else(|| self.error(ParseErrorKind::InvalidEnumDiscriminant, token))?;
        let value = if minus.is_some() {
            zero.checked_sub(literal)
        } else {
            zero.checked_add(literal)
        };
        value
            .filter(|value| *value <= maximum)
            .ok_or_else(|| self.error(ParseErrorKind::InvalidEnumDiscriminant, token))
    }

    fn enum_variant_payload(
        &mut self,
        opening: Token<'source>,
        representation: EnumPayloadLayout<'source>,
        resolve_layout: Option<&dyn Fn(&'source str) -> Option<HostedEnumLayout>>,
    ) -> Result<Option<ParsedEnumPayload<'source>>, ParseError> {
        let tag_size = match representation {
            EnumPayloadLayout::Fields { tag_size } => u128::from(tag_size),
            EnumPayloadLayout::Transparent
            | EnumPayloadLayout::Fieldless
            | EnumPayloadLayout::NativeTuple
            | EnumPayloadLayout::NominalExternal(_) => 0,
        };
        let named = opening.kind == TokenKind::OpenBrace;
        let (closing_kind, closing_text) = if named {
            (TokenKind::CloseBrace, "}")
        } else {
            (TokenKind::CloseParen, ")")
        };
        let layout = HostedEnumLayout {
            size: tag_size,
            alignment: tag_size.max(1),
        };
        let separator_error = if named {
            ParseErrorKind::ExpectedEnumVariantFieldSeparator
        } else {
            ParseErrorKind::ExpectedStructFieldSeparator
        };
        let mut payload = ParsedEnumPayload {
            layout,
            needs_type_resolution: false,
            uses_nominal_lifetime: false,
            native_field: None,
            #[cfg(test)]
            nominal_tuple_field: None,
        };
        let mut names = [None; MAX_STRUCT_FIELDS];
        let mut count = 0;
        while self.take_text(closing_text)?.is_none() {
            let field = self.peek()?;
            let enabled = self.cfg_attributes_enabled()?;
            if enabled && count == MAX_STRUCT_FIELDS {
                return Err(self.error(ParseErrorKind::TooManyStructFields, field));
            }
            if named {
                let name = self.value_identifier()?;
                if name.text == "_" {
                    return Err(self.error(ParseErrorKind::ExpectedIdentifier, Some(name)));
                }
                self.expect_kind(TokenKind::Colon, ParseErrorKind::ExpectedStructFieldColon)?;
                if enabled {
                    if names[..count].contains(&Some(name.text)) {
                        return Err(self.error(ParseErrorKind::DuplicateStructField, Some(name)));
                    }
                    names[count] = Some(name.text);
                }
            }
            let ty = self.scan_delimited_type(
                &[TokenKind::Comma, closing_kind],
                named.then_some(separator_error)
                    .map_or(TypeScanMode::Plain, TypeScanMode::NamedField),
            )?;
            if enabled {
                if matches!(representation, EnumPayloadLayout::Fieldless) {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnsupportedEnumDeclaration,
                        span: ty.span,
                    });
                }
                if let EnumPayloadLayout::NominalExternal(lifetime) = representation {
                    let invalid = ParseError {
                        kind: ParseErrorKind::UnsupportedExternalEnumDeclaration,
                        span: ty.span,
                    };
                    if !named && count != 0 {
                        return Err(invalid);
                    }
                    payload.uses_nominal_lifetime |=
                        nominal_enum_field_lifetime(ungrouped_type(ty.text), lifetime)
                            .ok_or(invalid)?;
                    #[cfg(test)]
                    if !named {
                        payload.nominal_tuple_field = Some(ty);
                    }
                } else if matches!(representation, EnumPayloadLayout::NativeTuple) {
                    if flat_type_name(ty.text).is_none() || payload.native_field.replace(ty).is_some() {
                        return Err(ParseError {
                            kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                            span: ty.span,
                        });
                    }
                } else {
                    let field = hosted_enum_payload_layout(ty.text)
                        .or_else(|| {
                            if let Some(resolve_layout) = resolve_layout {
                                return resolve_layout(ty.text);
                            }
                            if enum_payload_type_needs_resolution(ty.text) {
                                payload.needs_type_resolution = true;
                                // Module parsing completes deferred layouts before returning.
                                Some(HostedEnumLayout {
                                    size: 0,
                                    alignment: 1,
                                })
                            } else {
                                None
                            }
                        })
                        .ok_or(ParseError {
                            kind: ParseErrorKind::UnsupportedEnumPayload,
                            span: ty.span,
                        })?;
                    if matches!(representation, EnumPayloadLayout::Transparent)
                        && payload.layout.contributes_layout()
                        && field.contributes_layout()
                    {
                        return Err(ParseError {
                            kind: ParseErrorKind::TooManyTransparentEnumFields,
                            span: ty.span,
                        });
                    }
                    payload.layout.append(field).ok_or(ParseError {
                        kind: ParseErrorKind::EnumPayloadLayoutOverflow,
                        span: ty.span,
                    })?;
                }
                count += 1;
            }
            if self.take_text(closing_text)?.is_some() {
                break;
            }
            self.expect_kind(TokenKind::Comma, separator_error)?;
        }
        Ok((count != 0).then_some(payload))
    }

    fn disabled_enum_variant(&mut self) -> Result<(), ParseError> {
        if let Some(open) = self
            .peek()?
            .filter(|token| EnumVariantForm::delimited_by(token.kind).is_some())
        {
            self.take()?;
            self.delimited_group(open)?;
        }
        if self.take_text("=")?.is_some() {
            let (text, span) = self.initializer_until(
                &[TokenKind::Comma, TokenKind::CloseBrace],
                ParseErrorKind::ExpectedEnumVariantSeparator,
            )?;
            ExpressionParser::<MAX_ENUM_DISCRIMINANT_NODES>::new(text)
                .without_block_bindings()
                .parse()
                .map_err(|error| ParseError {
                    kind: ParseErrorKind::InvalidEnumDiscriminantExpression,
                    span: Span {
                        start: span.start + error.span.start,
                        end: span.start + error.span.end,
                    },
                })?;
        }
        Ok(())
    }

    fn enum_variant_separator(&mut self) -> Result<(), ParseError> {
        if !self
            .peek()?
            .is_some_and(|token| token.kind == TokenKind::CloseBrace)
        {
            self.expect_kind(
                TokenKind::Comma,
                ParseErrorKind::ExpectedEnumVariantSeparator,
            )?;
        }
        Ok(())
    }

    fn enum_variant(
        &mut self,
        representation: crate::IntegerType,
        zero: u128,
        maximum: u128,
        previous: Option<u128>,
        payload_representation: Option<EnumPayloadLayout<'source>>,
        resolve_layout: Option<&dyn Fn(&'source str) -> Option<HostedEnumLayout>>,
    ) -> Result<Option<ParsedEnumVariant<'source>>, ParseError> {
        let enabled = self.cfg_attributes_enabled()?;
        let variant = self.take()?;
        let variant = variant
            .and_then(Token::value_identifier)
            .filter(|token| token.text != "_")
            .ok_or_else(|| self.error(ParseErrorKind::ExpectedEnumVariantName, variant))?;
        if !enabled {
            self.disabled_enum_variant()?;
            return Ok(None);
        }
        let mut form = EnumVariantForm::Unit;
        let mut payload_layout = None;
        if let Some(opening) = self.peek()?
            && let Some((delimited_form, closing)) = EnumVariantForm::delimited_by(opening.kind)
        {
            let first = self.lexer.clone().next_token().map_err(Self::lexical)?;
            let representation = match payload_representation {
                Some(EnumPayloadLayout::NativeTuple) => (delimited_form == EnumVariantForm::Tuple
                    && first.is_some_and(|token| {
                        token.kind == TokenKind::Pound || token.value_identifier().is_some()
                    }))
                .then_some(EnumPayloadLayout::NativeTuple),
                other => other,
            }
            .or_else(|| {
                first
                    .is_some_and(|token| token.kind == TokenKind::Pound)
                    .then_some(EnumPayloadLayout::Fieldless)
            });
            if first.is_some_and(|token| token.kind == closing) {
                self.take()?;
                self.take()?;
                form = delimited_form;
            } else if let Some(representation) = representation {
                self.take()?;
                payload_layout = self.enum_variant_payload(opening, representation, resolve_layout)?;
                form = delimited_form;
            }
        }
        let explicit_discriminant = self.take_text("=")?;
        let (value, uses_pointer_width) = if explicit_discriminant.is_some() {
            self.enum_discriminant(representation, zero, maximum)?
        } else if let Some(previous) = previous {
            let value = previous
                .checked_add(1)
                .filter(|value| *value <= maximum)
                .ok_or_else(|| {
                    self.error(ParseErrorKind::EnumDiscriminantOverflow, Some(variant))
                })?;
            (value, false)
        } else {
            (zero, false)
        };
        Ok(Some(ParsedEnumVariant {
            name: variant,
            value,
            uses_pointer_width,
            form,
            payload_layout,
            explicit_discriminant,
        }))
    }

    fn enum_declaration(
        &mut self,
        keyword: Token<'source>,
        public: bool,
        enum_repr: Option<(crate::IntegerType, u8)>,
        attributes: &ItemAttributes<'source>,
        external_lifetime: Option<&mut bool>,
    ) -> Result<EnumDeclaration<'source>, ParseError> {
        let ItemAttributes {
            c_repr,
            combined_enum_repr: combined_repr,
            repr_align,
            repr_rust,
            repr_transparent,
            ..
        } = *attributes;
        let native_repr = enum_repr.is_none();
        let c_only = c_repr && combined_repr.is_none();
        let (representation, bits) = enum_repr.unwrap_or((crate::IntegerType::Isize, 64));
        let name = self.take()?;
        let name = name.and_then(Token::value_identifier)
            .filter(|token| token.text != "_" && !is_primitive_type_name(token.text))
            .ok_or_else(|| self.error(ParseErrorKind::ExpectedEnumName, name))?;
        let unsupported = || ParseError {
            kind: ParseErrorKind::UnsupportedEnumDeclaration,
            span: Span { start: keyword.span.start, end: name.span.end },
        };
        let nominal_external = external_lifetime.is_some();
        let lifetime = if let Some(has_lifetime) = external_lifetime
            && self.take_text("<")?.is_some()
        {
            let parameter = self.take()?;
            let lifetime = parameter.and_then(Token::lifetime_identifier)
                .filter(|name| *name != "static")
                .ok_or_else(|| self.error(ParseErrorKind::UnsupportedExternalEnumDeclaration, parameter))?;
            self.take_text(",")?;
            if self.take_text(">")?.is_none() {
                let token = self.peek()?;
                return Err(self.error(ParseErrorKind::UnsupportedExternalEnumDeclaration, token));
            }
            *has_lifetime = true;
            Some(lifetime)
        } else {
            None
        };
        if self.peek()?.is_some_and(|token| matches!(token.text, "<" | "where")) {
            return Err(unsupported());
        }
        let opening = self.expect_kind(TokenKind::OpenBrace, ParseErrorKind::ExpectedEnumBody)?;

        let mut names = [None; MAX_ENUM_VARIANTS];
        let mut discriminants = [0u128; MAX_ENUM_VARIANTS];
        let mut count = 0;
        let signed = representation.is_signed();
        let pointer_sized = matches!(
            representation,
            crate::IntegerType::Isize | crate::IntegerType::Usize
        );
        // Bias signed values so each implicit successor increments by one.
        let zero = if signed { 1u128 << (bits - 1) } else { 0 };
        let maximum = u128::MAX >> (128 - bits);
        let mut previous: Option<u128> = None;
        let mut pointer_width_requirement = None;
        let hosted_tag_size = if c_only { 4 } else { u16::from(bits / 8) };
        // Integer representations put the tag in each variant. C puts it before the union.
        let payload_representation = if nominal_external {
            Some(EnumPayloadLayout::NominalExternal(lifetime))
        } else if repr_transparent {
            Some(EnumPayloadLayout::Transparent)
        } else if native_repr {
            repr_align.is_none().then_some(EnumPayloadLayout::NativeTuple)
        } else {
            let tag_size = if c_repr { 0 } else { hosted_tag_size };
            Some(EnumPayloadLayout::Fields { tag_size })
        };
        let mut hosted_data_layout = None;
        let mut needs_type_resolution = false;
        let mut native_payload_field = None;
        let mut multiple_native_payloads = false;
        let mut uses_nominal_lifetime = false;
        let mut first_explicit_discriminant = None;
        let mut has_nonunit_variant = false;
        let mut has_explicit_nonunit_discriminant = false;
        let mut fits_c_int = true;
        let mut fits_c_uint = true;
        let close = loop {
            if let Some(close) = self.take_text("}")? {
                if count == 0
                    && (!native_repr || repr_rust || repr_align.is_some() || repr_transparent)
                {
                    return Err(self.error(ParseErrorKind::EmptyRepresentedEnum, Some(close)));
                }
                break close;
            }
            let Some(ParsedEnumVariant {
                name: variant,
                value,
                uses_pointer_width,
                form,
                payload_layout,
                explicit_discriminant,
            }) = self.enum_variant(
                representation,
                zero,
                maximum,
                previous,
                payload_representation,
                None,
            )?
            else {
                self.enum_variant_separator()?;
                continue;
            };
            if repr_transparent && count != 0 {
                return Err(self.error(
                    ParseErrorKind::TransparentEnumRequiresOneVariant,
                    Some(variant),
                ));
            }
            let nonunit = form != EnumVariantForm::Unit;
            uses_nominal_lifetime |= payload_layout.as_ref().is_some_and(|payload| payload.uses_nominal_lifetime);
            if let Some(field) = payload_layout.as_ref().and_then(|payload| payload.native_field) {
                if has_nonunit_variant && native_payload_field.is_none() {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                        span: field.span,
                    });
                }
                multiple_native_payloads |= native_payload_field.replace(field).is_some();
            } else {
                if nonunit && native_payload_field.is_some() {
                    return Err(self.error(
                        ParseErrorKind::UnsupportedNativeEnumPayload,
                        Some(variant),
                    ));
                }
                if let Some(payload) = payload_layout
                    && !nominal_external
                {
                    hosted_data_layout
                        .get_or_insert(payload.layout)
                        .include_variant(payload.layout);
                    needs_type_resolution |= payload.needs_type_resolution;
                }
            }
            first_explicit_discriminant = first_explicit_discriminant.or(explicit_discriminant);
            has_nonunit_variant |= nonunit;
            has_explicit_nonunit_discriminant |= nonunit && explicit_discriminant.is_some();
            if (native_repr || c_only)
                && has_nonunit_variant
                && let Some(discriminant) = first_explicit_discriminant
            {
                return Err(self.error(
                    ParseErrorKind::ExplicitEnumDiscriminantRequiresIntegerRepresentation,
                    Some(discriminant),
                ));
            }
            if self.peek()?.is_some_and(|token| {
                matches!(token.kind, TokenKind::OpenParen | TokenKind::OpenBrace)
            }) {
                return Err(unsupported());
            }
            if names[..count].contains(&Some(variant.text)) {
                return Err(self.error(ParseErrorKind::DuplicateEnumVariant, Some(variant)));
            }
            if c_only {
                let signed_half = 1u128 << 31;
                fits_c_int &= ((zero - signed_half)..(zero + signed_half)).contains(&value);
                fits_c_uint &= (zero..=zero + u128::from(u32::MAX)).contains(&value);
                if !fits_c_int && !fits_c_uint {
                    return Err(self.error(
                        ParseErrorKind::UnsupportedCEnumDiscriminant,
                        Some(variant),
                    ));
                }
            }
            if discriminants[..count].contains(&value) {
                return Err(self.error(ParseErrorKind::DuplicateEnumDiscriminant, Some(variant)));
            }
            let slot = names.get_mut(count).ok_or_else(|| {
                self.error(ParseErrorKind::TooManyEnumVariants, Some(variant))
            })?;
            *slot = Some(variant.text);
            discriminants[count] = value;
            count += 1;
            previous = Some(value);
            if pointer_sized || uses_pointer_width {
                let required = if uses_pointer_width {
                    crate::TargetLayout::X86_64.pointer_bits()
                } else {
                    // For a negative value, the sign bit supplies one extra negative value.
                    let magnitude = if value < zero {
                        zero - value - 1
                    } else {
                        value - zero
                    };
                    (u128::BITS - magnitude.leading_zeros()) as u8 + u8::from(signed)
                };
                if pointer_width_requirement.is_none_or(|(width, _)| required > width) {
                    pointer_width_requirement = Some((required, variant.span));
                }
            }
            self.enum_variant_separator()?;
        };
        let derived_clone = if let Some(derive) = &attributes.derive
            && !attributes.disabled
            && matches!(derive.input, DeriveInput::Clone)
        {
            if has_nonunit_variant {
                return Err(self.error(
                    ParseErrorKind::DeriveCloneRequiresFieldlessEnum,
                    Some(derive.name),
                ));
            }
            true
        } else {
            false
        };
        if !has_nonunit_variant && let Some(hint) = combined_repr {
            return Err(self.error(ParseErrorKind::ConflictingEnumRepresentation, Some(hint)));
        }
        let hosted_data_layout = if let Some(union) = hosted_data_layout {
            let overflow = || self.error(ParseErrorKind::EnumPayloadLayoutOverflow, Some(name));
            Some(
                union
                    .finish_enum(
                        c_repr.then_some(hosted_tag_size),
                        repr_align.map_or(1, u128::from),
                    )
                    .ok_or_else(overflow)?,
            )
        } else {
            None
        };
        if lifetime.is_some() && !uses_nominal_lifetime {
            return Err(self.error(ParseErrorKind::UnsupportedExternalEnumDeclaration, Some(name)));
        }
        let pending_payload = if nominal_external && has_nonunit_variant {
            Some(PendingEnumPayload::NominalExternal)
        } else if multiple_native_payloads {
            Some(PendingEnumPayload::NativeUniformInteger { source_start: opening.span.end })
        } else if let Some(field) = native_payload_field {
            if flat_type_name(field.text).is_some_and(|(name, qualified)| {
                !qualified && is_primitive_type_name(name)
            }) {
                return Err(unsupported());
            }
            if count < 2 {
                return Err(ParseError {
                    kind: ParseErrorKind::UnsupportedNativeEnumPayload,
                    span: field.span,
                });
            }
            Some(PendingEnumPayload::NativeNiche {
                field,
                unit_variants: (count - 1) as u16,
            })
        } else {
            needs_type_resolution.then_some(PendingEnumPayload::Represented {
                source_start: opening.span.end,
            })
        };
        let native_unit_variants = (native_repr
            && !repr_transparent
            && repr_align.is_none()
            && !has_nonunit_variant
            && first_explicit_discriminant.is_none())
        .then_some(count as u16);
        Ok(EnumDeclaration {
            public,
            name: name.text,
            name_span: name.span,
            representation: if combined_repr.is_some() {
                EnumRepresentation::CWithInteger(representation)
            } else if c_only {
                EnumRepresentation::C
            } else if repr_transparent {
                EnumRepresentation::Transparent
            } else if native_repr {
                EnumRepresentation::Native {
                    bytes: native_enum_byte_size(&discriminants[..count], zero),
                }
            } else {
                EnumRepresentation::Integer(representation)
            },
            repr_align,
            hosted_data_layout,
            derived_clone,
            has_explicit_nonunit_discriminant,
            pointer_width_requirement,
            pending_payload,
            native_unit_variants,
            variants: &self.source[opening.span.end..close.span.end],
            configuration_target: self.configuration_target,
            configuration_features: self.configuration_features,
        })
    }

    fn struct_declaration(
        &mut self,
        keyword: Token<'source>,
        public: bool,
        c_repr: bool,
        repr_transparent: bool,
        repr_align: Option<u32>,
        repr_pack: Option<u32>,
        external_lifetimes: Option<&mut [Option<&'source str>; MAX_EXTERNAL_RECORD_LIFETIMES]>,
    ) -> Result<StructDeclaration<'source>, ParseError> {
        let name = self.take()?;
        let Some(identifier) = name
            .and_then(Token::value_identifier)
            .filter(|token| token.text != "_")
        else {
            return Err(self.error(ParseErrorKind::ExpectedStructName, name));
        };

        if let Some(lifetimes) = external_lifetimes
            && self.take_text("<")?.is_some()
        {
            self.external_record_lifetime_parameters(lifetimes)?;
        }
        let next = self.peek()?;
        if !is_primitive_type_name(identifier.text)
            && let Some(opening) = next
            && matches!(
                opening.kind,
                TokenKind::Semicolon | TokenKind::OpenBrace | TokenKind::OpenParen
            )
        {
            let mut declaration = StructDeclaration {
                public,
                c_repr,
                repr_transparent,
                repr_align,
                repr_pack,
                name: identifier.text,
                name_span: identifier.span,
                has_value_constructor: opening.kind != TokenKind::OpenBrace,
                fields: [None; MAX_STRUCT_FIELDS],
                field_count: 0,
            };
            self.take()?;
            match opening.kind {
                TokenKind::OpenBrace => self.struct_fields(&mut declaration, true)?,
                TokenKind::OpenParen => {
                    self.struct_fields(&mut declaration, false)?;
                    self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
                }
                _ => {}
            }
            return Ok(declaration);
        }
        let has_body_start = next.is_some_and(|token| {
            matches!(token.text, "{" | "<" | "where" | "(" | ";")
        });
        if !has_body_start {
            let span = next.map_or(
                Span {
                    start: identifier.span.end,
                    end: identifier.span.end,
                },
                |token| token.span,
            );
            return Err(ParseError { kind: ParseErrorKind::ExpectedStructBody, span });
        }

        Err(ParseError {
            kind: ParseErrorKind::UnsupportedStructDeclaration,
            span: Span {
                start: keyword.span.start,
                end: identifier.span.end,
            },
        })
    }

    fn value_identifier(&mut self) -> Result<Token<'source>, ParseError> {
        let token = self.take()?;
        token
            .and_then(Token::value_identifier)
            .ok_or_else(|| self.error(ParseErrorKind::ExpectedIdentifier, token))
    }

    // Distinguish an omitted name from a present token that is not a valid identifier.
    fn require_declaration_name(
        &mut self,
        next_kind: TokenKind,
        missing_name: ParseErrorKind,
    ) -> Result<(), ParseError> {
        let token = self.peek()?;
        if token.is_none_or(|token| token.kind == next_kind) {
            return Err(self.error(missing_name, token));
        }
        Ok(())
    }

    fn named_identifier(&mut self) -> Result<Token<'source>, ParseError> {
        let identifier = self.value_identifier()?;
        if identifier.text == "_" {
            return Err(self.error(ParseErrorKind::ExpectedIdentifier, Some(identifier)));
        }
        Ok(identifier)
    }

    fn use_alias<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &mut self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        target: Token<'source>,
        scope: UseScope<'source>,
        public: bool,
    ) -> Result<UseAlias<'source>, ParseError> {
        let external = match scope {
            UseScope::CoreMemory => Some(ExternalUse::Layout(
                crate::expression::BuiltinNames::from_import(target.text)
                    .ok_or_else(|| self.error(ParseErrorKind::UnsupportedUsePath, Some(target)))?,
            )),
            UseScope::CorePrimitive if supported_core_primitive(target.text) => {
                Some(ExternalUse::Primitive)
            }
            UseScope::CoreMarker(relative_root) if target.text == "Sized" => {
                Some(ExternalUse::SizedMarker { relative_root })
            }
            UseScope::CoreAssertion(relative_root) if target.text == "assert" => {
                Some(ExternalUse::Assertion { relative_root })
            }
            UseScope::ExternalType { root, absolute } => Some(
                module.external_type_import(root.text, target.text, (!absolute).then_some(root.span))
                    .ok_or_else(|| self.error(ParseErrorKind::UnsupportedUsePath, Some(target)))?,
            ),
            UseScope::CorePrimitive | UseScope::CoreMarker(_) => {
                return Err(self.error(ParseErrorKind::UnsupportedUsePath, Some(target)));
            }
            _ => None,
        };
        let name = if self.take_text("as")?.is_some() {
            self.value_identifier()?
        } else if external.is_some() || matches!(scope, UseScope::Enum(_)) {
            target
        } else {
            let expected_alias = self.peek()?;
            return Err(self.error(ParseErrorKind::UnsupportedUsePath, expected_alias));
        };
        Ok(UseAlias {
            public,
            target: target.text,
            target_span: target.span,
            name: name.text,
            name_span: name.span,
            enum_owner: match scope {
                UseScope::Enum(owner) => Some(owner),
                _ => None,
            },
            external,
        })
    }

    fn use_group_members(
        &mut self,
        mut parse_member: impl FnMut(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        while self.take_text("}")?.is_none() {
            parse_member(self)?;
            if self.take_text("}")?.is_some() {
                break;
            }
            self.expect_kind(TokenKind::Comma, ParseErrorKind::ExpectedUseSeparator)?;
        }
        Ok(())
    }

    fn use_tree<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &mut self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        scope: UseScope<'source>,
        group_depth: usize,
        public: bool,
    ) -> Result<(), ParseError> {
        if scope == UseScope::Inactive {
            self.take_text("::")?;
            // Read the path syntax without selecting an import namespace.
            while !self
                .peek()?
                .is_some_and(|token| token.kind == TokenKind::OpenBrace)
            {
                if self.take_text("*")?.is_some() {
                    return Ok(());
                }
                let segment = self.take()?;
                let valid = segment.is_some_and(|token| {
                    matches!(token.text, "crate" | "self" | "super")
                        || token
                            .value_identifier()
                            .is_some_and(|name| name.text != "_")
                });
                if !valid {
                    return Err(self.error(ParseErrorKind::ExpectedIdentifier, segment));
                }
                if self.take_text("::")?.is_none() {
                    if self.take_text("as")?.is_some() {
                        self.value_identifier()?;
                    }
                    return Ok(());
                }
            }
        }
        if let Some(open) = self.take_text("{")? {
            if group_depth == MAX_DELIMITER_DEPTH {
                return Err(self.error(ParseErrorKind::NestingLimitExceeded, Some(open)));
            }
            return self.use_group_members(|parser| {
                parser.use_tree(module, scope, group_depth + 1, public)
            });
        }

        let absolute = scope == UseScope::Root && self.take_text("::")?.is_some();
        let target = self.take()?;
        if scope == UseScope::Root
            && (absolute || !self.peek()?.is_some_and(|token| token.text == "as"))
        {
            let root =
                target.ok_or_else(|| self.error(ParseErrorKind::UnsupportedUsePath, None))?;
            let root_name = root.identifier().unwrap_or(root).text;
            let scope = match (absolute, root_name) {
                (_, "core") => UseScope::Core {
                    root: root.span,
                    absolute,
                },
                (false, "self" | "crate") => UseScope::Local,
                (_, _) if module.supplies_external_crate(root_name) => {
                    UseScope::ExternalType { root: root.identifier().unwrap_or(root), absolute }
                }
                (false, _)
                    if self.peek()?.is_some_and(|token| token.kind == TokenKind::PathSeparator) =>
                {
                    let owner = root
                        .value_identifier()
                        .filter(|name| name.text != "_")
                        .ok_or_else(|| self.error(ParseErrorKind::UnsupportedUsePath, Some(root)))?;
                    UseScope::Enum(owner)
                }
                _ => return Err(self.error(ParseErrorKind::UnsupportedUsePath, Some(root))),
            };
            self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::UnsupportedUsePath)?;
            return self.use_tree(module, scope, group_depth, public);
        }

        let scope = if let UseScope::Core { root, absolute } = scope {
            let relative_root = (!absolute).then_some(root);
            let member = target.and_then(Token::identifier).map(|name| name.text);
            if member == Some("assert") {
                UseScope::CoreAssertion(relative_root)
            } else {
                let scope = match member {
                    Some("mem") => UseScope::CoreMemory,
                    Some("primitive") => UseScope::CorePrimitive,
                    Some("marker") => UseScope::CoreMarker(relative_root),
                    _ => {
                        return Err(ParseError {
                            kind: ParseErrorKind::UnsupportedUsePath,
                            span: root,
                        });
                    }
                };
                self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::UnsupportedUsePath)?;
                if let Some(span) = relative_root {
                    match scope {
                        UseScope::CorePrimitive => {
                            module.relative_core_primitive_import.get_or_insert(span);
                        }
                        UseScope::CoreMemory => {
                            module.relative_core_layout_import.get_or_insert(span);
                        }
                        _ => {}
                    }
                }
                return self.use_tree(module, scope, group_depth, public);
            }
        } else {
            scope
        };

        if let Some(kind) = module.import_capacity_error() {
            return Err(self.error(kind, target));
        }
        let kind = if scope == UseScope::Root {
            ParseErrorKind::UnsupportedUsePath
        } else {
            ParseErrorKind::ExpectedIdentifier
        };
        let target = target
            .and_then(Token::value_identifier)
            .filter(|target| target.text != "_")
            .ok_or_else(|| self.error(kind, target))?;
        if scope == UseScope::Local && self.take_text("::")?.is_some() {
            return self.use_tree(module, UseScope::Enum(target), group_depth, public);
        }
        let alias = self.use_alias(module, target, scope, public)?;
        module.push_import(alias);
        Ok(())
    }

    fn use_declaration<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &mut self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        public: bool,
        enabled: bool,
    ) -> Result<(), ParseError> {
        let scope = if enabled {
            UseScope::Root
        } else {
            UseScope::Inactive
        };
        self.use_tree(module, scope, 0, public)?;
        self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
        Ok(())
    }

    // The caller has consumed the mod keyword. A head without a semicolon
    // leaves the next token available for the existing body parser.
    fn module_declaration_head(
        &mut self,
        keyword: Token<'source>,
    ) -> Result<(Token<'source>, Option<Span>), ParseError> {
        let name = self.named_identifier()?;
        let declaration = self.take_text(";")?.map(|semicolon| Span {
            start: keyword.span.start,
            end: semicolon.span.end,
        });
        Ok((name, declaration))
    }

    fn observe_bare_module_head(&mut self) -> Option<InspectedModuleDeclaration<'source>> {
        let keyword = self.take_text("mod").ok()??;
        let (name, span) = self.module_declaration_head(keyword).ok()?;
        Some(InspectedModuleDeclaration { name: name.text, name_span: name.span, span: span? })
    }

    pub(crate) fn observe_leading_module_declarations(
        mut self,
    ) -> [Option<InspectedModuleDeclaration<'source>>; 2] {
        self.lexer.skip_source_header();
        let mut declarations = [None; 2];
        for entry in &mut declarations {
            let Some(head) = self.observe_bare_module_head() else {
                break;
            };
            *entry = Some(head);
        }
        declarations
    }

    pub(crate) fn observe_complete_bare_module_pair(
        self,
    ) -> Option<[InspectedModuleDeclaration<'source>; 2]> {
        self.observe_complete_bare_modules()
    }

    pub(crate) fn observe_complete_bare_modules<const COUNT: usize>(
        mut self,
    ) -> Option<[InspectedModuleDeclaration<'source>; COUNT]> {
        if !matches!(COUNT, 2 | 3) {
            return None;
        }
        let first = self.observe_bare_module_head()?;
        let mut heads = [first; COUNT];
        for index in 1..COUNT {
            let head = self.observe_bare_module_head()?;
            if heads[..index].iter().any(|earlier| earlier.name == head.name) {
                return None;
            }
            heads[index] = head;
        }
        if self.peek().ok()?.is_some() {
            return None;
        }

        // The ordinary lexer skips trivia. The closed root admits only whitespace
        // in the gaps between the parser-proven tokens.
        let whitespace = |range: core::ops::Range<usize>| {
            self.source.get(range).is_some_and(|text| {
                text.bytes().all(|byte| byte.is_ascii_whitespace())
            })
        };
        let mut end = 0;
        for head in heads {
            let keyword_end = head.span.start.checked_add("mod".len())?;
            let semicolon = head.span.end.checked_sub(1)?;
            if ![
                end..head.span.start,
                keyword_end..head.name_span.start,
                head.name_span.end..semicolon,
            ]
            .into_iter()
            .all(whitespace)
            {
                return None;
            }
            end = head.span.end;
        }
        whitespace(end..self.source.len()).then_some(heads)
    }

    #[cfg(test)]
    pub(crate) fn observe_closed_root_exports(
        self,
    ) -> Option<(
        [InspectedModuleDeclaration<'source>; 2],
        [Option<RootPublicExport<'source>>; 2],
    )> {
        self.observe_closed_root_exports_with_children()
    }

    pub(crate) fn observe_closed_root_exports_with_children<const CHILDREN: usize>(
        mut self,
    ) -> Option<(
        [InspectedModuleDeclaration<'source>; CHILDREN],
        [Option<RootPublicExport<'source>>; 2],
    )> {
        if !matches!(CHILDREN, 2 | 3) {
            return None;
        }
        let first = self.observe_bare_module_head()?;
        let mut heads = [first; CHILDREN];
        for index in 1..CHILDREN {
            let head = self.observe_bare_module_head()?;
            if heads[..index].iter().any(|earlier| earlier.name == head.name) {
                return None;
            }
            heads[index] = head;
        }
        let whitespace = |range: core::ops::Range<usize>| {
            self.source.get(range).is_some_and(|text| text.bytes().all(|byte| byte.is_ascii_whitespace()))
        };
        let mut end = 0;
        for head in heads {
            if !whitespace(end..head.span.start)
                || !whitespace(head.span.start.checked_add(3)?..head.name_span.start)
                || !whitespace(head.name_span.end..head.span.end.checked_sub(1)?)
            {
                return None;
            }
            end = head.span.end;
        }

        let mut exports: [Option<RootPublicExport<'source>>; 2] = [None; 2];
        for index in 0..exports.len() {
            if self.peek().ok()?.is_none() {
                break;
            }
            let export = self.root_public_export(end)?;
            if !heads.iter().any(|head| head.name == export.owner)
                || exports[..index].iter().flatten().any(|earlier| earlier.owner == export.owner)
                || matches!(export.selection, RootExportSelection::Named(_))
                    && exports[..index].iter().flatten().any(|earlier| {
                        matches!(earlier.selection, RootExportSelection::Named(_))
                    })
            {
                return None;
            }
            end = export.span.end;
            exports[index] = Some(export);
        }

        (self.peek().ok()?.is_none() && whitespace(end..self.source.len()))
            .then_some((heads, exports))
    }

    fn root_whitespace(&self, range: core::ops::Range<usize>) -> bool {
        self.source.get(range).is_some_and(|text| text.bytes().all(|byte| byte.is_ascii_whitespace()))
    }

    fn root_public_export(&mut self, mut end: usize) -> Option<RootPublicExport<'source>> {
        let public = self.take_text("pub").ok()??;
        let keyword = self.take_text("use").ok()??;
        let owner = self.named_identifier().ok()?;
        let separator = self.take_text("::").ok()??;
        for token in [public, keyword, owner, separator] {
            if !self.root_whitespace(end..token.span.start) {
                return None;
            }
            end = token.span.end;
        }

        let selection = if let Some(star) = self.take_text("*").ok()? {
            if !self.root_whitespace(end..star.span.start) {
                return None;
            }
            end = star.span.end;
            RootExportSelection::Wildcard
        } else {
            let open = self.take_text("{").ok()??;
            if !self.root_whitespace(end..open.span.start) {
                return None;
            }
            let names = self.observe_flat_use_group::<3>(open).ok()?;
            end = open.span.end;
            // The group parser already proved the punctuation. Check only
            // the closed root's whitespace requirement between its tokens.
            for member in names.iter().flatten() {
                if !self.source.get(end..member.name_span.start)?.bytes()
                    .all(|byte| byte.is_ascii_whitespace() || byte == b',')
                {
                    return None;
                }
                end = member.name_span.end;
            }
            let terminator_start = self.peek().ok()??.span.start;
            if !self.source.get(end..terminator_start)?.bytes()
                .all(|byte| byte.is_ascii_whitespace() || matches!(byte, b',' | b'}'))
            {
                return None;
            }
            end = terminator_start;
            RootExportSelection::Named(names)
        };

        let terminator = self.take_text(";").ok()??;
        if !self.root_whitespace(end..terminator.span.start) {
            return None;
        }
        end = terminator.span.end;
        Some(RootPublicExport {
            owner: owner.text,
            span: Span { start: public.span.start, end },
            selection,
        })
    }

    #[cfg(test)]
    fn expect_root_text(
        &mut self,
        text: &str,
        kind: ParseErrorKind,
    ) -> Result<Token<'source>, ParseError> {
        let token = self.take()?;
        token.filter(|token| token.text == text).ok_or_else(|| self.error(kind, token))
    }

    #[cfg(test)]
    fn inactive_root_test_attribute(&mut self, pound: Token<'source>) -> Result<Span, ParseError> {
        let invalid = ParseErrorKind::UnsupportedAttribute;
        self.expect_root_text("[", invalid)?;
        self.expect_root_text("cfg", invalid)?;
        self.expect_root_text("(", invalid)?;
        let predicate = self.peek()?;
        if !predicate.is_some_and(|token| token.text == "test") || self.configuration_predicate(0)? {
            return Err(self.error(ParseErrorKind::UnsupportedConfigurationPredicate, predicate));
        }
        self.expect_root_text(")", invalid)?;
        let close = self.expect_root_text("]", invalid)?;
        let span = Span { start: pound.span.start, end: close.span.end };
        if self.source.get(span.start..span.end) != Some("#[cfg(test)]") {
            return Err(ParseError { kind: invalid, span });
        }
        Ok(span)
    }

    #[cfg(test)]
    fn observed_root_module(
        &mut self,
        start: usize,
        inactive_test_attribute: Option<Span>,
    ) -> Result<ObservedRootItem<'source>, ParseError> {
        let keyword = self.expect_root_text("mod", ParseErrorKind::ExpectedItem)?;
        let (name, declaration) = self.module_declaration_head(keyword)?;
        let Some(span) = declaration else {
            let next = self.peek()?;
            return Err(self.error(ParseErrorKind::ExpectedSemicolon, next));
        };
        if !self.root_whitespace(start..keyword.span.start)
            || !self.root_whitespace(keyword.span.end..name.span.start)
            || !self.root_whitespace(name.span.end..span.end - 1)
        {
            return Err(self.error(ParseErrorKind::ExpectedItem, Some(keyword)));
        }
        Ok(ObservedRootItem::Module {
            declaration: InspectedModuleDeclaration { name: name.text, name_span: name.span, span },
            inactive_test_attribute,
        })
    }

    /// Observes a complete restricted root in the parser's non-test configuration.
    /// The caller chooses storage capacity. A result requires EOF and proves syntax and
    /// source-local names only. Inactive declarations remain in source order as evidence.
    #[cfg(test)]
    pub(crate) fn observe_complete_non_test_root<const ITEMS: usize>(
        mut self,
    ) -> Result<[Option<ObservedRootItem<'source>>; ITEMS], ParseError> {
        let mut items = [None; ITEMS];
        let mut used = 0;
        let mut end = 0;
        while let Some(next) = self.peek()? {
            if used == ITEMS {
                return Err(self.error(ParseErrorKind::TooManyDeclarations, Some(next)));
            }
            if !self.root_whitespace(end..next.span.start) {
                return Err(self.error(ParseErrorKind::ExpectedItem, Some(next)));
            }
            let item = match next.text {
                "#" => {
                    self.take()?;
                    if used == 0 && self.take_text("!")?.is_some() {
                        let invalid = ParseErrorKind::UnsupportedAttribute;
                        self.expect_root_text("[", invalid)?;
                        self.expect_root_text("no_std", invalid)?;
                        let close = self.expect_root_text("]", invalid)?;
                        let span = Span { start: next.span.start, end: close.span.end };
                        if self.source.get(span.start..span.end) != Some("#![no_std]") {
                            return Err(ParseError { kind: invalid, span });
                        }
                        ObservedRootItem::NoStd(span)
                    } else {
                        let attribute = self.inactive_root_test_attribute(next)?;
                        self.observed_root_module(attribute.end, Some(attribute))?
                    }
                }
                "mod" => self.observed_root_module(end, None)?,
                "pub" => ObservedRootItem::Export(
                    self.root_public_export(end)
                        .ok_or_else(|| self.error(ParseErrorKind::UnsupportedPublicUseTarget, Some(next)))?,
                ),
                _ => return Err(self.error(ParseErrorKind::ExpectedItem, Some(next))),
            };
            let previous = &items[..used];
            end = match item {
                ObservedRootItem::NoStd(span) => span.end,
                ObservedRootItem::Module { declaration, .. } => {
                    if previous.iter().flatten().any(|item| matches!(
                        item,
                        ObservedRootItem::Module { declaration: earlier, .. } if earlier.name == declaration.name
                    )) {
                        return Err(ParseError { kind: ParseErrorKind::ExpectedItem, span: declaration.name_span });
                    }
                    declaration.span.end
                }
                ObservedRootItem::Export(export) => {
                    let active_owner = previous.iter().flatten().any(|item| matches!(
                        item,
                        ObservedRootItem::Module { declaration, inactive_test_attribute: None }
                            if declaration.name == export.owner
                    ));
                    let repeated_owner = previous.iter().flatten().any(|item| matches!(
                        item,
                        ObservedRootItem::Export(earlier) if earlier.owner == export.owner
                    ));
                    if !active_owner || repeated_owner {
                        return Err(ParseError { kind: ParseErrorKind::UnsupportedPublicUseTarget, span: export.span });
                    }
                    export.span.end
                }
            };
            items[used] = Some(item);
            used += 1;
        }
        if !self.root_whitespace(end..self.source.len()) {
            return Err(ParseError {
                kind: ParseErrorKind::ExpectedItem,
                span: Span { start: end, end: self.source.len() },
            });
        }
        Ok(items)
    }

    #[cfg(test)]
    pub(crate) fn observe_closed_named_value_export(
        mut self,
    ) -> Option<([InspectedModuleDeclaration<'source>; 2], NamedRootValueExport<'source>)> {
        let first = self.observe_bare_module_head()?;
        let second = self.observe_bare_module_head()?;
        if first.name == second.name {
            return None;
        }
        let public = self.take_text("pub").ok()??;
        let keyword = self.take_text("use").ok()??;
        let owner = self.named_identifier().ok()?;
        let separator = self.take_text("::").ok()??;
        let member = self.named_identifier().ok()?;
        let terminator = self.take_text(";").ok()??;
        if self.peek().ok()?.is_some() {
            return None;
        }

        let whitespace = |range: core::ops::Range<usize>| {
            self.source.get(range).is_some_and(|text| text.bytes().all(|byte| byte.is_ascii_whitespace()))
        };
        let mut end = 0;
        for head in [first, second] {
            if !whitespace(end..head.span.start)
                || !whitespace(head.span.start.checked_add(3)?..head.name_span.start)
                || !whitespace(head.name_span.end..head.span.end.checked_sub(1)?)
            {
                return None;
            }
            end = head.span.end;
        }
        for token in [public, keyword, owner, separator, member, terminator] {
            if !whitespace(end..token.span.start) {
                return None;
            }
            end = token.span.end;
        }
        whitespace(end..self.source.len()).then_some((
            [first, second],
            NamedRootValueExport { owner: owner.text, name: member.text },
        ))
    }

    fn observe_flat_use_group<const COUNT: usize>(
        &mut self,
        open: Token<'source>,
    ) -> Result<[Option<SameCrateImportName<'source>>; COUNT], ParseError> {
        let mut names: [Option<SameCrateImportName<'source>>; COUNT] = [None; COUNT];
        self.use_group_members(|parser| {
            let name = parser.named_identifier()?;
            if names.iter().flatten().any(|previous| previous.name == name.text) {
                return Err(parser.error(ParseErrorKind::UnsupportedUsePath, Some(name)));
            }
            let slot = names.iter_mut().find(|entry| entry.is_none())
                .ok_or_else(|| parser.error(ParseErrorKind::TooManyImports, Some(name)))?;
            *slot = Some(SameCrateImportName { name: name.text, name_span: name.span });
            Ok(())
        })?;
        if names.iter().all(Option::is_none) {
            return Err(self.error(ParseErrorKind::UnsupportedUsePath, Some(open)));
        }
        Ok(names)
    }

    fn same_crate_import_names(&mut self) -> Result<SameCrateImports<'source>, ParseError> {
        let (names, grouped) = if let Some(open) = self.take_text("{")? {
            (self.observe_flat_use_group(open)?, true)
        } else {
            let name = self.named_identifier()?;
            let mut single = [None; 6];
            single[0] = Some(SameCrateImportName { name: name.text, name_span: name.span });
            (single, false)
        };
        self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
        Ok(SameCrateImports { names, grouped })
    }

    fn same_crate_import(&mut self) -> Result<SameCrateImports<'source>, ParseError> {
        let root = self.take()?;
        if !root.is_some_and(|token| token.text == "crate") {
            return Err(self.error(ParseErrorKind::UnsupportedUsePath, root));
        }
        self.expect_kind(TokenKind::PathSeparator, ParseErrorKind::UnsupportedUsePath)?;
        self.same_crate_import_names()
    }

    #[cfg(test)]
    fn take_unbound_root_value_import(
        &mut self,
        expected_name: &str,
    ) -> Option<UnboundRootValueImport<'source>> {
        // A mismatch leaves the ordinary import parser at the same token.
        let mut probe = Self::new(self.source);
        probe.lexer = self.lexer.clone();
        probe.lookahead = self.lookahead;
        let import = probe.same_crate_import().ok()?;
        let member = import.names[0]?;
        if import.grouped || member.name != expected_name {
            return None;
        }
        self.lexer = probe.lexer;
        self.lookahead = probe.lookahead;
        Some(UnboundRootValueImport { name: member.name, name_span: member.name_span })
    }

    /// Observes a requested unaliased crate-root value import after a prefix
    /// of ordinary imports. A request alone does not establish a binding or
    /// a successful parse. The observed import adds no name to the module.
    #[cfg(test)]
    pub(crate) fn parse_module_observing_unbound_root_value_import<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        expected_name: &str,
    ) -> RootValueImportObservation<'source> {
        let mut request = None;
        let parse_result = self.parse_empty_module_with_observations_into(
            module,
            None,
            None,
            Some(SameCrateImportObservation::UnboundValue { expected_name, request: &mut request }),
        ).map(|_| ());
        RootValueImportObservation { request, parse_result }
    }

    pub(crate) fn parse_module_observing_same_crate_imports<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    ) -> Result<Option<SameCrateImports<'source>>, ParseError> {
        let mut imports = None;
        self.parse_empty_module_with_observations_into(
            module, None, None, Some(SameCrateImportObservation::Leading(&mut imports)),
        )?;
        Ok(imports)
    }

    #[cfg(test)]
    pub(crate) fn parse_module_observing_public_declaration<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        name: &str,
        namespace: DeclarationNamespace,
    ) -> Result<Option<PublicDeclarationObservation>, ParseError> {
        // Only expose a declaration after ordinary parsing and import resolution succeed.
        // The stored public flag comes from the parser's unqualified visibility.
        self.parse_empty_module_into(module)?;
        let mut result = None;
        for (index, member) in module.members() {
            let item = match member {
                ModuleMember::Import(alias) if alias.binds_name() && alias.name == name => {
                    return Ok(None);
                }
                ModuleMember::Import(_) => continue,
                ModuleMember::Item(item) => item,
            };
            let (declared, name_span) = match (namespace, item) {
                (DeclarationNamespace::Type, Item::Enum(decl)) => (decl.name, decl.name_span),
                (DeclarationNamespace::Type, Item::Struct(decl)) => (decl.name, decl.name_span),
                (DeclarationNamespace::Type, Item::TypeAlias(decl)) => (decl.name, decl.name_span),
                (DeclarationNamespace::Type, Item::Trait(decl)) => (decl.name, decl.name_span),
                (DeclarationNamespace::Value, Item::Const(decl) | Item::Static(decl)) => {
                    (decl.name, decl.name_span)
                }
                (DeclarationNamespace::Value, Item::Function(decl)) => (decl.name, decl.name_span),
                (DeclarationNamespace::Value, Item::ForeignCFunction(decl)) => {
                    (decl.name, decl.name_span)
                }
                (DeclarationNamespace::Value, Item::Struct(decl)) if decl.has_value_constructor => {
                    (decl.name, decl.name_span)
                }
                _ => continue,
            };
            if declared != name {
                continue;
            }
            let public = match (namespace, item) {
                (DeclarationNamespace::Type, Item::Enum(_)) => item.public_type_name(),
                (DeclarationNamespace::Value, Item::Const(_) | Item::Function(_)) => item.public_value_name(),
                _ => None,
            };
            if public != Some(name) || result.is_some() {
                return Ok(None);
            }
            result = Some(PublicDeclarationObservation { item: index, namespace, name_span });
        }
        Ok(result)
    }

    pub(crate) fn parse_module_observing_crate_function<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        name: &str,
    ) -> Result<Option<(usize, Span)>, ParseError> {
        let scope = self.parse_empty_module_with_observations_into(
            module, None, Some(name),
            None,
        )?;
        Ok(match scope {
            Some((item, span, ParsedVisibility::Crate)) => Some((item, span)),
            _ => None,
        })
    }

    pub fn parse_module<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        self,
    ) -> Result<Module<'source, MAX_ITEMS, MAX_PARAMETERS>, ParseError> {
        let mut module = Module::empty();
        self.parse_empty_module_into(&mut module)?;
        Ok(module)
    }

    pub(crate) fn with_source_features(mut self, features: SourceFeatures<'source>) -> Self {
        self.configuration_features = Some(features);
        self
    }

    /// Parses a module for source inspection with an explicit target and feature set.
    ///
    /// Feature names match the decoded value of a Rust string operand. The returned
    /// module borrows the set so later enum variant lookups use the same configuration.
    /// The feature set applies to configuration attributes during module parsing.
    pub fn parse_module_with_features<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        self,
        target: crate::TargetLayout,
        features: SourceFeatures<'source>,
    ) -> Result<Module<'source, MAX_ITEMS, MAX_PARAMETERS>, ParseError> {
        self.with_target_layout(target)
            .with_source_features(features)
            .parse_module()
    }

    /// Reports the number of enabled items without returning the module arena.
    pub fn inspect_module_item_count<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        self,
        target: crate::TargetLayout,
        features: SourceFeatures<'source>,
    ) -> Result<usize, ParseError> {
        let mut module = Module::<MAX_ITEMS, MAX_PARAMETERS>::empty();
        self.with_target_layout(target)
            .with_source_features(features)
            .parse_empty_module_into(&mut module)?;
        Ok(module.item_count())
    }

    // Keep the large module out of the parser's return value on the compile path.
    // Callers supply a fresh empty table and discard it if parsing fails.
    pub(crate) fn parse_empty_module_into<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    ) -> Result<(), ParseError> {
        self.parse_empty_module_observing_declaration_into(module, None)
    }

    pub(crate) fn parse_empty_module_observing_declaration_into<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        declaration: Option<&mut Option<InspectedModuleDeclaration<'source>>>,
    ) -> Result<(), ParseError> {
        self.parse_empty_module_with_observations_into(
            module, declaration, None,
            None,
        )
            .map(|_| ())
    }

    fn parse_empty_module_with_observations_into<
        const MAX_ITEMS: usize,
        const MAX_PARAMETERS: usize,
    >(
        mut self,
        module: &mut Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
        declaration: Option<&mut Option<InspectedModuleDeclaration<'source>>>,
        observed_function_name: Option<&str>,
        mut observed_same_crate_import: Option<SameCrateImportObservation<'_, 'source>>,
    ) -> Result<Option<ParsedFunctionScope>, ParseError> {
        debug_assert_eq!(module.item_count, 0);
        let mut function_scope = None;
        let mut saw_named_function = false;
        self.lexer.skip_source_header();
        // The supported source subset already compiles without a standard library.
        self.crate_attributes()?;
        let mut deferred_clone_method_error = None;
        while let Some(start) = self.peek()? {
            let item_attributes = self.item_attributes()?;
            let enabled = !item_attributes.disabled;
            if enabled && module.item_count == MAX_ITEMS && module.hosted_imports.is_none() {
                return Err(self.error(ParseErrorKind::TooManyItems, Some(start)));
            }
            let ItemAttributes {
                no_mangle,
                naked,
                export_abi,
                export_name,
                inline_hint,
                cold_hint,
                representation,
                c_repr,
                repr_rust,
                repr_transparent,
                repr_align,
                repr_pack,
                enum_repr,
                ..
            } = item_attributes;
            let parsed_visibility = self.parse_visibility()?;
            let visibility = parsed_visibility.legacy();
            // Only unqualified pub satisfies the public export checks.
            let public = visibility.unwrap_or(false);
            let keyword = self.take()?;
            if enabled && let Some(derive) = &item_attributes.derive {
                if let DeriveInput::Error(error) = derive.input {
                    return Err(self.error(error, Some(derive.name)));
                }
                if !keyword.is_some_and(|token| matches!(token.text, "struct" | "enum")) {
                    return Err(self.error(
                        ParseErrorKind::DeriveRequiresDataDeclaration,
                        Some(derive.name),
                    ));
                }
                if matches!(derive.input, DeriveInput::Clone)
                    && !keyword.is_some_and(|token| token.text == "enum")
                {
                    return Err(self.error(
                        ParseErrorKind::DeriveCloneRequiresFieldlessEnum,
                        Some(derive.name),
                    ));
                }
            }
            if enabled
                && module.item_count == MAX_ITEMS
                && !keyword.is_some_and(|token| token.text == "use")
            {
                return Err(self.error(ParseErrorKind::TooManyDeclarations, Some(start)));
            }
            if !enabled && let Some(keyword) = keyword.filter(|token| token.text == "mod") {
                let (_, out_of_line_span) = self.module_declaration_head(keyword)?;
                if out_of_line_span.is_none() {
                    self.body()?;
                }
                continue;
            }
            if !enabled
                && keyword.is_some_and(|token| token.text == "extern")
                && self.take_text("crate")?.is_some()
            {
                if self.take_text("self")?.is_none() {
                    self.named_identifier()?;
                }
                if self.take_text("as")?.is_some() {
                    self.value_identifier()?;
                }
                self.expect_kind(TokenKind::Semicolon, ParseErrorKind::ExpectedSemicolon)?;
                continue;
            }
            let enum_item = keyword.is_some_and(|token| token.text == "enum");
            let c_enum = c_repr && enum_item;
            if c_enum && repr_pack.is_some() {
                return Err(self.error(ParseErrorKind::ConflictingEnumRepresentation, representation));
            }
            let enum_repr = enum_repr.or_else(|| c_enum.then_some((crate::IntegerType::Isize, 64)));
            if let Some(representation) = representation {
                let (valid, error) = if enum_repr.is_some() {
                    (enum_item, ParseErrorKind::EnumRepresentationRequiresEnum)
                } else {
                    let valid = keyword.is_some_and(|token| token.text == "struct")
                        || (enum_item
                            && repr_pack.is_none()
                            && (repr_rust || repr_align.is_some() || repr_transparent));
                    (valid, ParseErrorKind::RepresentationRequiresStruct)
                };
                if !valid {
                    return Err(self.error(error, Some(representation)));
                }
            }
            let function_hint = inline_hint
                .map(|hint| (hint, ParseErrorKind::InlineRequiresFunction))
                .or_else(|| cold_hint.map(|hint| (hint, ParseErrorKind::ColdRequiresFunction)));
            if let Some((hint, error)) = function_hint
                && keyword.is_some_and(|token| {
                    !matches!(token.text, "fn" | "const" | "extern" | "unsafe")
                })
            {
                return Err(self.error(error, Some(hint)));
            }
            if let Some(name) = export_name
                && keyword.is_some_and(|token| {
                    !matches!(token.text, "fn" | "const" | "extern" | "unsafe")
                })
            {
                return Err(self.error(ParseErrorKind::ExportNameRequiresFunction, Some(name)));
            }
            if keyword.is_some_and(|token| token.text == "use") {
                if no_mangle || naked || export_abi.is_some() {
                    return Err(self.error(ParseErrorKind::UnsupportedUsePath, keyword));
                }
                if enabled
                    && visibility.is_none()
                    && keyword.is_some_and(|keyword| start.span == keyword.span)
                {
                    match observed_same_crate_import.as_mut() {
                        Some(SameCrateImportObservation::Leading(import))
                            if import.is_none() && module.item_count == 0 =>
                        {
                            // The source-set binder consumes this observation after EOF.
                            **import = Some(self.same_crate_import()?);
                            continue;
                        }
                        #[cfg(test)]
                        Some(SameCrateImportObservation::UnboundValue { expected_name, request })
                            if request.is_none()
                                && module.members().all(|(_, member)| matches!(member, ModuleMember::Import(_))) =>
                        {
                            if let Some(import) = self.take_unbound_root_value_import(expected_name) {
                                **request = Some(import);
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
                self.use_declaration(module, public, enabled)?;
                continue;
            }
            if let Some(keyword) = keyword
                && matches!(keyword.text, "struct" | "enum")
                && !no_mangle
                && !naked
                && export_abi.is_none()
            {
                let declaration = if keyword.text == "enum" {
                    Item::Enum(self.enum_declaration(
                        keyword,
                        public,
                        enum_repr,
                        &item_attributes,
                        None,
                    )?)
                } else {
                    Item::Struct(
                        self.struct_declaration(
                            keyword,
                            public,
                            c_repr,
                            repr_transparent,
                            repr_align,
                            repr_pack,
                            None,
                        )?,
                    )
                };
                if enabled {
                    module.items[module.item_count] = Some(declaration);
                    module.item_count += 1;
                }
                continue;
            }
            let item = match keyword.map(|token| token.text) {
                Some("fn") => Item::Function(self.function(
                    public,
                    false,
                    false,
                    FunctionAbi::Rust,
                    no_mangle,
                    naked,
                )?),
                Some("extern") => {
                    if let Some(crate_keyword) = self.take_text("crate")? {
                        return Err(
                            self.error(ParseErrorKind::UnsupportedExternCrate, Some(crate_keyword))
                        );
                    }
                    let abi = self.external_function_abi()?;
                    Item::Function(self.function(public, false, false, abi, no_mangle, naked)?)
                }
                Some("const") => match self.peek()?.map(|token| token.text) {
                    Some("fn") => {
                        self.take()?;
                        Item::Function(self.function(
                            public,
                            true,
                            false,
                            FunctionAbi::Rust,
                            no_mangle,
                            naked,
                        )?)
                    }
                    Some("extern") => {
                        self.take()?;
                        let abi = self.external_function_abi()?;
                        Item::Function(self.function(public, true, false, abi, no_mangle, naked)?)
                    }
                    Some("unsafe") => {
                        self.take()?;
                        let qualifier = self.take()?;
                        match qualifier.map(|token| token.text) {
                            Some("fn") => Item::Function(self.function(
                                public,
                                true,
                                true,
                                FunctionAbi::Rust,
                                no_mangle,
                                naked,
                            )?),
                            Some("extern") => {
                                let abi = self.take()?;
                                if !abi.is_some_and(|token| {
                                    token.kind == TokenKind::String && token.text == "\"C\""
                                }) {
                                    return Err(self.error(ParseErrorKind::UnsupportedAbi, abi));
                                }
                                let function_keyword = self.take()?;
                                if !function_keyword.is_some_and(|token| token.text == "fn") {
                                    return Err(
                                        self.error(ParseErrorKind::ExpectedItem, function_keyword)
                                    );
                                }
                                Item::Function(self.function(
                                    public,
                                    true,
                                    true,
                                    FunctionAbi::C,
                                    no_mangle,
                                    naked,
                                )?)
                            }
                            _ => return Err(self.error(ParseErrorKind::ExpectedItem, qualifier)),
                        }
                    }
                    _ if !no_mangle && !naked => {
                        if let Some((hint, error)) = function_hint {
                            return Err(self.error(error, Some(hint)));
                        }
                        Item::Const(self.const_item(public)?)
                    }
                    _ => {
                        let token = self.peek()?;
                        return Err(self.error(ParseErrorKind::ExpectedItem, token));
                    }
                },
                Some("unsafe") => {
                    let qualifier = self.take()?;
                    match qualifier.map(|token| token.text) {
                        Some("fn") => Item::Function(self.function(
                            public,
                            false,
                            true,
                            FunctionAbi::Rust,
                            no_mangle,
                            naked,
                        )?),
                        Some("extern") => {
                            let abi = self.take()?;
                            if !abi.is_some_and(|token| {
                                token.kind == TokenKind::String && token.text == "\"C\""
                            }) {
                                return Err(self.error(ParseErrorKind::UnsupportedAbi, abi));
                            }
                            if self.take_text("{")?.is_some() {
                                if visibility.is_some() || no_mangle || naked || function_hint.is_some() {
                                    return Err(self.error(ParseErrorKind::UnsupportedForeignCDeclaration, abi));
                                }
                                Item::ForeignCFunction(self.foreign_c_function()?)
                            } else {
                                let function_keyword = self.take()?;
                                if !function_keyword.is_some_and(|token| token.text == "fn") {
                                    return Err(
                                        self.error(ParseErrorKind::ExpectedItem, function_keyword)
                                    );
                                }
                                Item::Function(self.function(
                                    public,
                                    false,
                                    true,
                                    FunctionAbi::C,
                                    no_mangle,
                                    naked,
                                )?)
                            }
                        }
                        _ => return Err(self.error(ParseErrorKind::ExpectedItem, qualifier)),
                    }
                }
                Some("static") if !no_mangle && !naked => {
                    let declaration = self.const_item(public)?;
                    if declaration.name == "_" {
                        return Err(ParseError {
                            kind: ParseErrorKind::ExpectedIdentifier,
                            span: declaration.name_span,
                        });
                    }
                    Item::Static(declaration)
                }
                Some("type") if !no_mangle && !naked => Item::TypeAlias(self.type_alias(public)?),
                Some("trait") if !no_mangle && !naked => {
                    Item::Trait(self.trait_declaration(public)?)
                }
                Some("impl") if !no_mangle && !naked && visibility.is_none() => {
                    if let Some(owner) = self.inherent_record_owner()? {
                        if !enabled {
                            self.body()?;
                            continue;
                        }
                        Item::InherentRecordImpl(self.inherent_record_impl(owner)?)
                    } else {
                        let (implementation, error) = self.trait_implementation()?;
                        if enabled {
                            deferred_clone_method_error = deferred_clone_method_error.or(error);
                        }
                        Item::TraitImplementation(implementation)
                    }
                }
                _ => {
                    let error = self.error(ParseErrorKind::ExpectedItem, keyword);
                    if let Some(declaration) = declaration
                        && enabled
                        && visibility.is_none()
                        && let Some(keyword) = keyword
                        && start.span == keyword.span
                        && keyword.text == "mod"
                        && let Ok((name, Some(span))) = self.module_declaration_head(keyword)
                    {
                        *declaration = Some(InspectedModuleDeclaration {
                            name: name.text,
                            name_span: name.span,
                            span,
                        });
                    }
                    return Err(error);
                }
            };
            let item = if let Some(export_abi) = export_abi {
                match item {
                    Item::Function(mut function)
                        if function.public
                            && !function.constant
                            && function.abi == FunctionAbi::Rust
                            && !keyword.is_some_and(|token| token.text == "extern")
                            && !function.naked =>
                    {
                        function.abi = export_abi;
                        function.no_mangle = true;
                        Item::Function(function)
                    }
                    _ => {
                        return Err(self.error(ParseErrorKind::UnsupportedAttribute, keyword));
                    }
                }
            } else {
                item
            };
            let item = match (item, export_name) {
                (Item::Function(mut function), Some(name)) => {
                    function.export_name = Some(name.text);
                    Item::Function(function)
                }
                (_, Some(name)) => {
                    return Err(self.error(ParseErrorKind::ExportNameRequiresFunction, Some(name)));
                }
                (item, None) => item,
            };
            if enabled {
                if let Item::Function(function) = &item {
                    self.validate_function_parameter_bindings(function)?;
                    if observed_function_name == Some(function.name) {
                        function_scope = if saw_named_function {
                            None
                        } else {
                            Some((module.item_count, function.name_span, parsed_visibility))
                        };
                        saw_named_function = true;
                    }
                }
                module.items[module.item_count] = Some(item);
                module.item_count += 1;
            }
        }
        module.resolve_import_targets();
        module.validate_imports()?;
        module.validate_signature_aliases()?;
        module.resolve_enum_payloads()?;
        module.validate_inherent_records()?;
        self.validate_derived_clone_implementations(module)?;
        if let Some(error) = deferred_clone_method_error {
            return Err(error);
        }
        self.validate_named_sized_bounds(module)?;
        module.validate_function_signature_annotations()?;
        Ok(function_scope)
    }

    fn validate_function_parameter_bindings<const MAX_PARAMETERS: usize>(
        &self,
        function: &Function<'source, MAX_PARAMETERS>,
    ) -> Result<(), ParseError> {
        let parameters = function.parameters();
        for (index, parameter) in parameters.iter().enumerate() {
            let Some(parameter) = parameter else {
                continue;
            };
            if parameter.name == "_"
                || !parameters[..index]
                    .iter()
                    .flatten()
                    .any(|earlier| earlier.name == parameter.name)
            {
                continue;
            }

            // The name was normalized during parsing, but the highlight includes any raw prefix.
            let original = parameter.span;
            let mut lexer = Lexer::new(&self.source[original.start..original.end]);
            let span = lexer.next_token().ok().flatten().map_or(original, |token| Span {
                start: original.start,
                end: original.start + token.span.end,
            });
            return Err(ParseError {
                kind: ParseErrorKind::DuplicateFunctionParameterBinding,
                span,
            });
        }
        Ok(())
    }

    fn validate_derived_clone_implementations<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    ) -> Result<(), ParseError> {
        use crate::semantics::{ResolvedSourceType, resolve_module_type_name};

        for item in module.items().iter().flatten() {
            let Item::TraitImplementation(implementation) = item else {
                continue;
            };
            let builtin_clone = match implementation.trait_name {
                "Clone" => module.type_item("Clone").is_none()
                    && !module.imported_external_type("Clone"),
                "::core::clone::Clone" => true,
                "core::clone::Clone" => module.resolves_external_core(),
                _ => false,
            };
            if builtin_clone
                && let Ok(ResolvedSourceType::Enum(declaration)) =
                    resolve_module_type_name(module, implementation.self_type.text)
                && declaration.derived_clone
            {
                return Err(ParseError {
                    kind: ParseErrorKind::DuplicateCloneImplementation,
                    span: implementation.trait_name_span,
                });
            }
        }
        Ok(())
    }

    fn validate_named_sized_bounds<const MAX_ITEMS: usize, const MAX_PARAMETERS: usize>(
        &self,
        module: &Module<'source, MAX_ITEMS, MAX_PARAMETERS>,
    ) -> Result<(), ParseError> {
        let check = |span: Span, parameters: &[Option<&str>], kind| {
            let unsupported = ParseError { kind, span };
            let (name, qualified) = self
                .source
                .get(span.start..span.end)
                .and_then(flat_type_name)
                .ok_or(unsupported)?;
            if !qualified && parameters.contains(&Some(name)) {
                return Err(ParseError {
                    kind: ParseErrorKind::TypeParameterUsedAsTrait,
                    span,
                });
            }
            if !module.imported_sized_marker(name) {
                return Err(unsupported);
            }
            Ok(())
        };
        let check_requirements = |span: Span, parameters: &[Option<&str>]| {
            let kind = ParseErrorKind::UnsupportedAssociatedTypeBound;
            let text = self
                .source
                .get(span.start..span.end)
                .ok_or(ParseError { kind, span })?;
            let rebase = |error: ParseError| ParseError {
                kind: error.kind,
                span: Span {
                    start: span.start + error.span.start,
                    end: span.start + error.span.end,
                },
            };
            let mut bounds = Parser::new(text);
            loop {
                let relaxed = bounds.take_text("?").map_err(&rebase)?.is_some();
                let bound = bounds.local_trait_reference().map_err(&rebase)?;
                if !relaxed
                    && SizedMarkerPath::from_reference(
                        bound.text,
                        bounds.trait_reference_is_unqualified(bound.text, bound.span),
                    )
                    .is_none()
                {
                    check(
                        Span {
                            start: span.start + bound.span.start,
                            end: span.start + bound.span.end,
                        },
                        parameters,
                        kind,
                    )?;
                }
                if bounds.take_text("+").map_err(&rebase)?.is_none() {
                    return Ok(());
                }
            }
        };
        for item in module.items().iter().flatten() {
            let (relaxed, parameters) = match item {
                Item::Trait(declaration) => {
                    let parameters = declaration.generic_parameters();
                    for associated in declaration.associated_types().iter().flatten() {
                        if let Some(span) = associated.named_sized_relaxation {
                            check(
                                span,
                                parameters,
                                ParseErrorKind::UnsupportedRelaxedTraitBound,
                            )?;
                        }
                        if let Some(span) = associated.named_sized_requirements {
                            check_requirements(span, parameters)?;
                        }
                    }
                    (&declaration.relaxed_sized, parameters)
                }
                Item::TraitImplementation(implementation) => (
                    &implementation.relaxed_sized,
                    implementation.generic_parameters(),
                ),
                _ => continue,
            };
            for span in relaxed.named_marker_spans.iter().flatten() {
                check(
                    *span,
                    parameters,
                    ParseErrorKind::UnsupportedRelaxedTraitBound,
                )?;
            }
        }
        Ok(())
    }
}
