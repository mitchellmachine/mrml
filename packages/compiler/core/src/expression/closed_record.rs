#[derive(Clone, Copy)]
pub(crate) struct ClosedRecordBinding<'source> {
    pub(crate) local: &'source str,
    pub(crate) field: &'source str,
    pub(crate) value: bool,
}

pub(crate) const MAX_CLOSED_RECORD_BINDINGS: usize = 16;
pub(crate) const MAX_CLOSED_RECORD_CONDITION_NODES: usize = 32;

impl<'source, const MAX_NODES: usize> ExpressionParser<'source, MAX_NODES> {
    pub(crate) fn parse_associated_constant_path(
        mut self,
    ) -> Result<Option<(&'source str, Token<'source>)>, ExpressionError> {
        let path = self.associated_value_path()?;
        if path.is_some() && self.take()?.is_some() {
            return Ok(None);
        }
        Ok(path)
    }

    pub(crate) fn fold_closed_record_if(
        mut self,
        bindings: &'source [Option<ClosedRecordBinding<'source>>],
        result_type: IntegerType,
    ) -> Result<u128, ExpressionError> {
        self.record_fields = bindings;
        self.expect_layout_token("if")?;
        let condition = self.expression(0, 0)?;
        let condition = self.closed_record_condition(condition)?;
        let branch = |parser: &mut Self| {
            parser.expect_layout_token("{")?;
            let value = parser.closed_integer_literal(
                result_type, ExpressionErrorKind::UnsupportedClosedRecordBranch,
            )?;
            parser.expect_layout_token("}")?;
            Ok(value)
        };
        let when_true = branch(&mut self)?;
        self.expect_layout_token("else")?;
        let when_false = branch(&mut self)?;
        if let Some(extra) = self.take()? {
            return Err(self.error(ExpressionErrorKind::TrailingToken, Some(extra)));
        }
        Ok(if condition { when_true } else { when_false })
    }

    fn closed_record_condition(&self, id: ExprId) -> Result<bool, ExpressionError> {
        let node = self.nodes[id.0].expect("parsed condition node");
        let unsupported = || ExpressionError {
            kind: ExpressionErrorKind::UnsupportedClosedRecordCondition,
            span: node.span,
        };
        match node.kind {
            ExprKind::Bool(value) => Ok(value),
            ExprKind::Unary { operator: UnaryOperator::Not, operand } => {
                self.closed_record_condition(operand).map(|value| !value)
            }
            ExprKind::Binary { operator, left, right } => {
                let left = self.closed_record_condition(left)?;
                let right = self.closed_record_condition(right)?;
                match operator {
                    BinaryOperator::LogicalAnd | BinaryOperator::BitAnd => Ok(left && right),
                    BinaryOperator::LogicalOr | BinaryOperator::BitOr => Ok(left || right),
                    BinaryOperator::BitXor | BinaryOperator::NotEqual => Ok(left != right),
                    BinaryOperator::Equal => Ok(left == right),
                    _ => Err(unsupported()),
                }
            }
            _ => Err(unsupported()),
        }
    }
}
