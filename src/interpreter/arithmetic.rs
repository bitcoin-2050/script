// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The numeric opcodes: operands of at most four bytes, all read before anything is popped;
//! results pushed in their shortest encoding, possibly five bytes long.

use super::Execution;
use crate::checker::SignatureChecker;
use crate::error::ScriptError;
use crate::number::{OPERAND_MAX_BYTES, boolean_element, decode_number, encode_number};
use crate::opcode::{BinaryOperation, Outcome, UnaryOperation};

impl<Checker: SignatureChecker> Execution<'_, '_, Checker> {
    /// The number at `depth`, as a numeric operand.
    fn operand(&self, depth: usize) -> Result<i64, ScriptError> {
        decode_number(self.stack.top(depth)?, self.minimality(), OPERAND_MAX_BYTES)
    }

    pub(super) fn execute_unary(&mut self, operation: UnaryOperation) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        let value = self.operand(1)?;
        // Operands are below 2^31 in magnitude: none of these can overflow, and the
        // checked forms make that explicit.
        let result = match operation {
            UnaryOperation::AddOne => value.checked_add(1),
            UnaryOperation::SubtractOne => value.checked_sub(1),
            UnaryOperation::Negate => value.checked_neg(),
            UnaryOperation::Absolute => value.checked_abs(),
            UnaryOperation::Not => Some(i64::from(value == 0)),
            UnaryOperation::NotEqualZero => Some(i64::from(value != 0)),
        };
        let result = result.ok_or(ScriptError::ScriptNumber)?;
        self.stack.pop()?;
        self.stack.push(encode_number(result));
        Ok(())
    }

    pub(super) fn execute_binary(&mut self, operation: BinaryOperation) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let first = self.operand(2)?;
        let second = self.operand(1)?;
        let result = binary_result(operation, first, second)?;
        self.stack.pop()?;
        self.stack.pop()?;
        if operation == BinaryOperation::NumEqualVerify {
            return self.push_outcome(result != 0, Outcome::Verify, ScriptError::NumEqualVerify);
        }
        self.stack.push(encode_number(result));
        Ok(())
    }

    /// `OP_WITHIN`: `minimum <= value < maximum`.
    pub(super) fn within(&mut self) -> Result<(), ScriptError> {
        self.stack.require(3)?;
        let value = self.operand(3)?;
        let minimum = self.operand(2)?;
        let maximum = self.operand(1)?;
        for _ in 0..3 {
            self.stack.pop()?;
        }
        let is_within = minimum <= value && value < maximum;
        self.stack.push(boolean_element(is_within));
        Ok(())
    }
}

/// The result of a binary numeric opcode on two operands below 2^31 in magnitude.
fn binary_result(operation: BinaryOperation, first: i64, second: i64) -> Result<i64, ScriptError> {
    let result = match operation {
        BinaryOperation::Add => first.checked_add(second),
        BinaryOperation::Subtract => first.checked_sub(second),
        BinaryOperation::BoolAnd => Some(i64::from(first != 0 && second != 0)),
        BinaryOperation::BoolOr => Some(i64::from(first != 0 || second != 0)),
        BinaryOperation::NumEqual | BinaryOperation::NumEqualVerify => {
            Some(i64::from(first == second))
        }
        BinaryOperation::NumNotEqual => Some(i64::from(first != second)),
        BinaryOperation::LessThan => Some(i64::from(first < second)),
        BinaryOperation::GreaterThan => Some(i64::from(first > second)),
        BinaryOperation::LessThanOrEqual => Some(i64::from(first <= second)),
        BinaryOperation::GreaterThanOrEqual => Some(i64::from(first >= second)),
        BinaryOperation::Minimum => Some(first.min(second)),
        BinaryOperation::Maximum => Some(first.max(second)),
    };
    result.ok_or(ScriptError::ScriptNumber)
}
