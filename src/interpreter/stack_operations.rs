// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The stack operations, `OP_TOALTSTACK` to `OP_TUCK` and `OP_SIZE`. Each first requires the
//! elements it reads, so that a short stack fails with `INVALID_STACK_OPERATION` before anything
//! changes.

use super::Execution;
use crate::checker::SignatureChecker;
use crate::error::ScriptError;
use crate::number::{OPERAND_MAX_BYTES, cast_to_bool, clamp_to_int, decode_number, encode_number};
use crate::opcode::StackOperation;

impl<Checker: SignatureChecker> Execution<'_, '_, Checker> {
    pub(super) fn execute_stack_operation(
        &mut self,
        operation: StackOperation,
    ) -> Result<(), ScriptError> {
        match operation {
            StackOperation::ToAltStack => self.move_to_alternate_stack(),
            StackOperation::FromAltStack => self.move_from_alternate_stack(),
            StackOperation::DropTwo => self.drop_elements(2),
            StackOperation::DuplicateTwo => self.copy_to_top(&[2, 2]),
            StackOperation::DuplicateThree => self.copy_to_top(&[3, 3, 3]),
            StackOperation::OverTwo => self.copy_to_top(&[4, 4]),
            StackOperation::RotateTwo => self.move_to_top(&[6, 6]),
            StackOperation::SwapTwo => self.swap_pairs(&[(4, 2), (3, 1)]),
            StackOperation::DuplicateIfTrue => self.duplicate_if_true(),
            StackOperation::Depth => {
                let depth = i64::try_from(self.stack.len()).map_err(|_| ScriptError::StackSize)?;
                self.stack.push(encode_number(depth));
                Ok(())
            }
            StackOperation::Drop => self.drop_elements(1),
            StackOperation::Duplicate => self.copy_to_top(&[1]),
            StackOperation::Nip => {
                self.stack.require(2)?;
                self.stack.remove(2)?;
                Ok(())
            }
            StackOperation::Over => self.copy_to_top(&[2]),
            StackOperation::Pick => self.pick_or_roll(StackOperation::Pick),
            StackOperation::Roll => self.pick_or_roll(StackOperation::Roll),
            StackOperation::Rotate => self.swap_pairs(&[(3, 2), (2, 1)]),
            StackOperation::Swap => self.swap_pairs(&[(2, 1)]),
            StackOperation::Tuck => self.tuck(),
            StackOperation::Size => self.size(),
        }
    }

    fn move_to_alternate_stack(&mut self) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        let element = self.stack.pop()?;
        self.alternate_stack.push(element);
        Ok(())
    }

    fn move_from_alternate_stack(&mut self) -> Result<(), ScriptError> {
        let element = self
            .alternate_stack
            .pop()
            .ok_or(ScriptError::InvalidAltStackOperation)?;
        self.stack.push(element);
        Ok(())
    }

    fn drop_elements(&mut self, count: usize) -> Result<(), ScriptError> {
        self.stack.require(count)?;
        for _ in 0..count {
            self.stack.pop()?;
        }
        Ok(())
    }

    /// Pushes a copy of the element at each depth in turn, each depth read after the
    /// previous push (`OP_2DUP` copies depth 2 twice: x1 then x2).
    fn copy_to_top(&mut self, depths: &[usize]) -> Result<(), ScriptError> {
        let deepest = depths.first().copied().unwrap_or_default();
        self.stack.require(deepest)?;
        for depth in depths {
            let copy = self.stack.top(*depth)?.clone();
            self.stack.push(copy);
        }
        Ok(())
    }

    /// Moves the element at each depth in turn to the top (`OP_2ROT`).
    fn move_to_top(&mut self, depths: &[usize]) -> Result<(), ScriptError> {
        let deepest = depths.first().copied().unwrap_or_default();
        self.stack.require(deepest)?;
        for depth in depths {
            let element = self.stack.remove(*depth)?;
            self.stack.push(element);
        }
        Ok(())
    }

    fn swap_pairs(&mut self, pairs: &[(usize, usize)]) -> Result<(), ScriptError> {
        let deepest = pairs.first().map_or(0, |(depth, _)| *depth);
        self.stack.require(deepest)?;
        for (first_depth, second_depth) in pairs {
            self.stack.swap(*first_depth, *second_depth)?;
        }
        Ok(())
    }

    fn duplicate_if_true(&mut self) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        let top = self.stack.top(1)?;
        if cast_to_bool(top) {
            let copy = top.clone();
            self.stack.push(copy);
        }
        Ok(())
    }

    /// `OP_PICK` copies, `OP_ROLL` moves, the element `n` below the top, `n` popped
    /// first.
    fn pick_or_roll(&mut self, operation: StackOperation) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let read = decode_number(self.stack.top(1)?, self.minimality(), OPERAND_MAX_BYTES)?;
        let position_below_top = clamp_to_int(read);
        self.stack.pop()?;
        let depth = usize::try_from(position_below_top)
            .ok()
            .and_then(|below_top| below_top.checked_add(1))
            .filter(|depth| *depth <= self.stack.len())
            .ok_or(ScriptError::InvalidStackOperation)?;
        let element = if operation == StackOperation::Roll {
            self.stack.remove(depth)?
        } else {
            self.stack.top(depth)?.clone()
        };
        self.stack.push(element);
        Ok(())
    }

    /// `OP_TUCK`: a copy of the top goes under the second element.
    fn tuck(&mut self) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let copy = self.stack.top(1)?.clone();
        self.stack.insert(3, copy)
    }

    fn size(&mut self) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        let size_bytes = self.stack.top(1)?.len();
        let size = i64::try_from(size_bytes).map_err(|_| ScriptError::PushSize)?;
        self.stack.push(encode_number(size));
        Ok(())
    }
}
