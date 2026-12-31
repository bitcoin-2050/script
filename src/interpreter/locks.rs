// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `OP_CHECKLOCKTIMEVERIFY` (BIP65) and `OP_CHECKSEQUENCEVERIFY` (BIP112). Without their flag they
//! do nothing, and are not even discouraged as the other NOPs are. With it, they read an operand
//! of five bytes at most, leave it on the stack, refuse it negative, and ask the transaction.

use super::Execution;
use crate::checker::{SEQUENCE_DISABLE_BIT, SignatureChecker};
use crate::error::ScriptError;
use crate::flags::VerificationFlag;
use crate::number::{LOCK_TIME_OPERAND_MAX_BYTES, decode_number};

impl<Checker: SignatureChecker> Execution<'_, '_, Checker> {
    /// The lock operand on top of the stack: present, at most five bytes, not negative.
    fn lock_operand(&self) -> Result<i64, ScriptError> {
        self.stack.require(1)?;
        let operand = decode_number(
            self.stack.top(1)?,
            self.minimality(),
            LOCK_TIME_OPERAND_MAX_BYTES,
        )?;
        if operand < 0 {
            return Err(ScriptError::NegativeLockTime);
        }
        Ok(operand)
    }

    pub(super) fn check_lock_time_verify(&self) -> Result<(), ScriptError> {
        if !self.has_flag(VerificationFlag::CheckLockTimeVerify) {
            return Ok(());
        }
        let required_lock_time = self.lock_operand()?;
        if !self
            .context
            .checker
            .is_lock_time_satisfied(required_lock_time)
        {
            return Err(ScriptError::UnsatisfiedLockTime);
        }
        Ok(())
    }

    pub(super) fn check_sequence_verify(&self) -> Result<(), ScriptError> {
        if !self.has_flag(VerificationFlag::CheckSequenceVerify) {
            return Ok(());
        }
        let required_sequence = self.lock_operand()?;
        // An operand with its disable bit set leaves room for future soft forks: a NOP.
        if required_sequence & SEQUENCE_DISABLE_BIT != 0 {
            return Ok(());
        }
        if !self
            .context
            .checker
            .is_sequence_satisfied(required_sequence)
        {
            return Err(ScriptError::UnsatisfiedLockTime);
        }
        Ok(())
    }
}
