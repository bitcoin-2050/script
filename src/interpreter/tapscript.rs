// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What tapscript changes (BIP342):
//!
//! - a signature check spends 50 units of the validation weight budget of the leaf, which is the
//!   size of the whole witness plus 50, as soon as the signature is not empty, and before the key
//!   is looked at;
//! - an empty key fails the script; a key of 32 bytes is a BIP340 key; any other size is a kind of
//!   key to come, which succeeds with any signature that is not empty;
//! - an empty signature is the only way to fail a check without failing the script;
//! - `OP_CHECKSIGADD` adds the outcome of the check to a number.

use super::{Execution, ScriptVersion};
use crate::checker::{SignatureChecker, TaprootSpendData};
use crate::error::ScriptError;
use crate::flags::{VerificationFlag, VerificationFlags};
use crate::number::{OPERAND_MAX_BYTES, decode_number, encode_number};
use crate::opcode::{Outcome, is_op_success};
use crate::reader::Instructions;
use crate::sighash::TapscriptLeaf;
use crate::signature::X_ONLY_PUBLIC_KEY_BYTES;

/// What each signature check spends of the budget (BIP342, "Resource limits").
const VALIDATION_WEIGHT_PER_SIGNATURE_UNITS: i64 = 50;
/// The budget a tapscript gets beyond the size of its witness.
const VALIDATION_WEIGHT_OFFSET_UNITS: i64 = 50;

/// What a tapscript leaf runs with, beyond its flags and its transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TapscriptLeafContext {
    /// The leaf's tagged hash, which its signatures sign.
    pub(crate) tapleaf_hash: [u8; 32],
    /// The annex hash of the witness, which its signatures sign too.
    pub(crate) annex_hash: Option<[u8; 32]>,
    /// The leaf's validation weight budget.
    pub(crate) budget: ValidationBudget,
}

/// The validation weight a tapscript may still spend on signature checks (BIP342,
/// "Resource limits"). It is checked after each charge, so a budget spent to its last
/// unit is enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidationBudget {
    remaining_units: i64,
}

impl ValidationBudget {
    /// The budget of a leaf whose whole witness, annex, script and control block included,
    /// takes `witness_bytes` in the block.
    pub(crate) fn for_witness(witness_bytes: usize) -> Self {
        // A witness fits in a block, far below `i64::MAX`: the saturation is never reached.
        let witness_units = i64::try_from(witness_bytes).unwrap_or(i64::MAX);
        Self {
            remaining_units: witness_units.saturating_add(VALIDATION_WEIGHT_OFFSET_UNITS),
        }
    }

    /// The budget a script starts with: its leaf's in tapscript; before tapscript no
    /// signature check spends any, and this one is never read.
    pub(super) fn starting_for(version: ScriptVersion) -> Self {
        match version {
            ScriptVersion::Tapscript(leaf) => leaf.budget,
            ScriptVersion::Legacy | ScriptVersion::WitnessV0 => Self { remaining_units: 0 },
        }
    }

    /// Spends the weight of one signature check.
    fn charge_signature(&mut self) -> Result<(), ScriptError> {
        self.remaining_units = self
            .remaining_units
            .saturating_sub(VALIDATION_WEIGHT_PER_SIGNATURE_UNITS);
        if self.remaining_units < 0 {
            return Err(ScriptError::TapscriptValidationWeight);
        }
        Ok(())
    }
}

/// What the `OP_SUCCESSx` scan of a tapscript found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpSuccessScan {
    /// An `OP_SUCCESSx`: the script is valid, whatever else it holds.
    Found,
    /// None, and the script reads to its end.
    NotFound,
    /// A push cut by the end of the script before any `OP_SUCCESSx` (`BAD_OPCODE`).
    Unreadable,
}

/// Looks for an `OP_SUCCESSx`: every instruction is read in order, and the first `OP_SUCCESSx` or
/// the first unreadable push decides.
pub(crate) fn find_op_success(script: &[u8]) -> OpSuccessScan {
    for instruction in Instructions::new(script) {
        let Ok(instruction) = instruction else {
            return OpSuccessScan::Unreadable;
        };
        if is_op_success(instruction.opcode) {
            return OpSuccessScan::Found;
        }
    }
    OpSuccessScan::NotFound
}

/// What every signature check of a tapscript needs: the checker, the flags, and what the
/// signatures sign beyond the transaction.
struct TapscriptSignatureCheck<'check, Checker: SignatureChecker> {
    checker: &'check Checker,
    flags: VerificationFlags,
    spend: TaprootSpendData,
}

/// One signature check of a tapscript, in an order that is part of consensus: the budget first,
/// then the size of the key, then the signature. Returns whether the check succeeded.
fn evaluate_tapscript_signature<Checker: SignatureChecker>(
    check: &TapscriptSignatureCheck<'_, Checker>,
    budget: &mut ValidationBudget,
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, ScriptError> {
    let has_signature = !signature.is_empty();
    if has_signature {
        budget.charge_signature()?;
    }
    if public_key.is_empty() {
        return Err(ScriptError::TapscriptEmptyPublicKey);
    }
    let Ok(x_only_key) = <&[u8; X_ONLY_PUBLIC_KEY_BYTES]>::try_from(public_key) else {
        // A key type a soft fork may define: until then, it succeeds with any non-empty
        // signature, and only the policy flag refuses it.
        if check
            .flags
            .contains(VerificationFlag::DiscourageUpgradablePublicKeyType)
        {
            return Err(ScriptError::DiscourageUpgradablePublicKeyType);
        }
        return Ok(has_signature);
    };
    if has_signature {
        check
            .checker
            .check_schnorr_signature(signature, x_only_key, &check.spend)?;
    }
    Ok(has_signature)
}

impl<'context, Checker: SignatureChecker> Execution<'_, 'context, Checker> {
    /// The signature check of `leaf` at this point of the script: the code separator
    /// position is the last executed one.
    fn tapscript_check(
        &self,
        leaf: &TapscriptLeafContext,
    ) -> TapscriptSignatureCheck<'context, Checker> {
        TapscriptSignatureCheck {
            checker: self.context.checker,
            flags: self.context.flags,
            spend: TaprootSpendData {
                annex_hash: leaf.annex_hash,
                leaf: Some(TapscriptLeaf {
                    tapleaf_hash: leaf.tapleaf_hash,
                    code_separator_position: self.code_separator_position,
                }),
            },
        }
    }

    /// `OP_CHECKSIG` and `OP_CHECKSIGVERIFY` in tapscript.
    pub(super) fn check_tapscript_signature(
        &mut self,
        outcome: Outcome,
        leaf: &TapscriptLeafContext,
    ) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let check = self.tapscript_check(leaf);
        let signature = self.stack.top(2)?;
        let public_key = self.stack.top(1)?;
        let is_valid = evaluate_tapscript_signature(
            &check,
            &mut self.validation_budget,
            signature,
            public_key,
        )?;
        self.stack.pop()?;
        self.stack.pop()?;
        self.push_outcome(is_valid, outcome, ScriptError::CheckSigVerify)
    }

    /// `OP_CHECKSIGADD` (BIP342): `<signature> <number> <key>` becomes `<number + 1>` for
    /// a valid signature, `<number>` for an empty one. Before tapscript, it is an unknown opcode.
    pub(super) fn check_signature_add(&mut self) -> Result<(), ScriptError> {
        let ScriptVersion::Tapscript(leaf) = self.context.version else {
            return Err(ScriptError::BadOpcode);
        };
        self.stack.require(3)?;
        let number = decode_number(self.stack.top(2)?, self.minimality(), OPERAND_MAX_BYTES)?;
        let check = self.tapscript_check(&leaf);
        let signature = self.stack.top(3)?;
        let public_key = self.stack.top(1)?;
        let is_valid = evaluate_tapscript_signature(
            &check,
            &mut self.validation_budget,
            signature,
            public_key,
        )?;
        for _ in 0..3 {
            self.stack.pop()?;
        }
        // A four-byte operand plus one fits in an `i64` with room to spare.
        let sum = number
            .checked_add(i64::from(is_valid))
            .ok_or(ScriptError::ScriptNumber)?;
        self.stack.push(encode_number(sum));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_budget_pays_for_its_last_signature() {
        let mut budget = ValidationBudget::for_witness(50);
        assert_eq!(budget.remaining_units, 100);
        assert_eq!(budget.charge_signature(), Ok(()));
        assert_eq!(budget.charge_signature(), Ok(()));
        assert_eq!(budget.remaining_units, 0);
    }

    #[test]
    fn breaking_one_more_signature_overdraws_the_budget() {
        let mut budget = ValidationBudget::for_witness(49);
        assert_eq!(budget.charge_signature(), Ok(()));
        let overdrawn = budget.charge_signature();
        assert_eq!(overdrawn, Err(ScriptError::TapscriptValidationWeight));
    }

    #[test]
    fn neutral_a_push_holding_an_op_success_byte_is_no_op_success() {
        let push_of_0x50 = [0x01, 0x50];
        assert_eq!(find_op_success(&push_of_0x50), OpSuccessScan::NotFound);
    }

    #[test]
    fn inverse_an_unreadable_push_decides_only_before_an_op_success() {
        assert_eq!(find_op_success(&[0x4c]), OpSuccessScan::Unreadable);
        assert_eq!(find_op_success(&[0x50, 0x4c]), OpSuccessScan::Found);
        assert_eq!(find_op_success(&[0x4c, 0x01]), OpSuccessScan::Unreadable);
    }

    #[test]
    fn derived_a_script_without_any_tapscript_leaf_has_no_budget_to_read() {
        assert_eq!(
            ValidationBudget::starting_for(ScriptVersion::Legacy).remaining_units,
            0
        );
        assert_eq!(
            ValidationBudget::starting_for(ScriptVersion::WitnessV0).remaining_units,
            0
        );
        let leaf = TapscriptLeafContext {
            tapleaf_hash: [0; 32],
            annex_hash: None,
            budget: ValidationBudget::for_witness(10),
        };
        let budget = ValidationBudget::starting_for(ScriptVersion::Tapscript(leaf));
        assert_eq!(budget.remaining_units, 60);
    }
}
