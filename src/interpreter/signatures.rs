// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `OP_CHECKSIG` and `OP_CHECKMULTISIG` before tapscript, with what history left in them:
//!
//! - in a legacy script, every signature checked is first taken out of the script code it signs,
//!   and under `CONST_SCRIPTCODE` finding one there fails;
//! - `OP_CHECKMULTISIG` tries the keys from the top down, gives up as soon as the signatures left
//!   outnumber the keys left, and consumes one element too many, the dummy, which NULLDUMMY
//!   (BIP147) requires empty.

use std::borrow::Cow;

use super::{Execution, ScriptVersion};
use crate::checker::{SignatureChecker, SignatureVersion};
use crate::encoding::{check_public_key_encoding, check_signature_encoding, find_and_delete};
use crate::error::ScriptError;
use crate::flags::VerificationFlag;
use crate::limits::MAX_MULTISIG_KEYS;
use crate::number::{OPERAND_MAX_BYTES, clamp_to_int, decode_number};
use crate::opcode::Outcome;

/// Where the parts of an `OP_CHECKMULTISIG` sit, by depth from the top: the key count,
/// then the keys, the signature count, the signatures, and the dummy below them all.
struct MultisigLayout {
    key_count: usize,
    signature_count: usize,
    first_key_depth: usize,
    first_signature_depth: usize,
    dummy_depth: usize,
}

impl<Checker: SignatureChecker> Execution<'_, '_, Checker> {
    /// The script code a signature signs: from the last executed `OP_CODESEPARATOR` on.
    fn script_code(&self) -> &[u8] {
        self.script
            .get(self.script_code_start..)
            .unwrap_or_default()
    }

    fn is_legacy(&self) -> bool {
        self.context.version == ScriptVersion::Legacy
    }

    /// The script code with `signature` deleted from it in a legacy script.
    fn script_code_without<'code>(
        &self,
        script_code: Cow<'code, [u8]>,
        signature: &[u8],
    ) -> Result<Cow<'code, [u8]>, ScriptError> {
        if !self.is_legacy() {
            return Ok(script_code);
        }
        let Some(kept) = find_and_delete(&script_code, signature) else {
            return Ok(script_code);
        };
        if self.has_flag(VerificationFlag::ConstScriptCode) {
            return Err(ScriptError::SignatureFindAndDelete);
        }
        Ok(Cow::Owned(kept))
    }

    /// The encoding rules, then the check itself.
    fn is_valid_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> Result<bool, ScriptError> {
        check_signature_encoding(signature, self.context.flags)?;
        check_public_key_encoding(public_key, self.context.flags, version)?;
        let checker = self.context.checker;
        Ok(checker.is_valid_ecdsa_signature(signature, public_key, script_code, version))
    }

    /// `OP_CHECKSIG` and `OP_CHECKSIGVERIFY`: ECDSA before tapscript, BIP340 in it.
    pub(super) fn check_signature(&mut self, outcome: Outcome) -> Result<(), ScriptError> {
        match self.context.version {
            ScriptVersion::Legacy => self.check_ecdsa_signature(outcome, SignatureVersion::Legacy),
            ScriptVersion::WitnessV0 => {
                self.check_ecdsa_signature(outcome, SignatureVersion::WitnessV0)
            }
            ScriptVersion::Tapscript(leaf) => self.check_tapscript_signature(outcome, &leaf),
        }
    }

    /// `OP_CHECKSIG` and `OP_CHECKSIGVERIFY` before tapscript.
    fn check_ecdsa_signature(
        &mut self,
        outcome: Outcome,
        version: SignatureVersion,
    ) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let signature = self.stack.top(2)?;
        let public_key = self.stack.top(1)?;
        let script_code = self.script_code_without(Cow::Borrowed(self.script_code()), signature)?;
        let is_valid = self.is_valid_signature(signature, public_key, &script_code, version)?;
        let has_signature = !signature.is_empty();
        if !is_valid && has_signature && self.has_flag(VerificationFlag::NullFail) {
            return Err(ScriptError::SignatureNullFail);
        }
        self.stack.pop()?;
        self.stack.pop()?;
        self.push_outcome(is_valid, outcome, ScriptError::CheckSigVerify)
    }

    /// `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY`, which tapscript refuses (BIP342:
    /// `OP_CHECKSIGADD` replaces them).
    pub(super) fn check_multi_signature(&mut self, outcome: Outcome) -> Result<(), ScriptError> {
        let version = match self.context.version {
            ScriptVersion::Legacy => SignatureVersion::Legacy,
            ScriptVersion::WitnessV0 => SignatureVersion::WitnessV0,
            ScriptVersion::Tapscript(_) => return Err(ScriptError::TapscriptCheckMultiSig),
        };
        let layout = self.read_multisig_layout()?;
        let mut script_code = Cow::Borrowed(self.script_code());
        for signature_index in 0..layout.signature_count {
            let signature = self
                .stack
                .top(layout.first_signature_depth + signature_index)?;
            script_code = self.script_code_without(script_code, signature)?;
        }
        let is_valid = self.match_signatures(&layout, &script_code, version)?;
        self.clean_up_multisig(&layout, is_valid)?;
        self.push_outcome(is_valid, outcome, ScriptError::CheckMultiSigVerify)
    }

    /// The counts and positions of an `OP_CHECKMULTISIG`, each checked before the next is read;
    /// the keys count towards the 201 operations.
    fn read_multisig_layout(&mut self) -> Result<MultisigLayout, ScriptError> {
        let key_count_depth = 1;
        self.stack.require(key_count_depth)?;
        let key_count = self.count_at(
            key_count_depth,
            MAX_MULTISIG_KEYS,
            ScriptError::PublicKeyCount,
        )?;
        self.count_operations(key_count)?;
        let first_key_depth = key_count_depth + 1;
        let signature_count_depth = first_key_depth + key_count;
        self.stack.require(signature_count_depth)?;
        let signature_count = self.count_at(
            signature_count_depth,
            key_count,
            ScriptError::SignatureCount,
        )?;
        let first_signature_depth = signature_count_depth + 1;
        let dummy_depth = first_signature_depth + signature_count;
        self.stack.require(dummy_depth)?;
        Ok(MultisigLayout {
            key_count,
            signature_count,
            first_key_depth,
            first_signature_depth,
            dummy_depth,
        })
    }

    /// The count at `depth`, in `0..=maximum`, or `error`.
    fn count_at(
        &self,
        depth: usize,
        maximum: usize,
        error: ScriptError,
    ) -> Result<usize, ScriptError> {
        let read = decode_number(self.stack.top(depth)?, self.minimality(), OPERAND_MAX_BYTES)?;
        // A negative count does not convert.
        let count = usize::try_from(clamp_to_int(read)).map_err(|_| error)?;
        if count > maximum {
            return Err(error);
        }
        Ok(count)
    }

    /// Tries the signatures against the keys, both from the top down: a signature that
    /// matches moves on to the next; every attempt uses up a key. Fails as soon as the
    /// signatures left outnumber the keys left.
    fn match_signatures(
        &self,
        layout: &MultisigLayout,
        script_code: &[u8],
        version: SignatureVersion,
    ) -> Result<bool, ScriptError> {
        let mut signature_depth = layout.first_signature_depth;
        let mut key_depth = layout.first_key_depth;
        let mut signatures_left = layout.signature_count;
        let mut keys_left = layout.key_count;
        while signatures_left > 0 {
            let signature = self.stack.top(signature_depth)?;
            let public_key = self.stack.top(key_depth)?;
            if self.is_valid_signature(signature, public_key, script_code, version)? {
                signature_depth += 1;
                signatures_left -= 1;
            }
            key_depth += 1;
            keys_left -= 1;
            if signatures_left > keys_left {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Pops every argument; under NULLFAIL a failed check requires every signature empty;
    /// then the dummy, required empty under NULLDUMMY.
    fn clean_up_multisig(
        &mut self,
        layout: &MultisigLayout,
        is_valid: bool,
    ) -> Result<(), ScriptError> {
        let applies_null_fail = !is_valid && self.has_flag(VerificationFlag::NullFail);
        for signature_depth in layout.first_signature_depth..layout.dummy_depth {
            let is_signature_empty = self.stack.top(signature_depth)?.is_empty();
            if applies_null_fail && !is_signature_empty {
                return Err(ScriptError::SignatureNullFail);
            }
        }
        let argument_count = layout.dummy_depth - 1;
        for _ in 0..argument_count {
            self.stack.pop()?;
        }
        self.stack.require(1)?;
        let is_dummy_empty = self.stack.top(1)?.is_empty();
        if self.has_flag(VerificationFlag::NullDummy) && !is_dummy_empty {
            return Err(ScriptError::SignatureNullDummy);
        }
        self.stack.pop()?;
        Ok(())
    }
}
