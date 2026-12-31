// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Programs of witness version 0 (BIP141), whether the output holds them or P2SH hides them.

use bitcoin2050_primitives::Sha256;

use super::{CommonSpend, Coverage, Outcome, ScriptCode, require_key_hash};
use crate::checker::SignatureVersion;
use crate::error::ScriptError;
use crate::hashing::{DIGEST_BYTES, HASH160_BYTES};
use crate::limits::MAX_ELEMENT_BYTES;
use crate::standard_scripts::{ScriptForm, classify_script, pay_to_key_hash_script};

impl CommonSpend<'_> {
    /// P2WPKH: exactly a signature and a key, checked as in P2PKH with the BIP143 hash.
    pub(super) fn verify_witness_key_hash(&self, program: &[u8; HASH160_BYTES]) -> Outcome {
        let mut items = self.input.witness.items();
        let (Some(signature), Some(public_key), None) = (items.next(), items.next(), items.next())
        else {
            return Ok(Coverage::NotCovered);
        };
        if !are_bounded(&[signature, public_key]) {
            return Ok(Coverage::NotCovered);
        }
        require_key_hash(public_key, program)?;
        let script = pay_to_key_hash_script(program);
        self.require_signature(signature, public_key, witness_code(&script))
    }

    /// P2WSH: the last element is the witness script, which must hash to the program. A
    /// multisig script then runs on the elements below it; any other is the interpreter's.
    pub(super) fn verify_witness_script_hash(&self, program: &[u8; DIGEST_BYTES]) -> Outcome {
        let items: Vec<&[u8]> = self.input.witness.items().collect();
        let Some((witness_script, arguments)) = items.split_last() else {
            return Ok(Coverage::NotCovered);
        };
        if Sha256::digest(witness_script) != *program {
            return Err(ScriptError::WitnessProgramMismatch);
        }
        let ScriptForm::Multisig(multisig) = classify_script(witness_script) else {
            return Ok(Coverage::NotCovered);
        };
        if !are_bounded(arguments) {
            return Ok(Coverage::NotCovered);
        }
        self.verify_multisig(&multisig, arguments, witness_code(witness_script))
    }
}

/// `bytes` signed as a witness script of version 0.
fn witness_code(bytes: &[u8]) -> ScriptCode<'_> {
    ScriptCode {
        bytes,
        version: SignatureVersion::WitnessV0,
    }
}

/// False when an element is above the size limit: the interpreter refuses it.
fn are_bounded(elements: &[&[u8]]) -> bool {
    elements
        .iter()
        .all(|element| element.len() <= MAX_ELEMENT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An element of the longest size allowed is left to this form; one byte more, to the interpreter.
    #[test]
    fn breaking_an_element_past_the_limit_is_not_of_this_form() {
        let longest = vec![0x07; MAX_ELEMENT_BYTES];
        let too_long = vec![0x07; MAX_ELEMENT_BYTES + 1];

        assert!(are_bounded(&[&[], &longest]));
        assert!(!are_bounded(&[&longest, &too_long]));
    }
}
