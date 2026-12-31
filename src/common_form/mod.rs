// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The inputs almost everyone writes, verified directly.
//!
//! Nearly every input of the chain runs one of a dozen scripts, whose outcome only depends on a
//! few hashes and signatures. Those checks are made here as the scripts would make them, in the
//! same order and with the same errors, without running anything:
//!
//! - P2PK, P2PKH, P2WPKH, and P2WPKH inside P2SH: one ECDSA signature;
//! - `m`-of-`n` multisig, bare, in P2SH, in P2WSH, and in P2WSH inside P2SH;
//! - the key path of taproot: one BIP340 signature;
//! - its script path through five kinds of leaves (`tapscript.rs`);
//! - pay-to-anchor, which needs no signature.
//!
//! Everything else is left to the interpreter: [`Coverage::NotCovered`] never means valid. So is
//! any input of these forms that leaves its usual shape, or whose block does not enforce the rule
//! that gives the form its meaning.

mod taproot;
mod tapscript;
mod witness_v0;

use bitcoin2050_primitives::TransactionInput;
use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;

use crate::checker::{
    SignatureChecker, SignatureVersion, TransactionSignatureChecker, VerificationWork,
};
use crate::encoding::{check_signature_encoding, find_and_delete};
use crate::error::{InputError, ScriptError};
use crate::flags::{VerificationFlag, VerificationFlags};
use crate::hashing::{HASH160_BYTES, hash160};
use crate::input::spent_output_of;
use crate::limits::{MAX_ELEMENT_BYTES, MAX_STACK_ELEMENTS};
use crate::number::cast_to_bool;
use crate::reader::{Instructions, push_encoding};
use crate::rules::ScriptFlags;
use crate::sighash::TransactionDigests;
use crate::signature::SignatureVerifier;
use crate::standard_scripts::{MultisigScript, PAY_TO_ANCHOR_PROGRAM, ScriptForm, classify_script};

/// The form that verified an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Template {
    /// One ECDSA signature against one key.
    EcdsaSingleKey,
    /// `OP_CHECKMULTISIG`.
    EcdsaMultisig,
    /// One BIP340 signature against the output key.
    SchnorrKeyPath,
    /// The tapscript leaf `<key> OP_CHECKSIG`.
    TapscriptSingleKey,
    /// The tapscript leaf `<key> OP_CHECKSIG OP_FALSE OP_IF <pushes> OP_ENDIF`.
    TapscriptEnvelope,
    /// The tapscript leaf `<key> OP_CHECKSIG OP_IF <data> OP_ENDIF`.
    TapscriptCommitment,
    /// The tapscript leaf `<key> OP_CHECKSIGVERIFY ... <key> OP_CHECKSIG`.
    TapscriptAllKeys,
    /// The tapscript leaf `<key> OP_CHECKSIG <key> OP_CHECKSIGADD ... <m> OP_NUMEQUAL`, or
    /// `OP_GREATERTHANOREQUAL`.
    TapscriptThreshold,
    /// Pay-to-anchor, which needs no signature.
    NoSignature,
}

/// Whether the input was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// It is valid, through this form.
    Verified(Template),
    /// Nothing is decided: the interpreter must run its scripts
    /// ([`verify_input_with_flags`](crate::verify_input_with_flags)).
    NotCovered,
}

/// What [`verify_common_form`] says of an input it does not refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommonFormVerdict {
    /// Verified, or left to the interpreter.
    pub coverage: Coverage,
    /// What its signatures cost.
    pub work: VerificationWork,
}

/// Verifies input `input_index` of the transaction `digests` hashes if it has a common form,
/// under the `rules` of its block.
///
/// [`verify_input`](crate::verify_input) does it all: this function is for a caller that wants to
/// know which inputs took the short way, and at what cost.
///
/// # Errors
///
/// [`InputError::Script`] for an invalid input; [`InputError::InputIndexOutOfRange`];
/// [`InputError::SpentOutputCount`].
pub fn verify_common_form(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    input_index: usize,
    rules: ScriptFlags,
) -> Result<CommonFormVerdict, InputError> {
    let checker = TransactionSignatureChecker::new(verifier, digests, input_index)?;
    let spent_output = spent_output_of(digests, input_index)?;
    let spend = CommonSpend {
        verifier,
        input: checker.input(),
        script_pubkey: spent_output.script_pubkey,
        flags: VerificationFlags::from(rules),
        checker,
    };
    let coverage = spend.verify()?;
    Ok(CommonFormVerdict {
        coverage,
        work: spend.checker.work(),
    })
}

/// Verified through a form, left to the interpreter, or refused.
type Outcome = Result<Coverage, ScriptError>;

/// The script a signature signs, and with which hash.
#[derive(Debug, Clone, Copy)]
struct ScriptCode<'script> {
    bytes: &'script [u8],
    version: SignatureVersion,
}

/// The input being verified, and what its checks need.
struct CommonSpend<'spend> {
    verifier: &'spend SignatureVerifier,
    input: &'spend TransactionInput,
    script_pubkey: &'spend [u8],
    flags: VerificationFlags,
    checker: TransactionSignatureChecker<'spend, 'spend>,
}

impl<'spend> CommonSpend<'spend> {
    fn verify(&self) -> Outcome {
        // The scriptSig runs first, whatever the output: one that is too large is refused before
        // it is read.
        if self.input.script_sig.len() > MAX_SCRIPT_SIZE_BYTES {
            return Err(ScriptError::ScriptSize);
        }
        match classify_script(self.script_pubkey) {
            ScriptForm::PublicKey(public_key) => self.verify_pay_to_public_key(public_key),
            ScriptForm::PublicKeyHash(key_hash) => self.verify_pay_to_key_hash(key_hash),
            ScriptForm::Multisig(multisig) => self.verify_bare_multisig(&multisig),
            // Without BIP16 the output only compares hashes, and its redeem script never runs.
            ScriptForm::ScriptHash(script_hash) if self.has_flag(VerificationFlag::P2sh) => {
                self.verify_pay_to_script_hash(script_hash)
            }
            ScriptForm::WitnessKeyHash(program) if self.is_native_witness_spend(program) => {
                self.verify_witness_key_hash(program)
            }
            ScriptForm::WitnessScriptHash(program) if self.is_native_witness_spend(program) => {
                self.verify_witness_script_hash(program)
            }
            ScriptForm::Taproot(output_key)
                if self.is_native_witness_spend(output_key)
                    && self.has_flag(VerificationFlag::Taproot) =>
            {
                self.verify_taproot(output_key)
            }
            ScriptForm::PayToAnchor if self.is_native_witness_spend(&PAY_TO_ANCHOR_PROGRAM) => {
                Ok(Coverage::Verified(Template::NoSignature))
            }
            ScriptForm::ScriptHash(_)
            | ScriptForm::WitnessKeyHash(_)
            | ScriptForm::WitnessScriptHash(_)
            | ScriptForm::Taproot(_)
            | ScriptForm::PayToAnchor
            | ScriptForm::Other => Ok(Coverage::NotCovered),
        }
    }

    fn has_flag(&self, flag: VerificationFlag) -> bool {
        self.flags.contains(flag)
    }

    /// The spend of an output that is itself a witness program: its block enforces WITNESS, and
    /// its scriptSig is empty. Any other is the interpreter's.
    ///
    /// So is a program that reads as false, all zeros or a negative zero: run as a script before
    /// any witness rule, it is refused there, with the error of a script that leaves false.
    fn is_native_witness_spend(&self, program: &[u8]) -> bool {
        self.input.script_sig.is_empty()
            && self.has_flag(VerificationFlag::Witness)
            && cast_to_bool(program)
    }

    /// The elements the scriptSig leaves on the stack, `None` when it holds anything but pushes
    /// of data within the element size limit.
    ///
    /// # Errors
    ///
    /// [`ScriptError::StackSize`] for more pushes than the stack holds elements.
    fn script_sig_stack(&self) -> Result<Option<Vec<&'spend [u8]>>, ScriptError> {
        let Some(stack) = pushed_elements(&self.input.script_sig) else {
            return Ok(None);
        };
        if stack.len() > MAX_STACK_ELEMENTS {
            return Err(ScriptError::StackSize);
        }
        Ok(Some(stack))
    }

    /// The same stack for a spend without witness, `None` when there is one: it is unexpected,
    /// and refused once the scripts have run.
    fn legacy_stack(&self) -> Result<Option<Vec<&'spend [u8]>>, ScriptError> {
        let stack = self.script_sig_stack()?;
        if !self.input.witness.is_empty() {
            return Ok(None);
        }
        Ok(stack)
    }

    fn verify_pay_to_public_key(&self, public_key: &[u8]) -> Outcome {
        let stack = self.legacy_stack()?;
        let Some([signature]) = stack.as_deref() else {
            return Ok(Coverage::NotCovered);
        };
        self.require_signature(signature, public_key, legacy_code(self.script_pubkey))
    }

    fn verify_pay_to_key_hash(&self, key_hash: &[u8; HASH160_BYTES]) -> Outcome {
        let stack = self.legacy_stack()?;
        let Some([signature, public_key]) = stack.as_deref() else {
            return Ok(Coverage::NotCovered);
        };
        require_key_hash(public_key, key_hash)?;
        self.require_signature(signature, public_key, legacy_code(self.script_pubkey))
    }

    fn verify_bare_multisig(&self, multisig: &MultisigScript<'_>) -> Outcome {
        let Some(stack) = self.legacy_stack()? else {
            return Ok(Coverage::NotCovered);
        };
        self.verify_multisig(multisig, &stack, legacy_code(self.script_pubkey))
    }

    /// BIP16: the last element pushed is the redeem script. It must have the hash the output
    /// asks for, then it runs on the elements below it.
    fn verify_pay_to_script_hash(&self, script_hash: &[u8; HASH160_BYTES]) -> Outcome {
        let Some(stack) = self.script_sig_stack()? else {
            return Ok(Coverage::NotCovered);
        };
        // The output pushes the hash it asks for on top of the stack before it compares anything:
        // a full stack has no room for it, which the interpreter says.
        if stack.len() == MAX_STACK_ELEMENTS {
            return Ok(Coverage::NotCovered);
        }
        let [redeem_stack @ .., redeem_script] = stack.as_slice() else {
            return Ok(Coverage::NotCovered);
        };
        if hash160(redeem_script) != *script_hash {
            return Err(ScriptError::EvalFalse);
        }
        match classify_script(redeem_script) {
            ScriptForm::WitnessKeyHash(program)
                if self.is_nested_witness_spend(redeem_script, program)? =>
            {
                self.verify_witness_key_hash(program)
            }
            ScriptForm::WitnessScriptHash(program)
                if self.is_nested_witness_spend(redeem_script, program)? =>
            {
                self.verify_witness_script_hash(program)
            }
            ScriptForm::Multisig(multisig) if self.input.witness.is_empty() => {
                self.verify_multisig(&multisig, redeem_stack, legacy_code(redeem_script))
            }
            ScriptForm::PublicKey(_)
            | ScriptForm::PublicKeyHash(_)
            | ScriptForm::ScriptHash(_)
            | ScriptForm::WitnessKeyHash(_)
            | ScriptForm::WitnessScriptHash(_)
            | ScriptForm::Taproot(_)
            | ScriptForm::PayToAnchor
            | ScriptForm::Multisig(_)
            | ScriptForm::Other => Ok(Coverage::NotCovered),
        }
    }

    /// The spend of a witness program inside P2SH: its block enforces WITNESS, and its scriptSig
    /// is exactly the push of the program (BIP141). Any other is the interpreter's.
    ///
    /// # Errors
    ///
    /// [`ScriptError::EvalFalse`] when the redeem script leaves false on the stack: here the
    /// program can be anything, its hash is all the output holds.
    fn is_nested_witness_spend(
        &self,
        redeem_script: &[u8],
        program: &[u8],
    ) -> Result<bool, ScriptError> {
        if !cast_to_bool(program) {
            return Err(ScriptError::EvalFalse);
        }
        let is_canonical = self.input.script_sig == push_encoding(redeem_script);
        Ok(is_canonical && self.has_flag(VerificationFlag::Witness))
    }

    /// One `OP_CHECKSIG` that ends the script: a signature that does not verify leaves false.
    fn require_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: ScriptCode<'_>,
    ) -> Outcome {
        let signed_script = script_without(script_code, &[signature]);
        if !self.is_valid_signature(signature, public_key, &signed_script, script_code.version)? {
            return Err(ScriptError::EvalFalse);
        }
        Ok(Coverage::Verified(Template::EcdsaSingleKey))
    }

    /// One signature check: an error for a signature whose encoding a rule refuses, `false` for
    /// one that does not verify.
    fn is_valid_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        signed_script: &[u8],
        version: SignatureVersion,
    ) -> Result<bool, ScriptError> {
        check_signature_encoding(signature, self.flags)?;
        Ok(self
            .checker
            .is_valid_ecdsa_signature(signature, public_key, signed_script, version))
    }

    /// `OP_CHECKMULTISIG` over a stack of exactly the dummy and `m` signatures; any other stack
    /// is the interpreter's.
    ///
    /// Signatures and keys are both taken from the last one written. A key that fails is
    /// dropped, and the check stops as soon as fewer keys than signatures are left.
    fn verify_multisig(
        &self,
        multisig: &MultisigScript<'_>,
        stack: &[&[u8]],
        script_code: ScriptCode<'_>,
    ) -> Outcome {
        let [dummy, signatures @ ..] = stack else {
            return Ok(Coverage::NotCovered);
        };
        if signatures.len() != multisig.required_signatures {
            return Ok(Coverage::NotCovered);
        }
        let signed_script = script_without(script_code, signatures);
        let mut signatures_left = signatures;
        let mut keys_left = multisig.public_keys.as_slice();
        while let Some((signature, other_signatures)) = signatures_left.split_last() {
            let Some((public_key, other_keys)) = keys_left.split_last() else {
                break;
            };
            let version = script_code.version;
            if self.is_valid_signature(signature, public_key, &signed_script, version)? {
                signatures_left = other_signatures;
            }
            keys_left = other_keys;
            if signatures_left.len() > keys_left.len() {
                break;
            }
        }
        if self.has_flag(VerificationFlag::NullDummy) && !dummy.is_empty() {
            return Err(ScriptError::SignatureNullDummy);
        }
        if !signatures_left.is_empty() {
            return Err(ScriptError::EvalFalse);
        }
        Ok(Coverage::Verified(Template::EcdsaMultisig))
    }
}

/// `bytes` signed as a legacy script.
fn legacy_code(bytes: &[u8]) -> ScriptCode<'_> {
    ScriptCode {
        bytes,
        version: SignatureVersion::Legacy,
    }
}

/// The elements a script pushes, `None` when it holds anything but pushes of data within the
/// element size limit.
fn pushed_elements(script: &[u8]) -> Option<Vec<&[u8]>> {
    let mut elements = Vec::new();
    for instruction in Instructions::new(script) {
        let instruction = instruction.ok()?;
        if !instruction.is_data_push() || instruction.push_data.len() > MAX_ELEMENT_BYTES {
            return None;
        }
        elements.push(instruction.push_data);
    }
    Some(elements)
}

/// The script the signatures sign: in a legacy script, each of them is taken out first.
fn script_without(script_code: ScriptCode<'_>, signatures: &[&[u8]]) -> Vec<u8> {
    let mut signed_script = script_code.bytes.to_vec();
    if script_code.version == SignatureVersion::Legacy {
        for signature in signatures {
            if let Some(kept) = find_and_delete(&signed_script, signature) {
                signed_script = kept;
            }
        }
    }
    signed_script
}

/// `OP_DUP OP_HASH160 <key hash> OP_EQUALVERIFY`.
fn require_key_hash(public_key: &[u8], key_hash: &[u8; HASH160_BYTES]) -> Result<(), ScriptError> {
    if hash160(public_key) != *key_hash {
        return Err(ScriptError::EqualVerify);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{OP_CHECKSIG, OP_DUP, OP_PUSHDATA2};

    #[test]
    fn passing_a_script_of_pushes_gives_its_elements() {
        let script = [0x02, 0xaa, 0xbb, 0x00, 0x01, 0xcc];
        let elements = pushed_elements(&script).unwrap();
        assert_eq!(elements, [&[0xaa, 0xbb][..], &[], &[0xcc]]);
    }

    #[test]
    fn breaking_anything_but_a_bounded_push_is_left_to_the_interpreter() {
        let mut too_long = vec![OP_PUSHDATA2];
        too_long.extend_from_slice(&521_u16.to_le_bytes());
        too_long.resize(too_long.len() + 521, 0x01);
        for script in [&[OP_DUP][..], &[0x51], &[0x05, 0xaa], &too_long] {
            assert_eq!(pushed_elements(script), None);
        }
    }

    #[test]
    fn neutral_a_witness_script_is_signed_whole() {
        let signature = [0x30, 0x01];
        let mut script = push_encoding(&signature);
        script.push(OP_CHECKSIG);
        let code = |version| ScriptCode {
            bytes: &script,
            version,
        };
        let witness = script_without(code(SignatureVersion::WitnessV0), &[&signature]);
        assert_eq!(witness, script);
        let legacy = script_without(code(SignatureVersion::Legacy), &[&signature]);
        assert_eq!(legacy, [OP_CHECKSIG]);
    }

    /// The longest element the stack takes is pushed; one byte more is not of this form.
    #[test]
    fn breaking_an_element_past_the_limit_is_not_pushed() {
        let pushing = |length: usize| {
            let [low, high] = u16::try_from(length).unwrap().to_le_bytes();
            [&[OP_PUSHDATA2, low, high][..], &vec![0x07; length]].concat()
        };

        let longest = pushing(MAX_ELEMENT_BYTES);
        assert_eq!(
            pushed_elements(&longest),
            Some(vec![&[0x07; MAX_ELEMENT_BYTES][..]])
        );
        assert_eq!(pushed_elements(&pushing(MAX_ELEMENT_BYTES + 1)), None);
    }
}
