// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scripts of one input, in the order they run: the scriptSig, then the output script on the
//! same stack, never the two as one script (CVE-2010-5141); then a bare witness program; then P2SH
//! and the witness program it may hold; then the last rules, on what is left.

use bitcoin2050_primitives::{ByteCounter, Sha256};

use crate::checker::{SignatureChecker, TaprootSpendData};
use crate::error::ScriptError;
use crate::flags::{VerificationFlag, VerificationFlags};
use crate::interpreter::{
    EvaluationContext, OpSuccessScan, ScriptVersion, TapscriptLeafContext, ValidationBudget,
    eval_script, find_op_success,
};
use crate::limits::{MAX_ELEMENT_BYTES, MAX_STACK_ELEMENTS};
use crate::number::cast_to_bool;
use crate::reader::{
    WitnessProgram, is_push_only, pay_to_script_hash, push_encoding, witness_program,
};
use crate::sighash::{annex_hash, write_length, write_script};
use crate::signature::{SignatureVerifier, X_ONLY_PUBLIC_KEY_BYTES};
use crate::stack::Stack;
use crate::standard_scripts::{TAPROOT_WITNESS_VERSION, is_pay_to_anchor, pay_to_key_hash_script};
use crate::taproot::{ControlBlock, TAPSCRIPT_LEAF_VERSION, annex_of, verify_commitment};

/// Where a witness program sits: it is the output script, or the redeem script of P2SH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nesting {
    Bare,
    InP2sh,
}

/// The program sizes BIP141 gives a meaning to in version 0.
const KEY_HASH_PROGRAM_BYTES: usize = 20;
const SCRIPT_HASH_PROGRAM_BYTES: usize = 32;

/// The scripts of one input: its scriptSig and witness, and the output script it spends.
#[derive(Debug, Clone, Copy)]
pub struct InputScripts<'scripts> {
    /// The input's scriptSig.
    pub script_sig: &'scripts [u8],
    /// The script of the output it spends.
    pub script_pubkey: &'scripts [u8],
    /// The input's witness stack.
    pub witness: &'scripts [Vec<u8>],
}

/// Runs the scripts of an input under `flags`, with the transaction behind `checker`.
///
/// The output script runs on the stack its scriptSig left; then come the redeem script of P2SH,
/// the witness program, taproot and its leaves.
///
/// # Errors
///
/// The first [`ScriptError`] met: the input is invalid.
pub fn verify_script<Checker: SignatureChecker>(
    verifier: &SignatureVerifier,
    scripts: &InputScripts<'_>,
    flags: VerificationFlags,
    checker: &Checker,
) -> Result<(), ScriptError> {
    let spend = Spend {
        verifier,
        script_sig: scripts.script_sig,
        witness: scripts.witness,
        flags,
        checker,
    };
    spend.verify(scripts.script_pubkey)
}

/// The parts of an input that pass from one step to the next.
struct Spend<'spend, Checker: SignatureChecker> {
    verifier: &'spend SignatureVerifier,
    script_sig: &'spend [u8],
    witness: &'spend [Vec<u8>],
    flags: VerificationFlags,
    checker: &'spend Checker,
}

impl<Checker: SignatureChecker> Spend<'_, Checker> {
    /// The scriptSig, the output script on the same stack, a bare witness program, P2SH and its
    /// nested program, then the final rules.
    fn verify(&self, script_pubkey: &[u8]) -> Result<(), ScriptError> {
        if self.flags.contains(VerificationFlag::SignaturePushOnly)
            && !is_push_only(self.script_sig)
        {
            return Err(ScriptError::SignaturePushOnly);
        }
        let legacy_context = self.context(ScriptVersion::Legacy);
        let mut stack = Stack::default();
        eval_script(&mut stack, self.script_sig, &legacy_context)?;
        // Only a P2SH output reads the scriptSig's stack again: kept for it alone.
        let runs_redeem_script = self.flags.contains(VerificationFlag::P2sh)
            && pay_to_script_hash(script_pubkey).is_some();
        let stack_after_script_sig = if runs_redeem_script {
            Some(stack.clone())
        } else {
            None
        };
        eval_script(&mut stack, script_pubkey, &legacy_context)?;
        require_true_top(&stack)?;
        let bare_program = self.bare_witness_program(script_pubkey);
        let mut has_witness_program = bare_program.is_some();
        if let Some(program) = bare_program {
            self.verify_witness_program(program, Nesting::Bare)?;
            stack.truncate(1);
        }
        if let Some(saved_stack) = stack_after_script_sig {
            stack = saved_stack;
            has_witness_program |= self.verify_pay_to_script_hash(&mut stack)?;
        }
        self.check_final_rules(&stack, has_witness_program)
    }

    fn context(&self, version: ScriptVersion) -> EvaluationContext<'_, Checker> {
        EvaluationContext {
            flags: self.flags,
            checker: self.checker,
            version,
        }
    }

    /// The output script's witness program, if the WITNESS flag looks for one.
    fn bare_witness_program<'script>(
        &self,
        script_pubkey: &'script [u8],
    ) -> Option<WitnessProgram<'script>> {
        if !self.flags.contains(VerificationFlag::Witness) {
            return None;
        }
        witness_program(script_pubkey)
    }

    /// BIP16: the scriptSig is push-only; its last push, the redeem script, runs on the
    /// rest of its stack; a redeem script that is a witness program is then verified.
    /// Returns whether it was one.
    fn verify_pay_to_script_hash(&self, stack: &mut Stack) -> Result<bool, ScriptError> {
        if !is_push_only(self.script_sig) {
            return Err(ScriptError::SignaturePushOnly);
        }
        // Not empty: the output script hashed its top, and an empty stack failed there.
        let redeem_script = stack.pop()?;
        eval_script(stack, &redeem_script, &self.context(ScriptVersion::Legacy))?;
        require_true_top(stack)?;
        if !self.flags.contains(VerificationFlag::Witness) {
            return Ok(false);
        }
        let Some(program) = witness_program(&redeem_script) else {
            return Ok(false);
        };
        // The scriptSig must be exactly the push of the redeem script (BIP141).
        if self.script_sig != push_encoding(&redeem_script) {
            return Err(ScriptError::WitnessMalleatedP2sh);
        }
        self.verify_witness_program(program, Nesting::InP2sh)?;
        stack.truncate(1);
        Ok(true)
    }

    /// Verifies a witness program with the witness of the input. When the program is the output
    /// script itself, the scriptSig must be empty.
    fn verify_witness_program(
        &self,
        program: WitnessProgram<'_>,
        nesting: Nesting,
    ) -> Result<(), ScriptError> {
        if nesting == Nesting::Bare && !self.script_sig.is_empty() {
            return Err(ScriptError::WitnessMalleated);
        }
        if program.version == 0 {
            return self.verify_version_0_program(program.program);
        }
        if nesting == Nesting::Bare
            && let Some(output_key) = taproot_output_key(program)
        {
            return self.verify_taproot_program(output_key);
        }
        if nesting == Nesting::Bare && is_pay_to_anchor(program) {
            return Ok(());
        }
        if self
            .flags
            .contains(VerificationFlag::DiscourageUpgradableWitnessProgram)
        {
            return Err(ScriptError::DiscourageUpgradableWitnessProgram);
        }
        // Anyone can spend a version no soft fork defined yet.
        Ok(())
    }

    /// BIP341: the annex is set apart and hashed once; then one element is the key path, more a
    /// script path. Without the TAPROOT flag, anyone can spend the output.
    fn verify_taproot_program(
        &self,
        output_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
    ) -> Result<(), ScriptError> {
        if !self.flags.contains(VerificationFlag::Taproot) {
            return Ok(());
        }
        let annex = annex_of(self.witness);
        let annex_hash = annex.map(annex_hash);
        let stack_length = self
            .witness
            .len()
            .saturating_sub(usize::from(annex.is_some()));
        let stack = self.witness.get(..stack_length).unwrap_or_default();
        match stack {
            [signature] => {
                let key_path = TaprootSpendData {
                    annex_hash,
                    leaf: None,
                };
                self.checker
                    .check_schnorr_signature(signature, output_key, &key_path)
            }
            [arguments @ .., script, control_block] => {
                let path = ScriptPath {
                    output_key,
                    arguments,
                    script,
                    control_block,
                    annex_hash,
                };
                self.verify_script_path(&path)
            }
            // The witness is empty: an annex needs a second element, so none was set apart.
            [] => Err(ScriptError::WitnessProgramWitnessEmpty),
        }
    }

    /// BIP341's script path: the control block's size, the commitment of the leaf to the
    /// output key, then the leaf, tapscript (version `0xc0`) or a version to come.
    fn verify_script_path(&self, path: &ScriptPath<'_>) -> Result<(), ScriptError> {
        let control_block = ControlBlock::parse(path.control_block)?;
        let tapleaf_hash =
            verify_commitment(self.verifier, &control_block, path.output_key, path.script)?;
        if control_block.leaf_version != TAPSCRIPT_LEAF_VERSION {
            return self.verify_leaf_version_to_come();
        }
        let leaf_context = TapscriptLeafContext {
            tapleaf_hash,
            annex_hash: path.annex_hash,
            budget: ValidationBudget::for_witness(serialized_witness_bytes(self.witness)),
        };
        self.execute_tapscript(path.arguments, path.script, leaf_context)
    }

    /// Anyone can spend a leaf version no soft fork defined yet, but the policy flag refuses it.
    fn verify_leaf_version_to_come(&self) -> Result<(), ScriptError> {
        if self
            .flags
            .contains(VerificationFlag::DiscourageUpgradableTaprootVersion)
        {
            return Err(ScriptError::DiscourageUpgradableTaprootVersion);
        }
        Ok(())
    }

    /// Runs a tapscript: an `OP_SUCCESSx` decides before anything else, then the initial stack
    /// holds at most 1,000 elements, then come the steps every witness script shares.
    fn execute_tapscript(
        &self,
        arguments: &[Vec<u8>],
        script: &[u8],
        leaf: TapscriptLeafContext,
    ) -> Result<(), ScriptError> {
        match find_op_success(script) {
            OpSuccessScan::Found => {
                if self.flags.contains(VerificationFlag::DiscourageOpSuccess) {
                    return Err(ScriptError::DiscourageOpSuccess);
                }
                return Ok(());
            }
            OpSuccessScan::Unreadable => return Err(ScriptError::BadOpcode),
            OpSuccessScan::NotFound => {}
        }
        if arguments.len() > MAX_STACK_ELEMENTS {
            return Err(ScriptError::StackSize);
        }
        self.execute_witness_script(arguments, script, ScriptVersion::Tapscript(leaf))
    }

    /// BIP141 version 0: P2WSH (32 bytes) or P2WPKH (20 bytes).
    fn verify_version_0_program(&self, program: &[u8]) -> Result<(), ScriptError> {
        match program.len() {
            SCRIPT_HASH_PROGRAM_BYTES => self.verify_witness_script_hash(program),
            KEY_HASH_PROGRAM_BYTES => self.verify_witness_key_hash(program),
            _ => Err(ScriptError::WitnessProgramWrongLength),
        }
    }

    fn verify_witness_script_hash(&self, program: &[u8]) -> Result<(), ScriptError> {
        let Some((witness_script, arguments)) = self.witness.split_last() else {
            return Err(ScriptError::WitnessProgramWitnessEmpty);
        };
        if Sha256::digest(witness_script) != program {
            return Err(ScriptError::WitnessProgramMismatch);
        }
        self.execute_witness_script(arguments, witness_script, ScriptVersion::WitnessV0)
    }

    fn verify_witness_key_hash(&self, program: &[u8]) -> Result<(), ScriptError> {
        if self.witness.len() != 2 {
            return Err(ScriptError::WitnessProgramMismatch);
        }
        let witness_script = pay_to_key_hash_script(program);
        self.execute_witness_script(self.witness, &witness_script, ScriptVersion::WitnessV0)
    }

    /// Runs a witness script: elements of at most 520 bytes, then the script, which must leave
    /// exactly one element, true.
    fn execute_witness_script(
        &self,
        arguments: &[Vec<u8>],
        witness_script: &[u8],
        version: ScriptVersion,
    ) -> Result<(), ScriptError> {
        for element in arguments {
            if element.len() > MAX_ELEMENT_BYTES {
                return Err(ScriptError::PushSize);
            }
        }
        let mut stack = Stack::from_elements(arguments.to_vec());
        eval_script(&mut stack, witness_script, &self.context(version))?;
        if stack.len() != 1 {
            return Err(ScriptError::CleanStack);
        }
        require_true_top(&stack)
    }

    /// CLEANSTACK, then a witness where no witness program was found.
    fn check_final_rules(
        &self,
        stack: &Stack,
        has_witness_program: bool,
    ) -> Result<(), ScriptError> {
        if self.flags.contains(VerificationFlag::CleanStack) && stack.len() != 1 {
            return Err(ScriptError::CleanStack);
        }
        let has_witness = !self.witness.is_empty();
        if self.flags.contains(VerificationFlag::Witness) && !has_witness_program && has_witness {
            return Err(ScriptError::WitnessUnexpected);
        }
        Ok(())
    }
}

/// The parts of a script path spend (BIP341).
struct ScriptPath<'witness> {
    output_key: &'witness [u8; X_ONLY_PUBLIC_KEY_BYTES],
    arguments: &'witness [Vec<u8>],
    script: &'witness [u8],
    control_block: &'witness [u8],
    annex_hash: Option<[u8; 32]>,
}

/// The output key of a taproot program: version 1, 32 bytes.
fn taproot_output_key(program: WitnessProgram<'_>) -> Option<&[u8; X_ONLY_PUBLIC_KEY_BYTES]> {
    if program.version != TAPROOT_WITNESS_VERSION {
        return None;
    }
    program.program.try_into().ok()
}

/// The bytes a witness takes in the block: the count of its elements, then each element behind
/// its length.
fn serialized_witness_bytes(witness: &[Vec<u8>]) -> usize {
    let mut counter = ByteCounter::default();
    write_length(&mut counter, witness.len());
    for element in witness {
        write_script(&mut counter, element);
    }
    counter.counted_bytes()
}

/// Fails with `EVAL_FALSE` unless the stack's top is true.
fn require_true_top(stack: &Stack) -> Result<(), ScriptError> {
    let is_true = stack.elements().last().is_some_and(|top| cast_to_bool(top));
    if !is_true {
        return Err(ScriptError::EvalFalse);
    }
    Ok(())
}
