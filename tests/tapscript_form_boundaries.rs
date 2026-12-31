// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The bounds of the direct way through a taproot script path:
//!
//! - the stack below the script holds 1,000 elements at most: 1,001 are refused at once, and 1,000
//!   are left to the interpreter, which decides by the script;
//! - a stack that does not hold one element per signature, or holds one beyond 520 bytes, is left
//!   to the interpreter too;
//! - the work reported is that of the signatures: one hash and one verification each.

#[path = "support/form_signing.rs"]
mod form_signing;
#[path = "support/form_spends.rs"]
mod form_spends;
#[path = "support/generator.rs"]
mod generator;
#[path = "support/random_transactions.rs"]
mod random_transactions;

use bitcoin2050_script::{
    Coverage, ScriptError, Template, TransactionDigests, sighash::TaprootExtension,
};
use form_spends::{Spend, refused};
use generator::SeededGenerator;

/// The most elements on the stack, and the most bytes in one of them.
const MAX_STACK_ELEMENTS: usize = 1_000;
const MAX_ELEMENT_BYTES: usize = 520;
const SEED: u64 = 0x0741;

/// A signed spend of the only leaf `<key> OP_CHECKSIG`.
fn single_key_leaf_spend() -> Spend {
    let mut generator = SeededGenerator::new(SEED);
    form_spends::taproot_script_path(&mut generator, &[])
}

/// The spend with its arguments (the witness below the script and the control block)
/// replaced by `arguments`.
fn with_arguments(mut spend: Spend, arguments: Vec<Vec<u8>>) -> Spend {
    spend.transaction.inputs[0].witness.edit(|witness| {
        let script_and_control_block = witness.split_off(witness.len() - 2);
        *witness = arguments;
        witness.extend(script_and_control_block);
    });
    spend
}

#[test]
fn passing_a_verified_key_path_reports_one_hash_and_one_verification() {
    let mut generator = SeededGenerator::new(SEED);
    let spend = form_spends::taproot_key_path(&mut generator);
    let verdict = spend.verdict().unwrap();
    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::SchnorrKeyPath)
    );
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    let signature_hash = digests
        .taproot(0, 0x00, &TaprootExtension::default())
        .unwrap();
    assert_eq!(verdict.work.signature_hashes, 1);
    assert_eq!(
        verdict.work.signature_hash_compressions,
        signature_hash.compressions
    );
    assert_eq!(verdict.work.schnorr_verifications, 1);
}

#[test]
fn breaking_a_script_path_of_1001_arguments_fails_with_stack_size() {
    let arguments = vec![Vec::new(); MAX_STACK_ELEMENTS + 1];
    let spend = with_arguments(single_key_leaf_spend(), arguments);
    assert_eq!(spend.verdict(), refused(ScriptError::StackSize));
}

#[test]
fn neutral_a_script_path_of_1000_arguments_is_left_to_the_interpreter() {
    // 1,000 elements are let in, then the key the leaf pushes makes 1,001: the interpreter finds
    // that, by running the script.
    let arguments = vec![Vec::new(); MAX_STACK_ELEMENTS];
    let spend = with_arguments(single_key_leaf_spend(), arguments);
    assert_eq!(spend.verdict().unwrap().coverage, Coverage::NotCovered);
}

#[test]
fn inverse_either_side_of_the_condition_leaves_the_stack_to_the_interpreter() {
    let signed = single_key_leaf_spend();
    let signature = signed.transaction.inputs[0].witness.to_items()[0].clone();
    // One element per signature, but beyond the size limit: refused, by the interpreter.
    let oversized = with_arguments(signed.clone(), vec![vec![0x01; MAX_ELEMENT_BYTES + 1]]);
    assert_eq!(oversized.verdict().unwrap().coverage, Coverage::NotCovered);
    // Every element within the limit, but one more than the signatures.
    let one_too_many = with_arguments(signed.clone(), vec![Vec::new(), signature]);
    assert_eq!(
        one_too_many.verdict().unwrap().coverage,
        Coverage::NotCovered
    );
    // One element per signature, each within the limit: verified.
    let verdict = signed.verdict().unwrap();
    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::TapscriptSingleKey)
    );
}

#[test]
fn derived_a_verified_script_path_reports_one_hash_and_one_verification() {
    let verdict = single_key_leaf_spend().verdict().unwrap();
    assert_eq!(verdict.work.signature_hashes, 1);
    assert_eq!(verdict.work.schnorr_verifications, 1);
    assert_eq!(verdict.work.ecdsa_verifications, 0);
}
