// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The limits, each with its exact error: elements of 520 bytes, 201 counted operations, scripts of
//! 10,000 bytes, 1,000 elements on the stack and the alternate stack together.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/signing.rs"]
mod signing;
#[path = "support/spends.rs"]
mod spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::ScriptError;
use script_text::pushed;
use spends::{P2sh, VALID, Witness, fails_with, joined, ones, p2wsh_output, run, script};

const MAX_ELEMENT_BYTES: usize = 520;
const MAX_COUNTED_OPERATIONS: usize = 201;
const MAX_SCRIPT_BYTES: usize = 10_000;
const MAX_STACK_ELEMENTS: usize = 1_000;
const OP_NOP: u8 = 0x61;
const OP_PUSHDATA2: u8 = 0x4d;

fn nops(count: usize) -> Vec<u8> {
    vec![OP_NOP; count]
}

/// `0 IF <filler> ENDIF 1`, exactly `total_bytes` long: the filler is never executed,
/// so only the size of the script is at stake.
fn unexecuted_script_of(total_bytes: usize) -> Vec<u8> {
    let mut filler_bytes = total_bytes - 4;
    let mut filler = Vec::new();
    let full_push_bytes = 3 + MAX_ELEMENT_BYTES;
    while filler_bytes > full_push_bytes {
        filler.push(OP_PUSHDATA2);
        filler.extend(u16::try_from(MAX_ELEMENT_BYTES).unwrap().to_le_bytes());
        filler.extend([0x42; MAX_ELEMENT_BYTES]);
        filler_bytes -= full_push_bytes;
    }
    filler.extend(pushed(&vec![0x42; filler_bytes - 1]));
    joined(&[&script("0 IF"), &filler, &script("ENDIF 1")])
}

#[test]
fn passing_a_push_of_520_bytes_is_allowed() {
    let script_pubkey = joined(&[&pushed(&[0x42; MAX_ELEMENT_BYTES]), &script("DROP 1")]);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn breaking_a_push_of_521_bytes_fails_with_push_size() {
    let script_pubkey = joined(&[&pushed(&[0x42; MAX_ELEMENT_BYTES + 1]), &script("DROP 1")]);
    assert_eq!(
        run(&[], &script_pubkey, &[], &[]),
        fails_with(ScriptError::PushSize)
    );
}

#[test]
fn breaking_a_push_of_521_bytes_fails_even_in_an_unexecuted_branch() {
    let oversized = pushed(&[0x42; MAX_ELEMENT_BYTES + 1]);
    let script_pubkey = joined(&[&script("0 IF"), &oversized, &script("ENDIF 1")]);
    assert_eq!(
        run(&[], &script_pubkey, &[], &[]),
        fails_with(ScriptError::PushSize)
    );
}

#[test]
fn breaking_a_witness_element_of_521_bytes_fails_with_push_size() {
    let witness_script = script("DROP 1");
    let witness = vec![vec![0x42; MAX_ELEMENT_BYTES + 1], witness_script.clone()];
    let result = run(
        &[],
        &p2wsh_output(&witness_script),
        &witness,
        &[P2sh, Witness],
    );
    assert_eq!(result, fails_with(ScriptError::PushSize));
}

#[test]
fn passing_201_counted_operations_are_allowed() {
    let script_pubkey = joined(&[&nops(MAX_COUNTED_OPERATIONS), &script("1")]);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn breaking_202_counted_operations_fail_with_op_count() {
    let script_pubkey = joined(&[&nops(MAX_COUNTED_OPERATIONS + 1), &script("1")]);
    assert_eq!(
        run(&[], &script_pubkey, &[], &[]),
        fails_with(ScriptError::OpCount)
    );
}

#[test]
fn neutral_pushes_and_small_numbers_are_not_counted() {
    let script_pubkey = joined(&[&ones(500), &nops(MAX_COUNTED_OPERATIONS)]);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn neutral_op_16_is_the_last_opcode_not_counted() {
    let mut script_pubkey = nops(MAX_COUNTED_OPERATIONS);
    script_pubkey.extend(script("16 16 EQUAL"));
    let result = run(&[], &script_pubkey, &[], &[]);
    assert_eq!(
        result,
        fails_with(ScriptError::OpCount),
        "EQUAL is the 202nd"
    );
    let mut only_numbers = nops(MAX_COUNTED_OPERATIONS);
    only_numbers.extend(script("16 16"));
    assert_eq!(run(&[], &only_numbers, &[], &[]), VALID);
}

#[test]
fn breaking_unexecuted_operations_are_counted_too() {
    let unexecuted = joined(&[
        &script("0 IF"),
        &nops(MAX_COUNTED_OPERATIONS),
        &script("ENDIF 1"),
    ]);
    assert_eq!(
        run(&[], &unexecuted, &[], &[]),
        fails_with(ScriptError::OpCount)
    );
}

/// `0 0 <20 keys> 20 CHECKMULTISIG` after `nop_count` NOPs: a multisig's keys count as
/// operations.
fn multisig_after_nops(nop_count: usize) -> Vec<u8> {
    let mut script_pubkey = nops(nop_count);
    script_pubkey.extend(script("0 0"));
    for _ in 0..20 {
        script_pubkey.extend(pushed(&[0x02; 33]));
    }
    script_pubkey.extend(script("20 CHECKMULTISIG"));
    script_pubkey
}

#[test]
fn passing_a_multisig_whose_keys_reach_exactly_201_operations_is_allowed() {
    assert_eq!(run(&[], &multisig_after_nops(180), &[], &[]), VALID);
}

#[test]
fn breaking_a_multisig_whose_keys_pass_201_operations_fails_with_op_count() {
    let result = run(&[], &multisig_after_nops(181), &[], &[]);
    assert_eq!(result, fails_with(ScriptError::OpCount));
}

#[test]
fn passing_a_script_of_10000_bytes_is_allowed() {
    let script_pubkey = unexecuted_script_of(MAX_SCRIPT_BYTES);
    assert_eq!(script_pubkey.len(), MAX_SCRIPT_BYTES);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn breaking_a_script_of_10001_bytes_fails_with_script_size() {
    let script_pubkey = unexecuted_script_of(MAX_SCRIPT_BYTES + 1);
    assert_eq!(script_pubkey.len(), MAX_SCRIPT_BYTES + 1);
    assert_eq!(
        run(&[], &script_pubkey, &[], &[]),
        fails_with(ScriptError::ScriptSize)
    );
}

#[test]
fn breaking_a_witness_script_of_10001_bytes_fails_with_script_size() {
    let witness_script = unexecuted_script_of(MAX_SCRIPT_BYTES + 1);
    let witness = vec![witness_script.clone()];
    let result = run(
        &[],
        &p2wsh_output(&witness_script),
        &witness,
        &[P2sh, Witness],
    );
    assert_eq!(result, fails_with(ScriptError::ScriptSize));
}

#[test]
fn passing_1000_stack_elements_are_allowed() {
    assert_eq!(run(&[], &ones(MAX_STACK_ELEMENTS), &[], &[]), VALID);
}

#[test]
fn breaking_1001_stack_elements_fail_with_stack_size() {
    let result = run(&[], &ones(MAX_STACK_ELEMENTS + 1), &[], &[]);
    assert_eq!(result, fails_with(ScriptError::StackSize));
}

#[test]
fn breaking_the_alternate_stack_counts_towards_the_stack_limit() {
    let mut script_pubkey = ones(MAX_STACK_ELEMENTS - 1);
    script_pubkey.extend(script("TOALTSTACK 1 1"));
    let result = run(&[], &script_pubkey, &[], &[]);
    assert_eq!(result, fails_with(ScriptError::StackSize));
}

#[test]
fn inverse_moving_to_and_from_the_alternate_stack_keeps_the_total() {
    let mut script_pubkey = ones(MAX_STACK_ELEMENTS);
    script_pubkey.extend(script("TOALTSTACK FROMALTSTACK"));
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn neutral_an_oversized_witness_stack_with_an_empty_script_gives_cleanstack_not_stack_size() {
    let empty_script = Vec::new();
    let mut witness = vec![Vec::new(); MAX_STACK_ELEMENTS + 1];
    witness.push(empty_script.clone());
    let result = run(
        &[],
        &p2wsh_output(&empty_script),
        &witness,
        &[P2sh, Witness],
    );
    assert_eq!(result, fails_with(ScriptError::CleanStack));
}

#[test]
fn breaking_an_oversized_witness_stack_fails_with_stack_size_after_one_operation() {
    let nop_script = script("NOP");
    let mut witness = vec![Vec::new(); MAX_STACK_ELEMENTS + 1];
    witness.push(nop_script.clone());
    let result = run(&[], &p2wsh_output(&nop_script), &witness, &[P2sh, Witness]);
    assert_eq!(result, fails_with(ScriptError::StackSize));
}

#[test]
fn derived_a_script_at_every_limit_at_once_is_valid() {
    let mut at_limits = pushed(&[0x42; MAX_ELEMENT_BYTES]);
    at_limits.extend(script("DROP"));
    at_limits.extend(nops(MAX_COUNTED_OPERATIONS - 1));
    at_limits.extend(ones(MAX_STACK_ELEMENTS));
    assert_eq!(run(&[], &at_limits, &[], &[]), VALID);
}
