// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `OP_CHECKLOCKTIMEVERIFY` (BIP65) and `OP_CHECKSEQUENCEVERIFY` (BIP112), each refusal with its
//! exact error.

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

use bitcoin2050_script::{InputError, ScriptError};
use spends::{
    CheckLockTimeVerify, CheckSequenceVerify, DiscourageUpgradableNops, VALID, fails_with, flags,
    script,
};
use transactions::credit_and_spend;

/// `LOCKTIME_THRESHOLD`: below, a lock time is a height; from it on, a time.
const LOCK_TIME_THRESHOLD: u32 = 500_000_000;
/// BIP68's bits: disable, type (time when set), and the 16-bit value.
const SEQUENCE_DISABLE_BIT: u32 = 1 << 31;
const SEQUENCE_TYPE_BIT: u32 = 1 << 22;
const NON_FINAL_SEQUENCE: u32 = 0xffff_fffe;

/// Runs `script_pubkey_text` in a spend with the given lock time, input sequence and
/// version.
fn run_with(
    script_pubkey_text: &str,
    lock_time: u32,
    sequence: u32,
    version: i32,
    list: &[bitcoin2050_script::VerificationFlag],
) -> Result<(), InputError> {
    let mut pair = credit_and_spend(&script(script_pubkey_text), 0, &[], &[]);
    pair.spend.lock_time = lock_time;
    pair.spend.inputs[0].sequence = sequence;
    pair.spend.version = version;
    pair.verify(flags(list))
}

fn run_cltv(script_pubkey_text: &str, lock_time: u32, sequence: u32) -> Result<(), InputError> {
    run_with(
        script_pubkey_text,
        lock_time,
        sequence,
        1,
        &[CheckLockTimeVerify],
    )
}

fn run_csv(script_pubkey_text: &str, sequence: u32, version: i32) -> Result<(), InputError> {
    run_with(
        script_pubkey_text,
        0,
        sequence,
        version,
        &[CheckSequenceVerify],
    )
}

#[test]
fn passing_a_lock_time_at_most_the_transactions_passes() {
    assert_eq!(
        run_cltv("100 CHECKLOCKTIMEVERIFY", 100, NON_FINAL_SEQUENCE),
        VALID
    );
}

#[test]
fn breaking_a_lock_time_above_the_transactions_fails_with_unsatisfied_locktime() {
    let result = run_cltv("101 CHECKLOCKTIMEVERIFY", 100, NON_FINAL_SEQUENCE);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn breaking_a_negative_lock_time_fails_with_negative_locktime() {
    let result = run_cltv("-1 CHECKLOCKTIMEVERIFY", 100, NON_FINAL_SEQUENCE);
    assert_eq!(result, fails_with(ScriptError::NegativeLockTime));
}

#[test]
fn breaking_a_final_input_cannot_satisfy_a_lock_time() {
    let result = run_cltv("100 CHECKLOCKTIMEVERIFY", 100, 0xffff_ffff);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn breaking_a_height_cannot_satisfy_a_time_lock_and_back() {
    let time_lock = LOCK_TIME_THRESHOLD + 1;
    let height_against_time = run_cltv("100 CHECKLOCKTIMEVERIFY", time_lock, NON_FINAL_SEQUENCE);
    assert_eq!(
        height_against_time,
        fails_with(ScriptError::UnsatisfiedLockTime)
    );
    let time_operand = format!("{LOCK_TIME_THRESHOLD} CHECKLOCKTIMEVERIFY");
    let time_against_height = run_cltv(&time_operand, 100, NON_FINAL_SEQUENCE);
    assert_eq!(
        time_against_height,
        fails_with(ScriptError::UnsatisfiedLockTime)
    );
}

#[test]
fn breaking_cltv_on_an_empty_stack_fails_with_invalid_stack_operation() {
    let result = run_cltv("CHECKLOCKTIMEVERIFY", 100, NON_FINAL_SEQUENCE);
    assert_eq!(result, fails_with(ScriptError::InvalidStackOperation));
}

#[test]
fn passing_a_lock_time_operand_of_five_bytes_is_read() {
    let result = run_cltv(
        "0x05 0xffffffff00 CHECKLOCKTIMEVERIFY",
        u32::MAX,
        NON_FINAL_SEQUENCE,
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_lock_time_operand_of_six_bytes_fails_with_scriptnum() {
    let result = run_cltv(
        "0x06 0xffffffff0000 CHECKLOCKTIMEVERIFY",
        100,
        NON_FINAL_SEQUENCE,
    );
    assert_eq!(result, fails_with(ScriptError::ScriptNumber));
}

#[test]
fn neutral_cltv_is_a_nop_without_its_flag_even_when_nops_are_discouraged() {
    let result = run_with(
        "101 CHECKLOCKTIMEVERIFY",
        100,
        NON_FINAL_SEQUENCE,
        1,
        &[DiscourageUpgradableNops],
    );
    assert_eq!(result, VALID);
}

#[test]
fn passing_a_relative_height_lock_at_most_the_inputs_passes() {
    assert_eq!(run_csv("10 CHECKSEQUENCEVERIFY", 10, 2), VALID);
}

#[test]
fn breaking_a_relative_lock_above_the_inputs_fails_with_unsatisfied_locktime() {
    let result = run_csv("11 CHECKSEQUENCEVERIFY", 10, 2);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn breaking_a_version_1_transaction_cannot_satisfy_csv() {
    let result = run_csv("10 CHECKSEQUENCEVERIFY", 10, 1);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn breaking_an_input_with_its_disable_bit_cannot_satisfy_csv() {
    let result = run_csv("10 CHECKSEQUENCEVERIFY", SEQUENCE_DISABLE_BIT | 0x0a, 2);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn neutral_an_operand_with_its_disable_bit_makes_csv_a_nop() {
    let operand = format!("{SEQUENCE_DISABLE_BIT} CHECKSEQUENCEVERIFY");
    assert_eq!(run_csv(&operand, 0, 1), VALID);
}

#[test]
fn breaking_a_relative_height_cannot_satisfy_a_relative_time_lock() {
    let operand = format!("{} CHECKSEQUENCEVERIFY", SEQUENCE_TYPE_BIT | 0x0a);
    let result = run_csv(&operand, 10, 2);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn passing_csv_ignores_the_bits_outside_the_lock_value() {
    let operand = format!("{} CHECKSEQUENCEVERIFY", (1 << 16) | 0x0a);
    assert_eq!(run_csv(&operand, 10, 2), VALID);
}

#[test]
fn breaking_a_negative_relative_lock_fails_with_negative_locktime() {
    let result = run_csv("-1 CHECKSEQUENCEVERIFY", 10, 2);
    assert_eq!(result, fails_with(ScriptError::NegativeLockTime));
}

#[test]
fn inverse_the_version_is_compared_unsigned() {
    // The version is compared unsigned (BIP68): 0xffffffff is above 2, though a transaction holds
    // it as -1.
    assert_eq!(run_csv("10 CHECKSEQUENCEVERIFY", 10, -1), VALID);
    let result = run_csv("10 CHECKSEQUENCEVERIFY", 10, 1);
    assert_eq!(result, fails_with(ScriptError::UnsatisfiedLockTime));
}

#[test]
fn derived_the_lock_time_operand_stays_on_the_stack() {
    let result = run_cltv("100 CHECKLOCKTIMEVERIFY 100 EQUAL", 100, NON_FINAL_SEQUENCE);
    assert_eq!(result, VALID);
}
