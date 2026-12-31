// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scripts of an input, from the scriptSig on: SIGPUSHONLY, P2SH (BIP16), witness version 0,
//! bare and inside P2SH (BIP141, BIP143), CLEANSTACK, an unexpected witness, upgradable witness
//! programs, pay-to-anchor.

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
use signing::hash160_of;
use spends::{
    CleanStack, DiscourageUpgradableWitnessProgram, P2sh, SIGHASH_ALL, SignaturePushOnly, Taproot,
    VALID, Witness, default_key, fails_with, joined, key_hash_script, p2sh_output, p2wsh_output,
    pay_to_key_script, pushed_with_pushdata1, run, run_p2wpkh, run_pair, script,
    segwit_v0_signature, unsigned_spend, witness_v0_output,
};

const WITNESS_FLAGS: [bitcoin2050_script::VerificationFlag; 2] = [P2sh, Witness];
/// `OP_1 <0x4e73>`: the pay-to-anchor output.
const PAY_TO_ANCHOR: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

fn taproot_output() -> Vec<u8> {
    joined(&[&[0x51], &pushed(&[0x42; 32])])
}

#[test]
fn passing_a_p2sh_redeem_script_runs_and_decides() {
    let redeem_script = script("1");
    let result = run(
        &pushed(&redeem_script),
        &p2sh_output(&redeem_script),
        &[],
        &[P2sh],
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_false_redeem_script_fails_with_eval_false() {
    let redeem_script = script("0");
    let result = run(
        &pushed(&redeem_script),
        &p2sh_output(&redeem_script),
        &[],
        &[P2sh],
    );
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

#[test]
fn neutral_without_p2sh_the_redeem_script_is_not_run() {
    let redeem_script = script("0");
    let result = run(
        &pushed(&redeem_script),
        &p2sh_output(&redeem_script),
        &[],
        &[],
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_p2sh_scriptsig_that_is_not_push_only_fails_with_sig_pushonly() {
    let redeem_script = script("1");
    let script_sig = joined(&[&script("NOP"), &pushed(&redeem_script)]);
    let result = run(&script_sig, &p2sh_output(&redeem_script), &[], &[P2sh]);
    assert_eq!(result, fails_with(ScriptError::SignaturePushOnly));
}

#[test]
fn breaking_sigpushonly_refuses_any_scriptsig_with_an_operation() {
    let result = run(&script("NOP 1"), &script("NOP"), &[], &[SignaturePushOnly]);
    assert_eq!(result, fails_with(ScriptError::SignaturePushOnly));
}

#[test]
fn passing_small_numbers_up_to_op_16_are_pushes_for_sigpushonly() {
    let result = run(
        &script("-1 0 1 16"),
        &script("16 EQUALVERIFY 1 EQUALVERIFY 0 EQUALVERIFY -1 EQUAL"),
        &[],
        &[SignaturePushOnly],
    );
    assert_eq!(result, VALID);
}

#[test]
fn inverse_the_redeem_script_runs_on_the_stack_the_scriptsig_left() {
    let redeem_script = script("2 EQUAL");
    let script_sig = joined(&[&script("2"), &pushed(&redeem_script)]);
    assert_eq!(
        run(&script_sig, &p2sh_output(&redeem_script), &[], &[P2sh]),
        VALID
    );
    let wrong_sig = joined(&[&script("3"), &pushed(&redeem_script)]);
    let result = run(&wrong_sig, &p2sh_output(&redeem_script), &[], &[P2sh]);
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

#[test]
fn passing_a_p2wpkh_spend_verifies() {
    let (secret_key, public_key) = default_key();
    assert_eq!(run_p2wpkh(&public_key, &secret_key, &WITNESS_FLAGS), VALID);
}

#[test]
fn breaking_a_p2wpkh_witness_of_three_elements_fails_with_witness_program_mismatch() {
    let (_, public_key) = default_key();
    let output = witness_v0_output(&hash160_of(&public_key));
    let witness = vec![Vec::new(), Vec::new(), public_key];
    let result = run(&[], &output, &witness, &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessProgramMismatch));
}

#[test]
fn passing_a_p2wsh_spend_signed_over_its_witness_script_verifies() {
    let (secret_key, public_key) = default_key();
    let witness_script = pay_to_key_script(&public_key);
    let pair = unsigned_spend(&p2wsh_output(&witness_script));
    let signature = segwit_v0_signature(&pair, &secret_key, &witness_script, SIGHASH_ALL);
    let result = run_pair(
        pair,
        Vec::new(),
        vec![signature, witness_script],
        &WITNESS_FLAGS,
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_an_empty_p2wsh_witness_fails_with_witness_program_witness_empty() {
    let output = p2wsh_output(&script("1"));
    let result = run(&[], &output, &[], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessProgramWitnessEmpty));
}

#[test]
fn breaking_a_witness_script_not_matching_the_program_fails_with_witness_program_mismatch() {
    let output = p2wsh_output(&script("1"));
    let result = run(&[], &output, &[script("2")], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessProgramMismatch));
}

#[test]
fn breaking_a_witness_script_leaving_two_elements_fails_with_cleanstack() {
    let witness_script = script("1 1");
    let output = p2wsh_output(&witness_script);
    let result = run(&[], &output, &[witness_script], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::CleanStack));
}

#[test]
fn breaking_a_witness_script_leaving_false_fails_with_eval_false() {
    let witness_script = script("0");
    let output = p2wsh_output(&witness_script);
    let result = run(&[], &output, &[witness_script], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

#[test]
fn breaking_a_version_0_program_of_21_bytes_fails_with_wrong_length() {
    let output = witness_v0_output(&[0x42; 21]);
    let result = run(&[], &output, &[vec![0x01]], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessProgramWrongLength));
}

#[test]
fn breaking_a_scriptsig_on_a_bare_witness_program_fails_with_witness_malleated() {
    let witness_script = script("1");
    let output = p2wsh_output(&witness_script);
    let result = run(&script("0"), &output, &[witness_script], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessMalleated));
}

#[test]
fn passing_a_p2wsh_nested_in_p2sh_verifies() {
    let witness_script = script("1");
    let redeem_script = p2wsh_output(&witness_script);
    let output = p2sh_output(&redeem_script);
    let result = run(
        &pushed(&redeem_script),
        &output,
        &[witness_script],
        &WITNESS_FLAGS,
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_nested_program_pushed_the_long_way_fails_with_witness_malleated_p2sh() {
    let witness_script = script("1");
    let redeem_script = p2wsh_output(&witness_script);
    let output = p2sh_output(&redeem_script);
    let script_sig = pushed_with_pushdata1(&redeem_script);
    let result = run(&script_sig, &output, &[witness_script], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessMalleatedP2sh));
}

#[test]
fn passing_a_p2wpkh_nested_in_p2sh_verifies() {
    let (secret_key, public_key) = default_key();
    let redeem_script = witness_v0_output(&hash160_of(&public_key));
    let pair = unsigned_spend(&p2sh_output(&redeem_script));
    let script_code = key_hash_script(&public_key);
    let signature = segwit_v0_signature(&pair, &secret_key, &script_code, SIGHASH_ALL);
    let witness = vec![signature, public_key];
    let result = run_pair(pair, pushed(&redeem_script), witness, &WITNESS_FLAGS);
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_witness_on_a_non_witness_output_fails_with_witness_unexpected() {
    let result = run(&[], &script("1"), &[vec![0x01]], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessUnexpected));
}

#[test]
fn neutral_a_witness_is_ignored_without_the_witness_rule() {
    assert_eq!(run(&[], &script("1"), &[vec![0x01]], &[P2sh]), VALID);
}

#[test]
fn neutral_an_empty_witness_element_list_is_no_witness() {
    assert_eq!(run(&[], &script("1"), &[], &WITNESS_FLAGS), VALID);
}

#[test]
fn breaking_an_upgradable_witness_version_fails_when_discouraged() {
    let version_2_output = joined(&[&[0x52], &pushed(&[0x42; 32])]);
    let discouraged = [P2sh, Witness, DiscourageUpgradableWitnessProgram];
    let result = run(&[], &version_2_output, &[], &discouraged);
    assert_eq!(
        result,
        fails_with(ScriptError::DiscourageUpgradableWitnessProgram)
    );
}

#[test]
fn neutral_an_upgradable_witness_version_is_valid_when_not_discouraged() {
    let version_2_output = joined(&[&[0x52], &pushed(&[0x42; 32])]);
    assert_eq!(
        run(&[], &version_2_output, &[vec![0x01]], &WITNESS_FLAGS),
        VALID
    );
}

#[test]
fn passing_a_pay_to_anchor_output_is_valid_even_when_upgrades_are_discouraged() {
    let discouraged = [P2sh, Witness, DiscourageUpgradableWitnessProgram];
    assert_eq!(run(&[], &PAY_TO_ANCHOR, &[], &discouraged), VALID);
}

/// It is a witness program like the others: nothing goes in the scriptSig.
#[test]
fn breaking_a_scriptsig_on_a_pay_to_anchor_output_fails_with_witness_malleated() {
    let result = run(&script("1"), &PAY_TO_ANCHOR, &[], &WITNESS_FLAGS);
    assert_eq!(result, fails_with(ScriptError::WitnessMalleated));
}

#[test]
fn breaking_a_pay_to_anchor_nested_in_p2sh_is_an_upgradable_program() {
    let output = p2sh_output(&PAY_TO_ANCHOR);
    let discouraged = [P2sh, Witness, DiscourageUpgradableWitnessProgram];
    let result = run(&pushed(&PAY_TO_ANCHOR), &output, &[], &discouraged);
    assert_eq!(
        result,
        fails_with(ScriptError::DiscourageUpgradableWitnessProgram)
    );
}

#[test]
fn breaking_an_extra_element_fails_with_cleanstack() {
    let result = run(
        &script("1 1"),
        &script("NOP"),
        &[],
        &[P2sh, Witness, CleanStack],
    );
    assert_eq!(result, fails_with(ScriptError::CleanStack));
}

#[test]
fn neutral_an_extra_element_is_valid_without_cleanstack() {
    assert_eq!(
        run(&script("1 1"), &script("NOP"), &[], &WITNESS_FLAGS),
        VALID
    );
}

#[test]
fn passing_cleanstack_is_checked_after_the_redeem_script() {
    let redeem_script = script("NOP");
    let script_sig = joined(&[&script("1"), &pushed(&redeem_script)]);
    let result = run(
        &script_sig,
        &p2sh_output(&redeem_script),
        &[],
        &[P2sh, Witness, CleanStack],
    );
    assert_eq!(result, VALID);
}

#[test]
fn inverse_a_taproot_spend_is_judged_with_the_taproot_rule_only() {
    let output = taproot_output();
    let wrong_signature = [vec![0x01; 64]];
    let judged = run(&[], &output, &wrong_signature, &[P2sh, Witness, Taproot]);
    assert_eq!(judged, fails_with(ScriptError::SchnorrSignature));
    assert_eq!(run(&[], &output, &wrong_signature, &WITNESS_FLAGS), VALID);
}

#[test]
fn breaking_a_scriptsig_on_a_taproot_output_fails_before_the_witness_is_read() {
    let result = run(
        &script("0"),
        &taproot_output(),
        &[],
        &[P2sh, Witness, Taproot],
    );
    assert_eq!(result, fails_with(ScriptError::WitnessMalleated));
}

#[test]
fn neutral_a_version_1_program_nested_in_p2sh_is_not_taproot() {
    let redeem_script = taproot_output();
    let output = p2sh_output(&redeem_script);
    let result = run(
        &pushed(&redeem_script),
        &output,
        &[],
        &[P2sh, Witness, Taproot],
    );
    assert_eq!(result, VALID);
}

#[test]
fn derived_every_witness_check_runs_only_under_the_witness_rule() {
    let output = p2wsh_output(&script("1"));
    assert_eq!(run(&[], &output, &[], &[P2sh]), VALID);
    assert_eq!(run(&[], &output, &[], &[]), VALID);
}
