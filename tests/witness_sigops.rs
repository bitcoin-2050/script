// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the signature operations of a witness cost (BIP141), program by program: one more or one less
//! than the network counts, and a full block is refused by one side alone.

use bitcoin2050_script::sigops::witness_sigop_count;
use bitcoin2050_script::{ScriptFlags, ScriptRule};

const OP_1: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;

fn segwit_rules() -> ScriptFlags {
    ScriptFlags::from_rules(&[ScriptRule::PayToScriptHash, ScriptRule::Witness]).unwrap()
}

/// `OP_<version> <program>`.
fn program_script(version_opcode: u8, program: &[u8]) -> Vec<u8> {
    let size = u8::try_from(program.len()).unwrap();
    [&[version_opcode, size], program].concat()
}

/// `OP_HASH160 <20 bytes> OP_EQUAL`, and the push of `redeem_script` that spends it.
fn nested(redeem_script: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let spent_script = [&[0xa9, 20][..], &[7; 20], &[0x87]].concat();
    let size = u8::try_from(redeem_script.len()).unwrap();
    (spent_script, [&[size], redeem_script].concat())
}

/// `OP_1 <2 keys> OP_2 OP_CHECKMULTISIG`, then an `OP_CHECKSIG`: three operations, the two keys that
/// are announced and one.
fn script_of_three_operations() -> Vec<u8> {
    let key = [&[33][..], &[2; 33]].concat();
    [
        &[OP_1][..],
        &key,
        &key,
        &[OP_2, OP_CHECKMULTISIG, OP_CHECKSIG],
    ]
    .concat()
}

#[test]
fn passing_each_program_of_version_zero_costs_what_it_runs() {
    let to_a_key = program_script(0, &[7; 20]);
    let to_a_script = program_script(0, &[7; 32]);
    let witness = [vec![1], script_of_three_operations()];

    assert_eq!(
        witness_sigop_count(&to_a_key, &[], &witness, segwit_rules()),
        1
    );
    assert_eq!(
        witness_sigop_count(&to_a_script, &[], &witness, segwit_rules()),
        3
    );
    for (program, count) in [(to_a_key, 1), (to_a_script, 3)] {
        let (spent_script, script_sig) = nested(&program);
        let nested_count =
            witness_sigop_count(&spent_script, &script_sig, &witness, segwit_rules());
        assert_eq!(nested_count, count);
    }
}

/// Without a witness there is no script to count, and the spend fails anyway.
#[test]
fn breaking_a_program_without_its_script_costs_nothing() {
    let to_a_script = program_script(0, &[7; 32]);
    let of_no_known_size = program_script(0, &[7; 25]);
    let witness = [script_of_three_operations()];

    assert_eq!(
        witness_sigop_count(&to_a_script, &[], &[], segwit_rules()),
        0
    );
    assert_eq!(
        witness_sigop_count(&of_no_known_size, &[], &witness, segwit_rules()),
        0
    );
}

/// Taproot counts its signatures another way (BIP342), and the versions to come not at all.
#[test]
fn neutral_the_other_versions_cost_nothing_here() {
    let witness = [script_of_three_operations()];
    for version_opcode in [OP_1, OP_2, 0x60] {
        let spent_script = program_script(version_opcode, &[7; 32]);
        assert_eq!(
            witness_sigop_count(&spent_script, &[], &witness, segwit_rules()),
            0
        );
    }
}

/// Before the witness rule, a program is a script like another.
#[test]
fn inverse_a_block_before_the_witness_rule_counts_no_witness() {
    let to_a_key = program_script(0, &[7; 20]);

    assert_eq!(
        witness_sigop_count(&to_a_key, &[], &[], ScriptFlags::NONE),
        0
    );
}

/// A script that pays to no program costs nothing here, whatever witness comes with it.
#[test]
fn derived_a_script_without_a_program_has_no_witness_cost() {
    let witness = [script_of_three_operations()];
    let bare = [OP_CHECKSIG];
    let (spent_script, script_sig) = nested(&bare);

    assert_eq!(witness_sigop_count(&bare, &[], &witness, segwit_rules()), 0);
    assert_eq!(
        witness_sigop_count(&spent_script, &script_sig, &witness, segwit_rules()),
        0
    );
}
