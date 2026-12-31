// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The vectors of taproot:
//!
//! - the five templates of `script_tests.json`, each with its exact error, and with flags added to
//!   a failure or taken from a success;
//! - those BIP341 gives to wallets (`bip341-wallet-test-vectors.json`): every key path input with
//!   its expected witness is valid, its signature hash is the vector's, and every control block of
//!   the script trees commits to its output, and stops committing once damaged.
//!
//! `tx_valid.json` and `tx_invalid.json` hold no taproot spend.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_script_tests.rs"]
mod taproot_script_tests;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::{Transaction, Witness};
use bitcoin2050_script::{
    InputError, ScriptError, SignatureVerifier, SpentOutput, TaprootSpendData, TransactionDigests,
    TransactionSignatureChecker, VerificationFlag, VerificationFlags,
};
use generator::SeededGenerator;
use script_text::decode_hex;
use serde_json::Value;
use taproot_script_tests::{TaprootScriptTest, taproot_script_tests};
use taproot_spends::{Leaf, spend_of_script, taproot_flags, verdict};
use transactions::{decode_transaction, spent_outputs_in_input_order, verdict_on};
use vectors::{TX_INVALID_JSON, TX_VALID_JSON, error_named, script_test_flags};

const BIP341_WALLET_VECTORS: &str = include_str!("data/bip341-wallet-test-vectors.json");
const TAPROOT_SCRIPT_TEST_COUNT: usize = 5;
const FLAG_VARIATIONS_PER_CASE: usize = 64;
const FLAG_VARIATION_SEED: u64 = 0x1231;
/// Key path inputs of BIP341's vector, and leaves with a control block in its trees.
const BIP341_KEY_PATH_INPUT_COUNT: usize = 7;
const BIP341_CONTROL_BLOCK_COUNT: usize = 12;

fn expected_result(case: &TaprootScriptTest) -> Result<(), InputError> {
    if case.expected_error_name == "OK" {
        return Ok(());
    }
    let error = error_named(&case.expected_error_name);
    Err(InputError::Script(error))
}

#[test]
fn passing_every_template_gives_its_exact_result() {
    let cases = taproot_script_tests();
    for case in &cases {
        let flags = script_test_flags(&case.flag_names);
        assert_eq!(
            verdict(&case.pair, flags),
            expected_result(case),
            "{}",
            case.text
        );
    }
    assert_eq!(cases.len(), TAPROOT_SCRIPT_TEST_COUNT);
}

#[test]
fn breaking_two_of_the_templates_fail_each_with_its_error() {
    let failing: Vec<String> = taproot_script_tests()
        .into_iter()
        .filter(|case| case.expected_error_name != "OK")
        .map(|case| case.expected_error_name)
        .collect();
    assert_eq!(failing, ["EVAL_FALSE", "TAPSCRIPT_EMPTY_PUBKEY"]);
}

/// A drawn set of flags: fewer than those of the case when it is valid, more when it is not;
/// `None` for a set that cannot be verified.
fn varied_flags(
    case_flags: VerificationFlags,
    generator: &mut SeededGenerator,
    is_valid_case: bool,
) -> Option<VerificationFlags> {
    let mut combined = Vec::new();
    for flag in VerificationFlag::ALL {
        let is_drawn = generator.one_in(2);
        let is_set = case_flags.contains(flag);
        let keeps_flag = if is_valid_case {
            is_set && !is_drawn
        } else {
            is_set || is_drawn
        };
        if keeps_flag {
            combined.push(flag);
        }
    }
    VerificationFlags::new(&combined).ok()
}

#[test]
fn neutral_fewer_flags_on_a_valid_taproot_case_or_more_on_an_invalid_one_keep_the_verdict() {
    let mut generator = SeededGenerator::new(FLAG_VARIATION_SEED);
    let mut variations = 0;
    for case in taproot_script_tests() {
        let is_valid_case = case.expected_error_name == "OK";
        let case_flags = script_test_flags(&case.flag_names);
        for _ in 0..FLAG_VARIATIONS_PER_CASE {
            let Some(flags) = varied_flags(case_flags, &mut generator, is_valid_case) else {
                continue;
            };
            let is_valid = verdict(&case.pair, flags) == Ok(());
            assert_eq!(is_valid, is_valid_case, "{} under {flags:?}", case.text);
            variations += 1;
        }
    }
    assert!(variations > TAPROOT_SCRIPT_TEST_COUNT * FLAG_VARIATIONS_PER_CASE / 2);
}

/// The key path case of BIP341's vector: the transaction with every expected witness set,
/// and the outputs it spends.
struct KeyPathCase {
    transaction: Transaction,
    spent_outputs: Vec<SpentOutput>,
    inputs: Vec<Value>,
}

fn bip341_key_path_case() -> KeyPathCase {
    let vectors: Value = serde_json::from_str(BIP341_WALLET_VECTORS).unwrap();
    let case = &vectors["keyPathSpending"][0];
    let unsigned = decode_hex(case["given"]["rawUnsignedTx"].as_str().unwrap()).unwrap();
    let mut transaction = Transaction::decode_exact(&unsigned).unwrap();
    let mut spent_outputs = Vec::new();
    for utxo in case["given"]["utxosSpent"].as_array().unwrap() {
        spent_outputs.push(SpentOutput {
            amount_sats: utxo["amountSats"].as_u64().unwrap(),
            script_pubkey: decode_hex(utxo["scriptPubKey"].as_str().unwrap()).unwrap(),
        });
    }
    let inputs = case["inputSpending"].as_array().unwrap().clone();
    for input in &inputs {
        let input_index = usize::try_from(input["given"]["txinIndex"].as_u64().unwrap()).unwrap();
        let mut witness = Vec::new();
        for element in input["expected"]["witness"].as_array().unwrap() {
            witness.push(decode_hex(element.as_str().unwrap()).unwrap());
        }
        transaction.inputs[input_index].witness = Witness::from_items(witness);
    }
    KeyPathCase {
        transaction,
        spent_outputs,
        inputs,
    }
}

fn input_index_of(input: &Value) -> usize {
    usize::try_from(input["given"]["txinIndex"].as_u64().unwrap()).unwrap()
}

#[test]
fn passing_every_bip341_key_path_input_with_its_expected_witness_is_valid() {
    let case = bip341_key_path_case();
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();
    for input in &case.inputs {
        let input_index = input_index_of(input);
        let result = verdict_on(&verifier, &digests, input_index, taproot_flags());
        assert_eq!(result, Ok(()), "input {input_index}");
    }
    assert_eq!(case.inputs.len(), BIP341_KEY_PATH_INPUT_COUNT);
}

#[test]
fn derived_the_checkers_bip341_hash_is_the_vectors_for_every_key_path_input() {
    let case = bip341_key_path_case();
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();
    for input in &case.inputs {
        let input_index = input_index_of(input);
        let hash_type = u8::try_from(input["given"]["hashType"].as_u64().unwrap()).unwrap();
        let expected = decode_hex(input["intermediary"]["sigHash"].as_str().unwrap()).unwrap();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, input_index).unwrap();
        let key_path = TaprootSpendData {
            annex_hash: None,
            leaf: None,
        };
        let computed = checker
            .taproot_signature_hash(hash_type, &key_path)
            .unwrap();
        assert_eq!(computed.to_vec(), expected, "input {input_index}");
    }
}

#[test]
fn inverse_a_bip341_key_path_witness_moved_to_another_input_fails_with_schnorr_sig() {
    let mut case = bip341_key_path_case();
    let first = input_index_of(&case.inputs[0]);
    let second = input_index_of(&case.inputs[1]);
    let moved = case.transaction.inputs[first].witness.clone();
    case.transaction.inputs[second].witness = moved;
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();
    let result = verdict_on(&verifier, &digests, second, taproot_flags());
    assert_eq!(
        result,
        Err(InputError::Script(ScriptError::SchnorrSignature))
    );
}

/// Every leaf of a BIP341 script tree, in the order of its identifiers.
fn leaves_of(tree: &Value, leaves: &mut Vec<(usize, Leaf)>) {
    if let Some(branches) = tree.as_array() {
        for branch in branches {
            leaves_of(branch, leaves);
        }
        return;
    }
    let leaf = Leaf {
        version: u8::try_from(tree["leafVersion"].as_u64().unwrap()).unwrap(),
        script: decode_hex(tree["script"].as_str().unwrap()).unwrap(),
        path: Vec::new(),
    };
    leaves.push((usize::try_from(tree["id"].as_u64().unwrap()).unwrap(), leaf));
}

/// Every leaf of the trees, with the output it belongs to and its control block.
fn bip341_script_paths() -> Vec<(Vec<u8>, Leaf, Vec<u8>)> {
    let vectors: Value = serde_json::from_str(BIP341_WALLET_VECTORS).unwrap();
    let mut paths = Vec::new();
    for case in vectors["scriptPubKey"].as_array().unwrap() {
        let tree = &case["given"]["scriptTree"];
        if tree.is_null() {
            continue;
        }
        let script_pubkey = decode_hex(case["expected"]["scriptPubKey"].as_str().unwrap()).unwrap();
        let mut leaves = Vec::new();
        leaves_of(tree, &mut leaves);
        leaves.sort_by_key(|(identifier, _)| *identifier);
        let control_blocks = case["expected"]["scriptPathControlBlocks"]
            .as_array()
            .unwrap();
        for ((_, leaf), control_block) in leaves.into_iter().zip(control_blocks) {
            let control_block = decode_hex(control_block.as_str().unwrap()).unwrap();
            paths.push((script_pubkey.clone(), leaf, control_block));
        }
    }
    paths
}

#[test]
fn passing_every_bip341_control_block_commits_to_its_output() {
    let paths = bip341_script_paths();
    for (script_pubkey, leaf, control_block) in &paths {
        let pair = spend_of_script(script_pubkey, &[leaf.script.clone(), control_block.clone()]);
        let result = verdict(&pair, taproot_flags());
        let is_commitment_error = matches!(
            result,
            Err(InputError::Script(
                ScriptError::WitnessProgramMismatch | ScriptError::TaprootWrongControlSize
            ))
        );
        assert!(
            !is_commitment_error,
            "{}: {result:?}",
            hex_of(control_block)
        );
    }
    assert_eq!(paths.len(), BIP341_CONTROL_BLOCK_COUNT);
}

#[test]
fn breaking_a_damaged_bip341_control_block_fails_with_witness_program_mismatch() {
    for (script_pubkey, leaf, control_block) in bip341_script_paths() {
        let last_byte = control_block.len() - 1;
        let mut damaged = control_block.clone();
        damaged[last_byte] ^= 0x80;
        let pair = spend_of_script(&script_pubkey, &[leaf.script.clone(), damaged]);
        let expected = Err(InputError::Script(ScriptError::WitnessProgramMismatch));
        assert_eq!(
            verdict(&pair, taproot_flags()),
            expected,
            "{}",
            hex_of(&control_block)
        );
    }
}

fn hex_of(bytes: &[u8]) -> String {
    script_text::encode_hex(bytes)
}

#[test]
fn derived_the_transaction_vectors_hold_no_taproot_spend() {
    let mut taproot_spends = 0;
    let mut inputs = 0;
    for json in [TX_VALID_JSON, TX_INVALID_JSON] {
        for case in vectors::transaction_test_cases(json) {
            let transaction = decode_transaction(&case.transaction_hex);
            for spent_output in spent_outputs_in_input_order(&transaction, &case.spent) {
                let script = &spent_output.script_pubkey;
                let is_taproot_output = script.len() == 34 && script.starts_with(&[0x51, 0x20]);
                taproot_spends += usize::from(is_taproot_output);
                inputs += 1;
            }
        }
    }
    assert_eq!(taproot_spends, 0);
    // Every input of the 214 transaction vectors (`BADTX` included), counted.
    assert_eq!(inputs, 287);
}
