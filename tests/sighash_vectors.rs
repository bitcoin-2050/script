// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The three signature hashes on the vectors of their specifications:
//!
//! - legacy: the 500 cases of `sighash.json`;
//! - BIP143: its signed examples;
//! - BIP341: the key path cases of `bip341-wallet-test-vectors.json`, with the values it gives on
//!   the way.

use bitcoin::hex::FromHex;
use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::{
    SignatureVerifier, SignatureVersion, SpentOutput, TransactionDigests,
    TransactionSignatureChecker,
    sighash::{
        SIGHASH_ALL, SIGHASH_SINGLE, SignatureHashError, TaprootExtension, legacy_signature_hash,
    },
};
use serde_json::Value;

const LEGACY_VECTORS: &str = include_str!("data/sighash.json");
const BIP341_WALLET_VECTORS: &str = include_str!("data/bip341-wallet-test-vectors.json");

/// The cases of `sighash.json`, its first line left out.
const LEGACY_VECTOR_COUNT: usize = 500;
/// Inputs signed in BIP341's key path vectors (7 of the 9 inputs).
const BIP341_KEY_PATH_INPUT_COUNT: usize = 7;

fn bytes(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

/// A digest written as hashes are displayed: bytes reversed.
fn reversed_digest(hex: &str) -> [u8; 32] {
    let mut digest: [u8; 32] = bytes(hex).try_into().unwrap();
    digest.reverse();
    digest
}

fn digest(hex: &str) -> [u8; 32] {
    bytes(hex).try_into().unwrap()
}

struct LegacyVector {
    transaction: Transaction,
    script_code: Vec<u8>,
    input_index: usize,
    hash_type: i32,
    expected_digest: [u8; 32],
}

fn legacy_vectors() -> Vec<LegacyVector> {
    let entries: Vec<Value> = serde_json::from_str(LEGACY_VECTORS).unwrap();
    let mut vectors = Vec::new();
    for entry in entries {
        let Some([transaction, script, input_index, hash_type, expected]) =
            entry.as_array().map(Vec::as_slice)
        else {
            continue;
        };
        vectors.push(LegacyVector {
            transaction: Transaction::decode_exact(&bytes(transaction.as_str().unwrap())).unwrap(),
            script_code: bytes(script.as_str().unwrap()),
            input_index: usize::try_from(input_index.as_u64().unwrap()).unwrap(),
            hash_type: i32::try_from(hash_type.as_i64().unwrap()).unwrap(),
            expected_digest: reversed_digest(expected.as_str().unwrap()),
        });
    }
    vectors
}

#[test]
fn passing_every_legacy_vector_gives_its_hash() {
    for (position, vector) in legacy_vectors().iter().enumerate() {
        let computed = legacy_signature_hash(
            &vector.transaction,
            vector.input_index,
            &vector.script_code,
            vector.hash_type,
        )
        .unwrap();

        assert_eq!(computed.digest, vector.expected_digest, "vector {position}");
    }
}

/// Every vector is read. The file exercises `OP_CODESEPARATOR` and every base hash type, but never
/// `SIGHASH_SINGLE` without a matching output: that one is compared with rust-bitcoin
/// (`sighash_against_rust_bitcoin.rs`).
#[test]
fn derived_the_legacy_vectors_are_all_read_and_cover_the_hash_types() {
    let vectors = legacy_vectors();
    let with_code_separator = vectors
        .iter()
        .filter(|vector| vector.script_code.contains(&0xab))
        .count();
    let single_without_output = vectors
        .iter()
        .filter(|vector| {
            vector.hash_type & 0x1f == i32::from(SIGHASH_SINGLE)
                && vector.input_index >= vector.transaction.outputs.len()
        })
        .count();
    let anyone_can_pay = vectors
        .iter()
        .filter(|vector| vector.hash_type & 0x80 != 0)
        .count();

    assert_eq!(vectors.len(), LEGACY_VECTOR_COUNT);
    assert!(with_code_separator > 0);
    assert!(anyone_can_pay > 0);
    assert_eq!(single_without_output, 0);
}

/// BIP143 "Native P2WPKH": the second input, a P2WPKH program, signed `SIGHASH_ALL`.
#[test]
fn passing_bip143_native_p2wpkh_example() {
    let transaction = Transaction::decode_exact(&bytes(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
    ))
    .unwrap();
    let spent_outputs = [
        SpentOutput {
            amount_sats: 625_000_000,
            script_pubkey: bytes(
                "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac",
            ),
        },
        SpentOutput {
            amount_sats: 600_000_000,
            script_pubkey: bytes("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"),
        },
    ];
    let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
    let script_code = bytes("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac");

    let computed = digests
        .segwit_v0(1, &script_code, i32::from(SIGHASH_ALL))
        .unwrap();

    assert_eq!(
        computed.digest,
        digest("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670")
    );
    assert_eq!(
        digests.segwit_v0_hashes().hash_prevouts,
        digest("96b827c8483d4e9b96712b6713a7b68d6e8003a781feba36c31143470b4efd37")
    );
}

/// BIP143 "P2SH-P2WSH": one 6-of-6 multisig input signed with the six hash types.
#[test]
fn passing_bip143_six_hash_types_example() {
    let transaction = Transaction::decode_exact(&bytes(
        "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
    ))
    .unwrap();
    let spent_outputs = [SpentOutput {
        amount_sats: 987_654_321,
        script_pubkey: bytes("a9149993a429037b5d912407a71c252019287b8d27a587"),
    }];
    let witness_script = bytes(
        "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae",
    );
    let expected = [
        (
            0x01,
            "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c",
        ),
        (
            0x02,
            "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36",
        ),
        (
            0x03,
            "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea",
        ),
        (
            0x81,
            "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e",
        ),
        (
            0x82,
            "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a",
        ),
        (
            0x83,
            "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b",
        ),
    ];
    let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();

    for (hash_type, expected_digest) in expected {
        let computed = digests.segwit_v0(0, &witness_script, hash_type).unwrap();

        assert_eq!(
            computed.digest,
            digest(expected_digest),
            "hash type {hash_type:#x}"
        );
    }
}

struct KeyPathCase {
    transaction: Transaction,
    spent_outputs: Vec<SpentOutput>,
    intermediary: Value,
    input_spending: Vec<Value>,
}

fn bip341_key_path_case() -> KeyPathCase {
    let vectors: Value = serde_json::from_str(BIP341_WALLET_VECTORS).unwrap();
    let case = &vectors["keyPathSpending"][0];
    let transaction =
        Transaction::decode_exact(&bytes(case["given"]["rawUnsignedTx"].as_str().unwrap()))
            .unwrap();
    let mut spent_outputs = Vec::new();
    for utxo in case["given"]["utxosSpent"].as_array().unwrap() {
        spent_outputs.push(SpentOutput {
            amount_sats: utxo["amountSats"].as_u64().unwrap(),
            script_pubkey: bytes(utxo["scriptPubKey"].as_str().unwrap()),
        });
    }
    KeyPathCase {
        transaction,
        spent_outputs,
        intermediary: case["intermediary"].clone(),
        input_spending: case["inputSpending"].as_array().unwrap().clone(),
    }
}

#[test]
fn passing_every_bip341_key_path_signature_hash() {
    let case = bip341_key_path_case();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();

    for input in &case.input_spending {
        let input_index = usize::try_from(input["given"]["txinIndex"].as_u64().unwrap()).unwrap();
        let hash_type = u8::try_from(input["given"]["hashType"].as_u64().unwrap()).unwrap();
        let expected = digest(input["intermediary"]["sigHash"].as_str().unwrap());

        let computed = digests
            .taproot(input_index, hash_type, &TaprootExtension::default())
            .unwrap();

        assert_eq!(computed.digest, expected, "input {input_index}");
    }
    assert_eq!(case.input_spending.len(), BIP341_KEY_PATH_INPUT_COUNT);
}

#[test]
fn derived_bip341_shared_hashes_equal_the_intermediary_values() {
    let case = bip341_key_path_case();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();

    let hashes = digests.taproot_hashes();

    let intermediary = &case.intermediary;
    assert_eq!(
        hashes.amounts,
        digest(intermediary["hashAmounts"].as_str().unwrap())
    );
    assert_eq!(
        hashes.outputs,
        digest(intermediary["hashOutputs"].as_str().unwrap())
    );
    assert_eq!(
        hashes.prevouts,
        digest(intermediary["hashPrevouts"].as_str().unwrap())
    );
    assert_eq!(
        hashes.script_pubkeys,
        digest(intermediary["hashScriptPubkeys"].as_str().unwrap())
    );
    assert_eq!(
        hashes.sequences,
        digest(intermediary["hashSequences"].as_str().unwrap())
    );
}

#[test]
fn breaking_undefined_taproot_hash_type_is_refused_with_its_value() {
    let case = bip341_key_path_case();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();

    let refused = digests.taproot(0, 0x04, &TaprootExtension::default());

    assert_eq!(
        refused,
        Err(SignatureHashError::UndefinedTaprootHashType { hash_type: 0x04 })
    );
}

#[test]
fn breaking_taproot_single_without_output_is_refused() {
    let case = bip341_key_path_case();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();
    let output_count = case.transaction.outputs.len();
    let last_input = case.transaction.inputs.len() - 1;
    assert!(
        last_input >= output_count,
        "the vector has more inputs than outputs"
    );

    let refused = digests.taproot(last_input, SIGHASH_SINGLE, &TaprootExtension::default());

    assert_eq!(
        refused,
        Err(SignatureHashError::TaprootSingleWithoutOutput {
            input_index: last_input,
            output_count,
        })
    );
}

#[test]
fn breaking_spent_outputs_not_one_per_input_are_refused() {
    let case = bip341_key_path_case();

    let refused = TransactionDigests::new(&case.transaction, &case.spent_outputs[1..]);

    assert_eq!(
        refused.err(),
        Some(SignatureHashError::SpentOutputCountMismatch {
            input_count: case.spent_outputs.len(),
            spent_output_count: case.spent_outputs.len() - 1,
        })
    );
}

/// An input that is not there signs nothing, whatever the hash type would leave out.
#[test]
fn breaking_an_input_that_the_transaction_does_not_have_gives_no_legacy_hash() {
    let transaction = bip341_key_path_case().transaction;
    let input_count = transaction.inputs.len();
    // All, single, and each with `SIGHASH_ANYONECANPAY`.
    for hash_type in [0x01, 0x03, 0x81, 0x83] {
        let refused = legacy_signature_hash(&transaction, input_count, &[0x51], hash_type);
        assert_eq!(
            refused.err(),
            Some(SignatureHashError::InputIndexOutOfRange {
                input_index: input_count,
                input_count,
            })
        );
    }
}

/// Under `SIGHASH_ANYONECANPAY | SIGHASH_ALL`, the legacy hash does not see the other
/// inputs: adding one changes nothing.
#[test]
fn neutral_other_inputs_do_not_change_an_anyone_can_pay_legacy_hash() {
    let case = bip341_key_path_case();
    let mut extended = case.transaction.clone();
    extended.inputs.push(case.transaction.inputs[0].clone());
    let script_code = [0x51];

    let original = legacy_signature_hash(&case.transaction, 0, &script_code, 0x81).unwrap();
    let with_more_inputs = legacy_signature_hash(&extended, 0, &script_code, 0x81).unwrap();

    assert_eq!(original.digest, with_more_inputs.digest);
}

/// The function, the digests of a transaction and the checker of an input are three ways to one
/// hash.
#[test]
fn inverse_every_way_to_a_legacy_hash_gives_the_same() {
    let verifier = SignatureVerifier::new();
    for vector in legacy_vectors() {
        let spent_outputs = vec![
            SpentOutput {
                amount_sats: 0,
                script_pubkey: Vec::new(),
            };
            vector.transaction.inputs.len()
        ];
        let digests = TransactionDigests::new(&vector.transaction, &spent_outputs).unwrap();

        let through_digests = digests
            .legacy(vector.input_index, &vector.script_code, vector.hash_type)
            .unwrap();

        let checker =
            TransactionSignatureChecker::new(&verifier, &digests, vector.input_index).unwrap();
        let version = SignatureVersion::Legacy;
        let through_checker =
            checker.signature_hash(&vector.script_code, vector.hash_type, version);

        assert_eq!(through_digests.digest, vector.expected_digest);
        assert_eq!(through_checker, Ok(vector.expected_digest));
    }
}

/// The legacy hash type is hashed on its four bytes: a bit no rule reads still changes the hash.
#[test]
fn breaking_a_changed_hash_type_changes_the_legacy_hash() {
    let vector = legacy_vectors().swap_remove(0);

    let changed = legacy_signature_hash(
        &vector.transaction,
        vector.input_index,
        &vector.script_code,
        vector.hash_type ^ 0x0100,
    )
    .unwrap();

    assert_ne!(changed.digest, vector.expected_digest);
}

#[test]
fn neutral_code_separators_are_left_out_of_the_legacy_hash() {
    let vector = legacy_vectors().swap_remove(0);
    let hash_of = |script_code: &str| {
        legacy_signature_hash(
            &vector.transaction,
            vector.input_index,
            &bytes(script_code),
            vector.hash_type,
        )
        .unwrap()
        .digest
    };

    let without_separator = hash_of("76a914000000000000000000000000000000000000000088ac");
    let with_separators = hash_of("ab76a9140000000000000000000000000000000000000000ab88acab");

    assert_eq!(with_separators, without_separator);
}

/// An input past the last output signs the number one under `SIGHASH_SINGLE`; an input with its
/// output signs a real hash.
#[test]
fn inverse_single_hashes_to_one_only_without_an_output_at_its_position() {
    let transaction = bip341_key_path_case().transaction;
    let hash_of_input = |input_index| {
        let hash_type = i32::from(SIGHASH_SINGLE);
        legacy_signature_hash(&transaction, input_index, &[0x51], hash_type)
            .unwrap()
            .digest
    };
    let mut number_one = [0_u8; 32];
    number_one[0] = 1;

    assert_eq!(hash_of_input(transaction.outputs.len()), number_one);
    assert_ne!(hash_of_input(0), number_one);
}

#[test]
fn derived_every_legacy_vector_names_an_input_of_its_transaction() {
    for (position, vector) in legacy_vectors().iter().enumerate() {
        let input_count = vector.transaction.inputs.len();

        assert!(vector.input_index < input_count, "vector {position}");
    }
}

/// BIP143's message is fixed in size but for the script code: 156 bytes plus the script
/// code with its length, then a second pass of one block.
#[test]
fn derived_bip143_compressions_follow_the_message_size() {
    let case = bip341_key_path_case();
    let digests = TransactionDigests::new(&case.transaction, &case.spent_outputs).unwrap();
    let script_code = [0x51; 25];

    let computed = digests.segwit_v0(0, &script_code, 1).unwrap();

    let message_bytes = 156 + 1 + script_code.len();
    let first_pass = (message_bytes + 9).div_ceil(64);
    assert_eq!(
        computed.compressions,
        u64::try_from(first_pass + 1).unwrap()
    );
}
