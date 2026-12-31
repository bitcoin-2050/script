// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The inputs that are verified directly: every form on the signed examples of the BIPs and on
//! spends drawn from a seed. A damaged one is refused with the error the interpreter gives, and
//! every other shape is left to the interpreter.

#[path = "support/form_signing.rs"]
mod form_signing;
#[path = "support/form_spends.rs"]
mod form_spends;
#[path = "support/generator.rs"]
mod generator;
#[path = "support/random_transactions.rs"]
mod random_transactions;

use bitcoin::hex::FromHex;
use bitcoin2050_primitives::{Transaction, Witness};
use bitcoin2050_script::{
    Coverage, InputError, ScriptError, ScriptFlags, SpentOutput, Template, TransactionDigests,
    sighash::SignatureHashError,
};
use form_spends::{Spend, refused};
use generator::SeededGenerator;
use serde_json::Value;

const BIP341_WALLET_VECTORS: &str = include_str!("data/bip341-wallet-test-vectors.json");

fn bytes(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

/// An inscription envelope: `OP_FALSE OP_IF "ord" OP_1 "text/plain" OP_0 "hi" OP_ENDIF`.
fn envelope() -> Vec<u8> {
    let mut envelope = vec![0x00, 0x63, 0x03];
    envelope.extend_from_slice(b"ord");
    envelope.extend_from_slice(&[0x51, 0x0a]);
    envelope.extend_from_slice(b"text/plain");
    envelope.extend_from_slice(&[0x00, 0x02]);
    envelope.extend_from_slice(b"hi");
    envelope.push(0x68);
    envelope
}

fn coverage(spend: &Spend) -> Coverage {
    spend.verdict().unwrap().coverage
}

/// Flips the last byte of S, keeping the DER encoding valid.
fn tamper_ecdsa(signature: &mut [u8]) {
    let hash_type_position = signature.len() - 1;
    signature[hash_type_position - 1] ^= 0x01;
}

fn checked_spends() -> Vec<(&'static str, Spend, Template)> {
    let mut generator = SeededGenerator::new(0x0710);
    vec![
        (
            "p2pkh",
            form_spends::pay_to_key_hash(&mut generator),
            Template::EcdsaSingleKey,
        ),
        (
            "p2wpkh",
            form_spends::witness_key_hash(&mut generator),
            Template::EcdsaSingleKey,
        ),
        (
            "p2wsh 2-of-3",
            form_spends::witness_multisig(&mut generator, [0, 2]),
            Template::EcdsaMultisig,
        ),
        (
            "p2sh 2-of-2",
            form_spends::script_hash_multisig(&mut generator),
            Template::EcdsaMultisig,
        ),
        (
            "p2tr key path",
            form_spends::taproot_key_path(&mut generator),
            Template::SchnorrKeyPath,
        ),
        (
            "p2tr single-key leaf",
            form_spends::taproot_script_path(&mut generator, &[]),
            Template::TapscriptSingleKey,
        ),
        (
            "p2tr inscription leaf",
            form_spends::taproot_script_path(&mut generator, &envelope()),
            Template::TapscriptEnvelope,
        ),
    ]
}

#[test]
fn passing_every_common_form_drawn_from_a_seed_verifies() {
    for (name, spend, template) in checked_spends() {
        let verdict = spend.verdict().unwrap();

        assert_eq!(verdict.coverage, Coverage::Verified(template), "{name}");
    }
}

/// BIP143's signed examples: P2PK and P2WPKH in one transaction, P2SH-P2WPKH, and the
/// P2SH-P2WSH 6-of-6 multisig signed with six hash types.
#[test]
fn passing_bip143_signed_examples_verify() {
    let native = Transaction::decode_exact(&bytes("01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000")).unwrap();
    let native_spent = [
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
    let nested = Transaction::decode_exact(&bytes("01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000")).unwrap();
    let nested_spent = [SpentOutput {
        amount_sats: 1_000_000_000,
        script_pubkey: bytes("a9144733f37cf4db86fbc2efed2500b4f4e49f31202387"),
    }];
    let native = Spend {
        transaction: native,
        spent_outputs: native_spent.to_vec(),
    };
    let nested = Spend {
        transaction: nested,
        spent_outputs: nested_spent.to_vec(),
    };

    for (spend, input_index) in [(&native, 0), (&native, 1), (&nested, 0)] {
        let verdict = spend
            .verdict_on(input_index, ScriptFlags::POST_TAPROOT)
            .unwrap();
        let expected = Coverage::Verified(Template::EcdsaSingleKey);
        assert_eq!(verdict.coverage, expected);
    }
}

fn bip143_six_of_six() -> Spend {
    let transaction = Transaction::decode_exact(&bytes("0100000000010136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000023220020a16b5755f7f6f96dbd65f5f0d6ab9418b89af4b1f14a1bb8a09062c35f0dcb54ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac080047304402206ac44d672dac41f9b00e28f4df20c52eeb087207e8d758d76d92c6fab3b73e2b0220367750dbbe19290069cba53d096f44530e4f98acaa594810388cf7409a1870ce01473044022068c7946a43232757cbdf9176f009a928e1cd9a1a8c212f15c1e11ac9f2925d9002205b75f937ff2f9f3c1246e547e54f62e027f64eefa2695578cc6432cdabce271502473044022059ebf56d98010a932cf8ecfec54c48e6139ed6adb0728c09cbe1e4fa0915302e022007cd986c8fa870ff5d2b3a89139c9fe7e499259875357e20fcbb15571c76795403483045022100fbefd94bd0a488d50b79102b5dad4ab6ced30c4069f1eaa69a4b5a763414067e02203156c6a5c9cf88f91265f5a942e96213afae16d83321c8b31bb342142a14d16381483045022100a5263ea0553ba89221984bd7f0b13613db16e7a70c549a86de0cc0444141a407022005c360ef0ae5a5d4f9f2f87a56c1546cc8268cab08c73501d6b3be2e1e1a8a08824730440220525406a1482936d5a21888260dc165497a90a15669636d8edca6b9fe490d309c022032af0c646a34a44d1f4576bf6a4a74b67940f8faa84c7df9abe12a01a11e2b4783cf56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae00000000")).unwrap();
    Spend {
        transaction,
        spent_outputs: vec![SpentOutput {
            amount_sats: 987_654_321,
            script_pubkey: bytes("a9149993a429037b5d912407a71c252019287b8d27a587"),
        }],
    }
}

/// Six signatures, six hash types: one hash and one verification each, since the keys
/// match the signatures in order.
#[test]
fn derived_six_of_six_costs_six_hashes_and_six_verifications() {
    let verdict = bip143_six_of_six().verdict().unwrap();

    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::EcdsaMultisig)
    );
    assert_eq!(verdict.work.ecdsa_verifications, 6);
    assert_eq!(verdict.work.signature_hashes, 6);
}

/// BIP341's key path vectors, signed with the expected witnesses.
#[test]
fn passing_bip341_key_path_vectors_verify() {
    let vectors: Value = serde_json::from_str(BIP341_WALLET_VECTORS).unwrap();
    let case = &vectors["keyPathSpending"][0];
    let mut transaction =
        Transaction::decode_exact(&bytes(case["given"]["rawUnsignedTx"].as_str().unwrap()))
            .unwrap();
    let mut spent_outputs = Vec::new();
    for utxo in case["given"]["utxosSpent"].as_array().unwrap() {
        spent_outputs.push(SpentOutput {
            amount_sats: utxo["amountSats"].as_u64().unwrap(),
            script_pubkey: bytes(utxo["scriptPubKey"].as_str().unwrap()),
        });
    }
    let mut signed_inputs = Vec::new();
    for input in case["inputSpending"].as_array().unwrap() {
        let input_index = usize::try_from(input["given"]["txinIndex"].as_u64().unwrap()).unwrap();
        let witness = input["expected"]["witness"].as_array().unwrap();
        transaction.inputs[input_index].witness =
            Witness::from_items(witness.iter().map(|item| bytes(item.as_str().unwrap())));
        signed_inputs.push(input_index);
    }
    let spend = Spend {
        transaction,
        spent_outputs,
    };

    for input_index in signed_inputs {
        let verdict = spend
            .verdict_on(input_index, ScriptFlags::POST_TAPROOT)
            .unwrap();
        let expected = Coverage::Verified(Template::SchnorrKeyPath);
        assert_eq!(verdict.coverage, expected, "input {input_index}");
    }
}

#[test]
fn breaking_tampered_ecdsa_signature_makes_the_script_false() {
    let mut generator = SeededGenerator::new(0x0711);
    let mut spend = form_spends::witness_key_hash(&mut generator);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| tamper_ecdsa(&mut items[0]));

    assert_eq!(spend.verdict(), refused(ScriptError::EvalFalse));
}

#[test]
fn breaking_tampered_schnorr_signature_is_a_schnorr_error() {
    let mut generator = SeededGenerator::new(0x0712);
    let mut key_path = form_spends::taproot_key_path(&mut generator);
    key_path.transaction.inputs[0]
        .witness
        .edit(|items| items[0][10] ^= 0x01);
    let mut leaf = form_spends::taproot_script_path(&mut generator, &envelope());
    leaf.transaction.inputs[0]
        .witness
        .edit(|items| items[0][10] ^= 0x01);

    assert_eq!(key_path.verdict(), refused(ScriptError::SchnorrSignature));
    assert_eq!(leaf.verdict(), refused(ScriptError::SchnorrSignature));
}

#[test]
fn breaking_key_of_another_hash_is_refused_before_any_signature() {
    let mut generator = SeededGenerator::new(0x0713);
    let mut spend = form_spends::witness_key_hash(&mut generator);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[1][5] ^= 0x01);

    let verdict = spend.verdict();

    assert_eq!(verdict, refused(ScriptError::EqualVerify));
}

#[test]
fn breaking_signature_that_is_not_strict_der_is_refused_by_bip66() {
    let mut generator = SeededGenerator::new(0x0714);
    let mut spend = form_spends::witness_key_hash(&mut generator);
    spend.transaction.inputs[0].witness.edit(|items| {
        let signature = &mut items[0];
        // Pad R with a needless zero: lax DER reads it, BIP66 refuses it.
        let r_length = signature[3];
        signature[1] += 1;
        signature[3] = r_length + 1;
        signature.insert(4, 0x00);
    });

    assert_eq!(spend.verdict(), refused(ScriptError::SignatureDer));
}

#[test]
fn breaking_non_empty_multisig_dummy_is_refused_by_bip147() {
    let mut generator = SeededGenerator::new(0x0715);
    let mut spend = form_spends::witness_multisig(&mut generator, [0, 1]);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[0] = vec![0x01]);

    assert_eq!(spend.verdict(), refused(ScriptError::SignatureNullDummy));
}

#[test]
fn breaking_scripts_that_do_not_hash_to_the_output_are_refused() {
    let mut generator = SeededGenerator::new(0x0716);
    let mut witness_script_spend = form_spends::witness_multisig(&mut generator, [0, 1]);
    witness_script_spend.spent_outputs[0].script_pubkey[5] ^= 0x01;
    let mut script_hash_spend = form_spends::script_hash_multisig(&mut generator);
    script_hash_spend.spent_outputs[0].script_pubkey[5] ^= 0x01;

    assert_eq!(
        witness_script_spend.verdict(),
        refused(ScriptError::WitnessProgramMismatch)
    );
    assert_eq!(script_hash_spend.verdict(), refused(ScriptError::EvalFalse));
}

#[test]
fn breaking_control_block_of_the_wrong_parity_breaks_the_commitment() {
    let mut generator = SeededGenerator::new(0x0717);
    let mut spend = form_spends::taproot_script_path(&mut generator, &[]);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[2][0] ^= 0x01);

    let verdict = spend.verdict();

    assert_eq!(verdict, refused(ScriptError::WitnessProgramMismatch));
}

#[test]
fn breaking_control_block_of_a_wrong_size_is_refused_with_its_size() {
    let mut generator = SeededGenerator::new(0x0718);
    let mut spend = form_spends::taproot_script_path(&mut generator, &[]);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[2].push(0x00));

    let verdict = spend.verdict();

    assert_eq!(verdict, refused(ScriptError::TaprootWrongControlSize));
}

#[test]
fn breaking_schnorr_signature_sizes_and_hash_types_are_refused_exactly() {
    let mut generator = SeededGenerator::new(0x0719);
    let spend = form_spends::taproot_key_path(&mut generator);
    let mut short = spend.clone();
    short.transaction.inputs[0]
        .witness
        .edit(|items| items[0].pop());
    let mut explicit_default = spend.clone();
    explicit_default.transaction.inputs[0]
        .witness
        .edit(|items| items[0].push(0x00));
    let mut undefined = spend;
    undefined.transaction.inputs[0]
        .witness
        .edit(|items| items[0].push(0x04));

    assert_eq!(short.verdict(), refused(ScriptError::SchnorrSignatureSize));
    assert_eq!(
        explicit_default.verdict(),
        refused(ScriptError::SchnorrSignatureHashType)
    );
    assert_eq!(
        undefined.verdict(),
        refused(ScriptError::SchnorrSignatureHashType)
    );
}

/// BIP342: an empty signature does not abort `OP_CHECKSIG`, it pushes false.
#[test]
fn breaking_empty_tapscript_signature_ends_the_script_false() {
    let mut generator = SeededGenerator::new(0x071a);
    let mut spend = form_spends::taproot_script_path(&mut generator, &[]);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[0].clear());

    assert_eq!(spend.verdict(), refused(ScriptError::EvalFalse));
}

#[test]
fn breaking_the_errors_of_the_caller_are_reported_as_such() {
    let mut generator = SeededGenerator::new(0x071b);
    let spend = form_spends::witness_key_hash(&mut generator);

    let missing_input = spend.verdict_on(1, ScriptFlags::POST_TAPROOT);
    let missing_coin = TransactionDigests::new(&spend.transaction, &[]);

    assert_eq!(
        missing_input,
        Err(InputError::InputIndexOutOfRange {
            input_index: 1,
            input_count: 1
        })
    );
    assert_eq!(
        missing_coin.err(),
        Some(SignatureHashError::SpentOutputCountMismatch {
            input_count: 1,
            spent_output_count: 0
        })
    );
}

/// Any other shape is left to the interpreter, never refused here.
#[test]
fn neutral_any_other_shape_is_not_covered() {
    let mut generator = SeededGenerator::new(0x071c);
    let mut extra_witness_item = form_spends::witness_key_hash(&mut generator);
    extra_witness_item.transaction.inputs[0]
        .witness
        .edit(|items| items.push(vec![0x01]));
    let mut legacy_with_witness = form_spends::pay_to_key_hash(&mut generator);
    legacy_with_witness.transaction.inputs[0].witness = Witness::from_items(vec![vec![0x01]]);
    let mut non_standard = form_spends::witness_key_hash(&mut generator);
    non_standard.spent_outputs[0].script_pubkey = vec![0x51];

    assert_eq!(coverage(&extra_witness_item), Coverage::NotCovered);
    assert_eq!(coverage(&legacy_with_witness), Coverage::NotCovered);
    assert_eq!(coverage(&non_standard), Coverage::NotCovered);
}

/// The envelope never executes: whatever it pushes, the spend verifies as long as the
/// leaf it commits to is the one signed.
#[test]
fn neutral_envelope_content_does_not_change_the_verdict() {
    let mut generator = SeededGenerator::new(0x071d);
    let mut long_envelope = vec![0x00, 0x63];
    for _ in 0..4 {
        long_envelope.extend_from_slice(&[0x4d, 0x08, 0x02]);
        long_envelope.extend_from_slice(&[0x61; 520]);
    }
    long_envelope.push(0x68);

    let spend = form_spends::taproot_script_path(&mut generator, &long_envelope);

    assert_eq!(
        coverage(&spend),
        Coverage::Verified(Template::TapscriptEnvelope)
    );
}

#[test]
fn inverse_restoring_a_tampered_signature_verifies_again() {
    let mut generator = SeededGenerator::new(0x071e);
    let original = form_spends::pay_to_key_hash(&mut generator);
    let mut tampered = original.clone();
    tampered.transaction.inputs[0].script_sig[10] ^= 0x01;
    let mut restored = tampered.clone();
    restored.transaction.inputs[0].script_sig[10] ^= 0x01;

    assert!(tampered.verdict().is_err());
    assert_eq!(restored.verdict(), original.verdict());
    assert_eq!(
        coverage(&restored),
        Coverage::Verified(Template::EcdsaSingleKey)
    );
}

/// `OP_CHECKMULTISIG` takes the signatures in key order: swapping them fails.
#[test]
fn inverse_multisig_signatures_out_of_key_order_fail() {
    let mut generator = SeededGenerator::new(0x071f);
    let in_order = form_spends::witness_multisig(&mut generator, [0, 1]);
    let mut swapped = in_order.clone();
    swapped.transaction.inputs[0]
        .witness
        .edit(|items| items.swap(1, 2));

    assert_eq!(
        coverage(&in_order),
        Coverage::Verified(Template::EcdsaMultisig)
    );
    assert_eq!(swapped.verdict(), refused(ScriptError::EvalFalse));
}

/// The last key and the last signature are tried first: the signatures of keys 1 and 2 cost three
/// attempts (the signature of key 2 is tried against key 3 first), those of keys 1 and 3 three,
/// those of keys 2 and 3 two.
#[test]
fn derived_a_multisig_tries_the_last_key_first() {
    let mut generator = SeededGenerator::new(0x0720);
    let cases = [([0, 1], 3), ([0, 2], 3), ([1, 2], 2)];

    for (signers, expected_attempts) in cases {
        let spend = form_spends::witness_multisig(&mut generator, signers);

        let verdict = spend.verdict().unwrap();

        assert_eq!(
            verdict.work.ecdsa_verifications, expected_attempts,
            "{signers:?}"
        );
        assert_eq!(verdict.work.signature_hashes, 1, "one hash type, one hash");
    }
}

#[test]
fn derived_each_form_reports_its_work() {
    for (name, spend, template) in checked_spends() {
        let work = spend.verdict().unwrap().work;

        let expected_schnorr = u64::from(matches!(
            template,
            Template::SchnorrKeyPath | Template::TapscriptSingleKey | Template::TapscriptEnvelope
        ));
        assert_eq!(work.schnorr_verifications, expected_schnorr, "{name}");
        assert!(work.signature_hash_compressions > 0, "{name}");
    }
}

const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_GREATERTHANOREQUAL: u8 = 0xa2;
const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_2: u8 = 0x52;

fn key_of(keypair: &secp256k1::Keypair) -> Vec<u8> {
    form_spends::push(&form_signing::x_only_key(keypair))
}

/// `<k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... OP_2 <comparison>`.
fn threshold_leaf(keypairs: &[secp256k1::Keypair], comparison: u8) -> Vec<u8> {
    threshold_leaf_of(keypairs, OP_2, comparison)
}

/// `<k1> OP_CHECKSIGVERIFY ... <kn> OP_CHECKSIG`.
fn all_keys_leaf(keypairs: &[secp256k1::Keypair]) -> Vec<u8> {
    let mut script = Vec::new();
    for (position, keypair) in keypairs.iter().enumerate() {
        script.extend(key_of(keypair));
        let is_last = position + 1 == keypairs.len();
        script.push(if is_last {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGVERIFY
        });
    }
    script
}

/// `<key> OP_CHECKSIG OP_IF <data> OP_ENDIF`.
fn commitment_leaf(keypair: &secp256k1::Keypair, data: &[u8]) -> Vec<u8> {
    let mut script = key_of(keypair);
    script.extend_from_slice(&[OP_CHECKSIG, OP_IF]);
    script.extend(form_spends::push(data));
    script.push(OP_ENDIF);
    script
}

#[test]
fn passing_multi_key_tapscript_leaves_verify() {
    let mut generator = SeededGenerator::new(0x0730);
    let keys = form_spends::keypairs(&mut generator, 3);
    let two_of_three = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_NUMEQUAL),
        &[Some(keys[0]), None, Some(keys[2])],
    );
    let at_least_two = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_GREATERTHANOREQUAL),
        &[Some(keys[0]), Some(keys[1]), Some(keys[2])],
    );
    let all_keys = form_spends::taproot_leaf_spend(
        &mut generator,
        all_keys_leaf(&keys),
        &[Some(keys[0]), Some(keys[1]), Some(keys[2])],
    );
    let commitment = form_spends::taproot_leaf_spend(
        &mut generator,
        commitment_leaf(&keys[0], &[0x42; 32]),
        &[Some(keys[0])],
    );

    assert_eq!(
        coverage(&two_of_three),
        Coverage::Verified(Template::TapscriptThreshold)
    );
    assert_eq!(
        coverage(&at_least_two),
        Coverage::Verified(Template::TapscriptThreshold)
    );
    assert_eq!(
        coverage(&all_keys),
        Coverage::Verified(Template::TapscriptAllKeys)
    );
    assert_eq!(
        coverage(&commitment),
        Coverage::Verified(Template::TapscriptCommitment)
    );
}

#[test]
fn breaking_the_leaves_of_several_keys_are_refused_with_the_exact_error() {
    let mut generator = SeededGenerator::new(0x0731);
    let keys = form_spends::keypairs(&mut generator, 3);
    let one_of_two_needed = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_NUMEQUAL),
        &[Some(keys[0]), None, None],
    );
    let wrong_signer = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_NUMEQUAL),
        &[Some(keys[0]), Some(keys[0]), None],
    );
    let missing_verify_signature = form_spends::taproot_leaf_spend(
        &mut generator,
        all_keys_leaf(&keys),
        &[Some(keys[0]), None, Some(keys[2])],
    );
    let unsigned_commitment = form_spends::taproot_leaf_spend(
        &mut generator,
        commitment_leaf(&keys[0], &[0x42; 32]),
        &[None],
    );
    let false_commitment = form_spends::taproot_leaf_spend(
        &mut generator,
        commitment_leaf(&keys[0], &[0x00; 4]),
        &[Some(keys[0])],
    );

    assert_eq!(one_of_two_needed.verdict(), refused(ScriptError::EvalFalse));
    assert_eq!(
        wrong_signer.verdict(),
        refused(ScriptError::SchnorrSignature)
    );
    assert_eq!(
        missing_verify_signature.verdict(),
        refused(ScriptError::CheckSigVerify)
    );
    assert_eq!(
        unsigned_commitment.verdict(),
        refused(ScriptError::CleanStack)
    );
    assert_eq!(false_commitment.verdict(), refused(ScriptError::EvalFalse));
}

/// A stack with one element too many would leave it there, which is refused: that is for the
/// interpreter to say.
#[test]
fn neutral_extra_witness_element_is_left_to_the_interpreter() {
    let mut generator = SeededGenerator::new(0x0732);
    let keys = form_spends::keypairs(&mut generator, 3);
    let mut spend = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_NUMEQUAL),
        &[Some(keys[0]), None, Some(keys[2])],
    );
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items.insert(0, vec![0x01]));

    assert_eq!(coverage(&spend), Coverage::NotCovered);
}

/// Only non-empty signatures are verified: a 2-of-3 with one empty costs two.
#[test]
fn derived_threshold_verifies_only_the_signatures_present() {
    let mut generator = SeededGenerator::new(0x0733);
    let keys = form_spends::keypairs(&mut generator, 3);
    let spend = form_spends::taproot_leaf_spend(
        &mut generator,
        threshold_leaf(&keys, OP_NUMEQUAL),
        &[None, Some(keys[1]), Some(keys[2])],
    );

    let work = spend.verdict().unwrap().work;

    assert_eq!(work.schnorr_verifications, 2);
}

/// The most elements the stack holds.
const MAX_STACK_SIZE: usize = 1000;
/// The longest script before tapscript.
const MAX_SCRIPT_SIZE_BYTES: usize = 10_000;
/// `OP_1`, `OP_0`, `OP_PUSHDATA2`.
const OP_1: u8 = 0x51;
const OP_0: u8 = 0x00;
const OP_PUSHDATA2: u8 = 0x4d;

/// `<k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... <threshold_opcode> <comparison>`.
fn threshold_leaf_of(
    keypairs: &[secp256k1::Keypair],
    threshold_opcode: u8,
    comparison: u8,
) -> Vec<u8> {
    let mut script = Vec::new();
    for (position, keypair) in keypairs.iter().enumerate() {
        script.extend(key_of(keypair));
        let opcode = if position == 0 {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGADD
        };
        script.push(opcode);
    }
    script.extend_from_slice(&[threshold_opcode, comparison]);
    script
}

/// An all-keys leaf of `key_count` times one key, every key signing.
fn all_keys_spend(generator: &mut SeededGenerator, key_count: usize) -> Spend {
    let signer = form_spends::keypairs(generator, 1)[0];
    let keys = vec![signer; key_count];
    let signers = vec![Some(signer); key_count];
    form_spends::taproot_leaf_spend(generator, all_keys_leaf(&keys), &signers)
}

/// A leaf of 1,000 keys pushes its first key on 1,000 signatures, and fails there; with 1,001
/// keys, the witness stack itself is too high.
#[test]
fn breaking_tapscript_leaf_of_a_thousand_keys_is_never_verified() {
    let mut generator = SeededGenerator::new(0x0740);
    let thousand_keys = all_keys_spend(&mut generator, MAX_STACK_SIZE);
    let thousand_and_one_keys = all_keys_spend(&mut generator, MAX_STACK_SIZE + 1);

    assert_eq!(thousand_keys.verdict(), refused(ScriptError::StackSize));
    assert_eq!(
        thousand_and_one_keys.verdict(),
        refused(ScriptError::StackSize)
    );
}

/// The cheapest form of such a leaf: a threshold of 1 among 1,000 keys, signed once. It weighs
/// 35,000 units, so that a miner could put it in a block.
#[test]
fn breaking_threshold_leaf_of_a_thousand_keys_with_one_signature_is_never_verified() {
    let mut generator = SeededGenerator::new(0x0741);
    let signer = form_spends::keypairs(&mut generator, 1)[0];
    let keys = vec![signer; MAX_STACK_SIZE];
    let mut signers = vec![None; MAX_STACK_SIZE];
    signers[0] = Some(signer);
    let leaf = threshold_leaf_of(&keys, OP_1, OP_GREATERTHANOREQUAL);

    let spend = form_spends::taproot_leaf_spend(&mut generator, leaf, &signers);

    assert_eq!(spend.verdict(), refused(ScriptError::StackSize));
}

/// The exact bound: 999 signatures and the first key make 1,000 elements, which are allowed.
#[test]
fn passing_tapscript_leaf_of_999_keys_still_verifies() {
    let mut generator = SeededGenerator::new(0x0742);

    let spend = all_keys_spend(&mut generator, MAX_STACK_SIZE - 1);

    assert_eq!(
        coverage(&spend),
        Coverage::Verified(Template::TapscriptAllKeys)
    );
}

/// The BIP342 validation weight budget is the witness size plus 50, and each non-empty
/// signature spends 50 of it: the largest leaf a template still verifies never runs out.
#[test]
fn derived_validation_weight_budget_outlasts_every_signature_of_the_largest_leaf() {
    const VALIDATION_WEIGHT_OFFSET: usize = 50;
    const VALIDATION_WEIGHT_PER_SIGNATURE: usize = 50;
    let mut generator = SeededGenerator::new(0x0743);
    let spend = all_keys_spend(&mut generator, MAX_STACK_SIZE - 1);
    let witness = &spend.transaction.inputs[0].witness;
    let mut witness_size_bytes = compact_size_bytes(witness.item_count());
    for element in witness.items() {
        witness_size_bytes += compact_size_bytes(element.len()) + element.len();
    }
    let signature_count = witness.item_count() - 2;

    let budget = witness_size_bytes + VALIDATION_WEIGHT_OFFSET;
    let weight_of_the_signatures = signature_count * VALIDATION_WEIGHT_PER_SIGNATURE;

    assert!(
        weight_of_the_signatures < budget,
        "{weight_of_the_signatures} of {budget}"
    );
}

/// The size of a compact size of `value` below 2^16 (the serialization of the witness).
fn compact_size_bytes(value: usize) -> usize {
    const ONE_BYTE_LIMIT: usize = 0xfd;
    if value < ONE_BYTE_LIMIT {
        return 1;
    }
    3
}

/// A P2SH 2-of-2 spend whose script signature starts with `extra_pushes` more elements,
/// the redeem script still last.
fn script_hash_spend_with_leading_pushes(extra_pushes: &[u8]) -> Spend {
    let mut generator = SeededGenerator::new(0x0744);
    let mut spend = form_spends::script_hash_multisig(&mut generator);
    let script_sig = &mut spend.transaction.inputs[0].script_sig;
    let mut longer = extra_pushes.to_vec();
    longer.extend_from_slice(script_sig);
    *script_sig = longer;
    spend
}

/// A scriptSig above the size limit is refused before it is read, whatever the output it spends.
#[test]
fn breaking_a_script_sig_above_the_size_limit_is_refused() {
    let mut padding = Vec::new();
    while padding.len() <= MAX_SCRIPT_SIZE_BYTES {
        padding.push(OP_PUSHDATA2);
        padding.extend_from_slice(&520_u16.to_le_bytes());
        padding.extend_from_slice(&[0x5a; 520]);
    }
    let mut spend = script_hash_spend_with_leading_pushes(&padding);
    spend.spent_outputs[0].script_pubkey[5] ^= 0x01;

    assert_eq!(spend.verdict(), refused(ScriptError::ScriptSize));
}

/// The 1,001st push of a scriptSig overflows the stack.
#[test]
fn breaking_a_script_sig_of_more_than_a_thousand_pushes_is_refused() {
    let spend = script_hash_spend_with_leading_pushes(&[OP_0; MAX_STACK_SIZE + 1]);

    assert_eq!(spend.verdict(), refused(ScriptError::StackSize));
}

/// A thousand pushes are within the limit of the scriptSig: what follows is for the interpreter to
/// say. The hash the output pushes would overflow the stack, and the stack is not the one the
/// multisig expects.
#[test]
fn neutral_a_script_sig_of_a_thousand_pushes_is_left_to_the_interpreter() {
    let spend = script_hash_spend_with_leading_pushes(&[OP_0; MAX_STACK_SIZE - 4]);

    assert_eq!(coverage(&spend), Coverage::NotCovered);
}
