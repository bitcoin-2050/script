// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The refusals that a wallet or an exchange meets, one by one: the table of the README, on the kinds of address
//! that people use.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Witness, hex,
};
use bitcoin2050_script::{
    InputError, ScriptError, ScriptFlags, SignatureVerifier, SpentOutput, TransactionDigests,
    VerificationFlags, verify_input, verify_input_with_flags,
};

/// The signed transaction of BIP143, for an output `bc1q…`, and the output that its second input spends.
const SIGNED: &str = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000\
494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c04\
89bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a01000000\
00ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee\
7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a02\
20573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0a\
d253f62fc70f07aeee635711000000";
const OLD_COIN: &str = "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac";
const OLD_COIN_SATS: u64 = 625_000_000;
const SEGWIT_COIN: &str = "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1";
const SEGWIT_COIN_SATS: u64 = 600_000_000;
/// The x coordinate of the generator of the curve: a public key that everybody knows.
const TAPROOT_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn coin(amount_sats: u64, script_pubkey: &str) -> SpentOutput {
    SpentOutput {
        amount_sats,
        script_pubkey: hex::decode(script_pubkey).unwrap(),
    }
}

/// The verdict on an input of `transaction`, by the rules of a block, then by those of relay.
fn verdicts(
    transaction: &Transaction,
    coins: &[SpentOutput],
    input: usize,
) -> [Result<(), InputError>; 2] {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(transaction, coins).unwrap();
    [
        verify_input(&verifier, &digests, input, ScriptFlags::POST_TAPROOT),
        verify_input_with_flags(&verifier, &digests, input, VerificationFlags::STANDARD),
    ]
}

/// The verdicts on the BIP143 transaction, once `change` changed it or the coins that it spends.
fn verdicts_after(
    input: usize,
    change: impl FnOnce(&mut Transaction, &mut [SpentOutput; 2]),
) -> [Result<(), InputError>; 2] {
    let mut transaction = Transaction::decode_exact(&hex::decode(SIGNED).unwrap()).unwrap();
    let mut coins = [
        coin(OLD_COIN_SATS, OLD_COIN),
        coin(SEGWIT_COIN_SATS, SEGWIT_COIN),
    ];
    change(&mut transaction, &mut coins);
    verdicts(&transaction, &coins, input)
}

/// The verdict of a block on a transaction of one input, with `script_sig` and `witness`.
fn verdict_on_one_input(
    script_pubkey: &str,
    script_sig: Vec<u8>,
    witness: Witness,
) -> Result<(), InputError> {
    let transaction = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: u32::MAX,
            witness,
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(1_000),
            script_pubkey: hex::decode(SEGWIT_COIN).unwrap().into(),
        }],
        lock_time: 0,
    };
    verdicts(&transaction, &[coin(2_000, script_pubkey)], 0)[0]
}

fn refused(error: ScriptError) -> Result<(), InputError> {
    Err(InputError::Script(error))
}

#[test]
fn passing_the_transaction_signed_is_accepted() {
    for input in [0, 1] {
        assert_eq!(verdicts_after(input, |_, _| {}), [Ok(()), Ok(())]);
    }
}

/// One satoshi more to the first person paid, after the signature.
#[test]
fn breaking_an_output_changed_makes_the_signature_wrong() {
    for input in [0, 1] {
        let after = verdicts_after(input, |transaction, _| {
            transaction.outputs[0].value.0 += 1;
        });
        assert_eq!(
            after,
            [
                refused(ScriptError::EvalFalse),
                refused(ScriptError::SignatureNullFail)
            ],
            "input {input}"
        );
    }
}

/// Whoever lies on the amount of an old coin is not found out by its signature; on a segwit one, they are.
#[test]
fn derived_an_old_signature_does_not_cover_the_amount_of_its_coin() {
    let on_the_old_coin = verdicts_after(0, |_, coins| coins[0].amount_sats += 1);
    let on_the_segwit_coin = verdicts_after(1, |_, coins| coins[1].amount_sats += 1);

    assert_eq!(on_the_old_coin, [Ok(()), Ok(())]);
    assert_eq!(on_the_segwit_coin[0], refused(ScriptError::EvalFalse));
}

#[test]
fn breaking_a_wrong_taproot_signature_has_a_name_of_its_own() {
    let signature = Witness::from_items([[1; 64]]);

    let verdict = verdict_on_one_input(&format!("5120{TAPROOT_KEY}"), Vec::new(), signature);

    assert_eq!(verdict, refused(ScriptError::SchnorrSignature));
}

#[test]
fn breaking_a_key_that_is_not_that_of_the_address_is_named() {
    let after = verdicts_after(1, |_, coins| coins[1].script_pubkey[2] ^= 1);

    assert_eq!(after[0], refused(ScriptError::EqualVerify));
}

/// Nobody signed yet: each kind of address says it in its own way.
#[test]
fn inverse_an_input_not_signed_is_refused_by_the_kind_of_its_address() {
    let no_signature =
        |script_pubkey: &str| verdict_on_one_input(script_pubkey, Vec::new(), Witness::default());
    let old_address = format!("76a914{}88ac", &SEGWIT_COIN[4..]);

    assert_eq!(
        no_signature(&old_address),
        refused(ScriptError::InvalidStackOperation)
    );
    assert_eq!(
        no_signature(SEGWIT_COIN),
        refused(ScriptError::WitnessProgramMismatch)
    );
    assert_eq!(
        no_signature(&format!("5120{TAPROOT_KEY}")),
        refused(ScriptError::WitnessProgramWitnessEmpty)
    );
}

/// `OP_CHECKLOCKTIMEVERIFY` asks for block 100, and the transaction says nothing of the time.
#[test]
fn breaking_a_coin_spent_before_its_time_is_named() {
    let locked_until_block_100 = "0164b175";

    let verdict = verdict_on_one_input(locked_until_block_100, vec![0x51], Witness::default());

    assert_eq!(verdict, refused(ScriptError::UnsatisfiedLockTime));
}

/// What the README prints is what the vectors of the network write.
#[test]
fn neutral_the_names_are_those_of_the_table() {
    let named = [
        (ScriptError::EvalFalse, "EVAL_FALSE"),
        (ScriptError::SignatureNullFail, "NULLFAIL"),
        (ScriptError::SchnorrSignature, "SCHNORR_SIG"),
        (ScriptError::EqualVerify, "EQUALVERIFY"),
        (
            ScriptError::InvalidStackOperation,
            "INVALID_STACK_OPERATION",
        ),
        (
            ScriptError::WitnessProgramMismatch,
            "WITNESS_PROGRAM_MISMATCH",
        ),
        (
            ScriptError::WitnessProgramWitnessEmpty,
            "WITNESS_PROGRAM_WITNESS_EMPTY",
        ),
        (ScriptError::UnsatisfiedLockTime, "UNSATISFIED_LOCKTIME"),
    ];
    let readme = include_str!("../README.md");
    for (error, name) in named {
        assert_eq!(error.name(), name);
        assert!(
            readme.contains(&format!("| `{name}` | `{error:?}` |")),
            "{name}"
        );
    }
}
