// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time to verify the usual inputs, here and in the library nodes run, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml`, under a minute.
//!
//! Both sides do the same work: they read the transaction from its bytes, hash what its inputs
//! share, and verify every signature with the same library of the curve.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a benchmark whose fixed input does not read must stop, not measure nothing"
)]

mod alternated;
#[path = "../../tests/support/generator.rs"]
mod generator;
#[path = "../../tests/support/script_text.rs"]
mod script_text;
#[path = "../../tests/support/signing.rs"]
mod signing;
#[path = "../../tests/support/spend_generator.rs"]
mod spend_generator;
#[path = "../../tests/support/taproot_generator.rs"]
mod taproot_generator;
#[path = "../../tests/support/taproot_spends.rs"]
mod taproot_spends;
#[path = "../../tests/support/transactions.rs"]
mod transactions;
#[path = "../../tests/support/vectors.rs"]
mod vectors;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Witness,
};
use bitcoin2050_script::{
    ScriptFlags, ScriptWriter, SignatureVerifier, SpentOutput, TransactionDigests, verify_input,
};
use bitcoin2050_script_comparison::reference::PreparedTransaction;
use generator::SeededGenerator;
use signing::{compressed_key, secret_key, sign};
use spend_generator::generated_spend;
use taproot_generator::generated_taproot_spend;

const SEED: u64 = 0x1208;
/// The inputs of each line of the table, each in its own transaction.
const INPUT_COUNT: usize = 1_000;
const RULES: ScriptFlags = ScriptFlags::POST_TAPROOT;

/// One input to verify, as a node receives it.
struct SpendToVerify {
    transaction_bytes: Vec<u8>,
    spent_outputs: Vec<SpentOutput>,
    input_index: usize,
}

impl SpendToVerify {
    fn new(transaction: &Transaction, spent_outputs: Vec<SpentOutput>, input_index: usize) -> Self {
        Self {
            transaction_bytes: transaction.encode(TransactionEncoding::WithWitness),
            spent_outputs,
            input_index,
        }
    }

    fn is_valid_with_ours(&self, verifier: &SignatureVerifier) -> bool {
        let transaction = Transaction::decode_exact(&self.transaction_bytes).unwrap();
        let digests = TransactionDigests::new(&transaction, &self.spent_outputs).unwrap();
        verify_input(verifier, &digests, self.input_index, RULES).is_ok()
    }

    fn is_valid_with_the_reference(&self) -> bool {
        let prepared =
            PreparedTransaction::new(&self.transaction_bytes, &self.spent_outputs).unwrap();
        prepared.is_valid(self.input_index, RULES).unwrap()
    }
}

/// The outputs of the slow transaction, of [`SLOW_OUTPUT_SCRIPT_BYTES`] each: one megabyte.
const SLOW_OUTPUT_COUNT: usize = 30_000;
const SLOW_OUTPUT_SCRIPT_BYTES: usize = 24;
/// The signatures that its only input asks to check, each over the whole transaction.
const SLOW_SIGNATURE_COUNT: u8 = 100;
const SIGHASH_ALL: u8 = 1;

/// What a stranger sends to keep a node busy: one megabyte, and an old script that checks a hundred signatures, all of
/// them wrong, then says yes. A verifier that hashes the transaction again for each reads a hundred megabytes.
fn slow_spend() -> SpendToVerify {
    let secret_key = secret_key(5);
    let public_key = compressed_key(&secret_key);
    let mut rule = ScriptWriter::new();
    let mut signatures = ScriptWriter::new();
    for number in 1..=SLOW_SIGNATURE_COUNT {
        rule.push(&public_key).unwrap();
        rule.operation("OP_CHECKSIG")
            .unwrap()
            .operation("OP_DROP")
            .unwrap();
        signatures
            .push(&sign(&secret_key, [number; 32], SIGHASH_ALL))
            .unwrap();
    }
    rule.number(1);
    let output = TransactionOutput {
        value: SerializedAmount(1),
        script_pubkey: vec![0x51; SLOW_OUTPUT_SCRIPT_BYTES].into(),
    };
    let transaction = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: signatures.into_script(),
            sequence: 0,
            witness: Witness::default(),
        }],
        outputs: vec![output; SLOW_OUTPUT_COUNT],
        lock_time: 0,
    };
    let coin = SpentOutput {
        amount_sats: 1,
        script_pubkey: rule.into_script(),
    };
    SpendToVerify::new(&transaction, vec![coin], 0)
}

/// `INPUT_COUNT` valid spends that `draw` gives, the same on every run.
fn valid_spends(
    verifier: &SignatureVerifier,
    mut draw: impl FnMut(&mut SeededGenerator) -> Option<SpendToVerify>,
) -> Vec<SpendToVerify> {
    let mut generator = SeededGenerator::new(SEED);
    let mut spends = Vec::with_capacity(INPUT_COUNT);
    while spends.len() < INPUT_COUNT {
        let spend = draw(&mut generator);
        spends.extend(spend.filter(|spend| spend.is_valid_with_ours(verifier)));
    }
    spends
}

fn spends_before_taproot(verifier: &SignatureVerifier, shape: &str) -> Vec<SpendToVerify> {
    valid_spends(verifier, |generator| {
        let spend = generated_spend(generator);
        (spend.shape == shape)
            .then(|| SpendToVerify::new(&spend.transaction, spend.spent_outputs, spend.input_index))
    })
}

fn taproot_spends_of(verifier: &SignatureVerifier, shape: &str) -> Vec<SpendToVerify> {
    valid_spends(verifier, |generator| {
        let spend = generated_taproot_spend(generator);
        (spend.shape == shape)
            .then(|| SpendToVerify::new(&spend.transaction, spend.spent_outputs, spend.input_index))
    })
}

fn compare_spends(operation: &str, verifier: &SignatureVerifier, spends: &[SpendToVerify]) {
    compare(
        operation,
        || {
            let are_valid = |spend: &SpendToVerify| black_box(spend).is_valid_with_ours(verifier);
            assert!(spends.iter().all(are_valid));
        },
        "C++ library",
        || {
            let are_valid = |spend: &SpendToVerify| black_box(spend).is_valid_with_the_reference();
            assert!(spends.iter().all(are_valid));
        },
    );
}

fn main() {
    let verifier = SignatureVerifier::new();
    print_table_header();
    for (operation, shape) in [
        ("Verify 1,000 P2PKH inputs", "p2pkh"),
        ("Verify 1,000 P2WPKH inputs", "p2wpkh"),
        ("Verify 1,000 P2SH multisig inputs", "p2sh multisig"),
        ("Verify 1,000 P2WSH multisig inputs", "p2wsh multisig"),
        ("Run 1,000 hash time locks (Lightning)", "p2wsh htlc"),
    ] {
        compare_spends(
            operation,
            &verifier,
            &spends_before_taproot(&verifier, shape),
        );
    }
    for (operation, shape) in [
        ("Verify 1,000 taproot inputs, key path", "key path"),
        ("Verify 1,000 taproot inputs, script path", "single key"),
    ] {
        compare_spends(operation, &verifier, &taproot_spends_of(&verifier, shape));
    }
    compare_spends(
        "Verify a transaction of 1 MB made to be slow",
        &verifier,
        &[slow_spend()],
    );
}
