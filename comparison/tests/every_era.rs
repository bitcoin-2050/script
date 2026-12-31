// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The spends everybody writes, and the known scripts and transactions, judged by both engines under
//! the rules of every block since the first, not of the last ones only.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stdout,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/generator.rs"]
mod generator;
#[path = "../../tests/support/hostile_spends.rs"]
mod hostile_spends;
#[path = "../../tests/support/script_text.rs"]
mod script_text;
#[path = "../../tests/support/signing.rs"]
mod signing;
#[path = "../../tests/support/spend_generator.rs"]
mod spend_generator;
#[path = "../../tests/support/spends.rs"]
mod spends;
#[path = "../../tests/support/taproot_spends.rs"]
mod taproot_spends;
#[path = "../../tests/support/transactions.rs"]
mod transactions;
#[path = "../../tests/support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::{Transaction, TransactionEncoding};
use bitcoin2050_script::{SignatureVerifier, SpentOutput, TransactionDigests, verify_input};
use bitcoin2050_script_comparison::reference::PreparedTransaction;
use generator::SeededGenerator;
use hostile_spends::rules_of_every_block;
use spend_generator::{generated_spend, mutated};
use transactions::{credit_and_spend, decode_transaction, spent_outputs_in_input_order};
use vectors::{TX_INVALID_JSON, TX_VALID_JSON, script_test_cases, transaction_test_cases};

/// Spends drawn, and what they are drawn from.
const GENERATED_SPENDS: usize = 10_000;
const SEED: u64 = 0x1205;
const BAD_TRANSACTION_MARKER: &str = "BADTX";

#[derive(Debug, Default)]
struct Tally {
    valid: u64,
    invalid: u64,
    not_judged: u64,
    disagreements: Vec<String>,
}

impl Tally {
    fn compare_under_every_rules(
        &mut self,
        transaction: &Transaction,
        spent_outputs: &[SpentOutput],
        input_index: usize,
        name: &str,
    ) {
        let verifier = SignatureVerifier::new();
        let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let Some(reference) = PreparedTransaction::new(&bytes, spent_outputs) else {
            self.not_judged += 1;
            return;
        };
        for (block, rules) in rules_of_every_block() {
            let ours = verify_input(&verifier, &digests, input_index, rules);
            self.count(ours.is_ok(), reference.is_valid(input_index, rules), || {
                format!("{name}, {block}: {ours:?} here")
            });
        }
    }

    fn count(&mut self, ours: bool, reference: Option<bool>, describe: impl Fn() -> String) {
        match reference {
            None => self.not_judged += 1,
            Some(theirs) if theirs != ours => self.disagreements.push(describe()),
            Some(true) => self.valid += 1,
            Some(false) => self.invalid += 1,
        }
    }

    fn assert_agreement(&self, scene: &str) {
        println!(
            "{scene}: {} valid for both, {} invalid for both, {} not judged, {} disagreements",
            self.valid,
            self.invalid,
            self.not_judged,
            self.disagreements.len()
        );
        assert!(self.disagreements.is_empty(), "{:#?}", self.disagreements);
        assert!(self.valid > 0 && self.invalid > 0);
    }
}

#[test]
fn passing_usual_spends_get_the_same_verdict_under_the_rules_of_every_block() {
    let mut generator = SeededGenerator::new(SEED);
    let mut tally = Tally::default();
    for number in 0..GENERATED_SPENDS {
        let intact = generated_spend(&mut generator);
        let spend = mutated(&mut generator, intact);
        let name = format!("spend {number}, {}", spend.shape);
        tally.compare_under_every_rules(
            &spend.transaction,
            &spend.spent_outputs,
            spend.input_index,
            &name,
        );
    }
    tally.assert_agreement("usual spends");
}

#[test]
fn derived_the_known_scripts_get_the_same_verdict_under_the_rules_of_every_block() {
    let mut tally = Tally::default();
    for case in script_test_cases() {
        let pair = credit_and_spend(
            &case.script_pubkey,
            case.amount_sats,
            &case.script_sig,
            &case.witness,
        );
        tally.compare_under_every_rules(&pair.spend, &pair.spent_outputs, 0, &case.text);
    }
    tally.assert_agreement("known scripts");
}

#[test]
fn derived_the_known_transactions_get_the_same_verdict_under_the_rules_of_every_block() {
    let mut tally = Tally::default();
    for json in [TX_VALID_JSON, TX_INVALID_JSON] {
        for case in transaction_test_cases(json) {
            if case.flag_field == BAD_TRANSACTION_MARKER {
                continue;
            }
            let transaction = decode_transaction(&case.transaction_hex);
            let spent_outputs = spent_outputs_in_input_order(&transaction, &case.spent);
            for input_index in 0..transaction.inputs.len() {
                tally.compare_under_every_rules(
                    &transaction,
                    &spent_outputs,
                    input_index,
                    &case.text,
                );
            }
        }
    }
    tally.assert_agreement("known transactions");
}
