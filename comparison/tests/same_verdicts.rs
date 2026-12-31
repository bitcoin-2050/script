// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The same verdict as the library nodes run, on every input asked of both. A node that
//! disagrees with the others on one input of one block follows a chain of its own.
//!
//! `SPENDS` and `SEED` in the environment make a longer campaign of drawn spends.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/generator.rs"]
mod generator;
#[path = "../../tests/support/hostile_spends.rs"]
mod hostile_spends;
#[path = "../../tests/support/script_assets.rs"]
mod script_assets;
#[path = "../../tests/support/script_text.rs"]
mod script_text;
#[path = "../../tests/support/signing.rs"]
mod signing;
#[path = "../../tests/support/spend_generator.rs"]
mod spend_generator;
#[path = "../../tests/support/spends.rs"]
mod spends;
#[path = "../../tests/support/taproot_generator.rs"]
mod taproot_generator;
#[path = "../../tests/support/taproot_spends.rs"]
mod taproot_spends;
#[path = "../../tests/support/transactions.rs"]
mod transactions;
#[path = "../../tests/support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::{Transaction, TransactionEncoding};
use bitcoin2050_script::{
    ScriptFlags, SignatureVerifier, SpentOutput, TransactionDigests, verify_input,
};
use bitcoin2050_script_comparison::reference::PreparedTransaction;
use generator::SeededGenerator;
use hostile_spends::{hostile_spend, rules_of_every_block};
use script_assets::{all_block_rules, asset_cases};
use spend_generator::{generated_spend, mutated};
use taproot_generator::generated_taproot_spend;

const DEFAULT_SPENDS: u64 = 20_000;
const DEFAULT_SEED: u64 = 0x2050;

fn environment_number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

/// The input both sides judge.
struct JudgedInput<'spend> {
    transaction: &'spend Transaction,
    spent_outputs: &'spend [SpentOutput],
    input_index: usize,
}

/// How often each verdict was met: a comparison that only meets one shows nothing.
#[derive(Debug, Default)]
struct Tally {
    valid: u64,
    invalid: u64,
}

impl Tally {
    /// Asks both judges, which must agree. `name` tells which input they disagree on.
    fn compare(&mut self, judged: &JudgedInput<'_>, rules: ScriptFlags, name: &str) {
        let JudgedInput {
            transaction,
            spent_outputs,
            input_index,
        } = *judged;
        let verifier = SignatureVerifier::new();
        let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
        let ours = verify_input(&verifier, &digests, input_index, rules);
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let reference = PreparedTransaction::new(&bytes, spent_outputs)
            .and_then(|prepared| prepared.is_valid(input_index, rules));
        assert_eq!(
            Some(ours.is_ok()),
            reference,
            "{name}, under {rules:?}: {ours:?} here"
        );
        if ours.is_ok() {
            self.valid += 1;
        } else {
            self.invalid += 1;
        }
    }

    fn assert_both_verdicts_were_met(&self) {
        assert!(self.valid > 0 && self.invalid > 0, "{self:?}");
    }
}

#[test]
fn passing_usual_spends_intact_or_damaged_get_the_same_verdict() {
    let mut generator = SeededGenerator::new(environment_number("SEED", DEFAULT_SEED));
    let mut tally = Tally::default();
    for number in 0..environment_number("SPENDS", DEFAULT_SPENDS) {
        let intact = generated_spend(&mut generator);
        let spend = mutated(&mut generator, intact);
        let judged = JudgedInput {
            transaction: &spend.transaction,
            spent_outputs: &spend.spent_outputs,
            input_index: spend.input_index,
        };
        let name = format!("spend {number}, {}", spend.shape);
        tally.compare(&judged, ScriptFlags::POST_TAPROOT, &name);
    }
    tally.assert_both_verdicts_were_met();
}

#[test]
fn breaking_hostile_spends_get_the_same_verdict_under_the_rules_of_every_block() {
    let mut generator = SeededGenerator::new(environment_number("SEED", DEFAULT_SEED));
    let every_rules = rules_of_every_block();
    let mut tally = Tally::default();
    for number in 0..environment_number("SPENDS", DEFAULT_SPENDS) {
        let (form, pair) = hostile_spend(&mut generator);
        let judged = JudgedInput {
            transaction: &pair.spend,
            spent_outputs: &pair.spent_outputs,
            input_index: 0,
        };
        for (block, rules) in &every_rules {
            let name = format!("spend {number}, {form:?}, {block}");
            tally.compare(&judged, *rules, &name);
        }
    }
    tally.assert_both_verdicts_were_met();
}

#[test]
fn neutral_taproot_spends_get_the_same_verdict() {
    let mut generator = SeededGenerator::new(environment_number("SEED", DEFAULT_SEED));
    let mut tally = Tally::default();
    for number in 0..environment_number("SPENDS", DEFAULT_SPENDS) {
        let spend = generated_taproot_spend(&mut generator);
        let judged = JudgedInput {
            transaction: &spend.transaction,
            spent_outputs: &spend.spent_outputs,
            input_index: spend.input_index,
        };
        let name = format!("taproot spend {number}, {}", spend.shape);
        tally.compare(&judged, ScriptFlags::POST_TAPROOT, &name);
    }
    tally.assert_both_verdicts_were_met();
}

/// Each case has a side that passes, one that fails, or both: the two judges must tell them apart
/// alike, under every set of rules a block could have.
#[test]
fn inverse_both_sides_of_every_known_case_get_the_same_verdict() {
    let every_rules = all_block_rules();
    let mut tally = Tally::default();
    for case in asset_cases() {
        for scripts in [&case.success, &case.failure].into_iter().flatten() {
            let transaction = case.transaction_with(scripts);
            let judged = JudgedInput {
                transaction: &transaction,
                spent_outputs: &case.spent_outputs,
                input_index: case.input_index,
            };
            for rules in &every_rules {
                tally.compare(&judged, *rules, &case.comment);
            }
        }
    }
    tally.assert_both_verdicts_were_met();
}

#[test]
fn derived_the_reference_reads_what_it_is_given() {
    assert!(PreparedTransaction::new(&[0x01, 0x02], &[]).is_none());
}
