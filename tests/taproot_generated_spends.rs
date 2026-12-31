// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The taproot spends drawn from a seed (`support/taproot_generator.rs`) verify when nothing
//! damaged them, in every shape: without that, the tests that use them would compare failures only.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_generator.rs"]
mod taproot_generator;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use std::collections::BTreeMap;

use bitcoin2050_script::{SignatureVerifier, TransactionDigests};
use generator::SeededGenerator;
use taproot_generator::{GeneratedTaprootSpend, generated_taproot_spend};
use taproot_spends::taproot_flags;
use transactions::verdict_on;

const DRAWN_SPEND_COUNT: usize = 2_000;
const SHAPE_COUNT: usize = 10;

fn is_valid(spend: &GeneratedTaprootSpend) -> bool {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    let verdict = verdict_on(&verifier, &digests, spend.input_index, taproot_flags());
    verdict == Ok(())
}

/// Valid and drawn spends of each shape.
fn tally_by_shape(seed: u64) -> BTreeMap<&'static str, (usize, usize)> {
    let mut generator = SeededGenerator::new(seed);
    let mut by_shape = BTreeMap::new();
    for _ in 0..DRAWN_SPEND_COUNT {
        let spend = generated_taproot_spend(&mut generator);
        let entry = by_shape.entry(spend.shape).or_insert((0, 0));
        entry.0 += usize::from(is_valid(&spend));
        entry.1 += 1;
    }
    by_shape
}

#[test]
fn passing_every_signed_shape_yields_valid_spends() {
    let by_shape = tally_by_shape(0x1233);
    assert_eq!(by_shape.len(), SHAPE_COUNT, "{by_shape:?}");
    for (shape, (valid, drawn)) in &by_shape {
        assert!(*valid > 0, "{shape}: {valid} valid of {drawn}");
    }
}

#[test]
fn breaking_about_half_the_drawn_spends_are_invalid() {
    let by_shape = tally_by_shape(0x1234);
    let valid: usize = by_shape.values().map(|(valid, _)| valid).sum();
    let invalid = DRAWN_SPEND_COUNT - valid;
    assert!(
        invalid > DRAWN_SPEND_COUNT / 4,
        "{valid} valid, {invalid} invalid"
    );
    assert!(
        valid > DRAWN_SPEND_COUNT / 4,
        "{valid} valid, {invalid} invalid"
    );
}

#[test]
fn neutral_the_same_seed_draws_the_same_spends() {
    let mut first = SeededGenerator::new(0x1235);
    let mut second = SeededGenerator::new(0x1235);
    for _ in 0..50 {
        let first_spend = generated_taproot_spend(&mut first);
        let second_spend = generated_taproot_spend(&mut second);
        assert_eq!(first_spend.transaction, second_spend.transaction);
        assert_eq!(first_spend.spent_outputs, second_spend.spent_outputs);
    }
}

#[test]
fn inverse_another_seed_draws_other_spends() {
    let mut first = SeededGenerator::new(0x1236);
    let mut second = SeededGenerator::new(0x1237);
    let first_spend = generated_taproot_spend(&mut first);
    let second_spend = generated_taproot_spend(&mut second);
    assert_ne!(first_spend.transaction, second_spend.transaction);
}

#[test]
fn derived_every_spent_output_is_a_taproot_output() {
    let mut generator = SeededGenerator::new(0x1238);
    for _ in 0..200 {
        let spend = generated_taproot_spend(&mut generator);
        let script = &spend.spent_outputs[spend.input_index].script_pubkey;
        assert_eq!(script.len(), 34);
        assert_eq!(&script[..2], &[0x51, 0x20]);
    }
}
