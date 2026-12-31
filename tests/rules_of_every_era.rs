// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hostile scripts, judged under every set of rules a block of mainnet can have: no script may
//! stop the judge, and the direct way and the interpreter must agree on each (`verdict_on`).
//!
//! `SPENDS` and `SEED` in the environment make a longer campaign.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/hostile_spends.rs"]
mod hostile_spends;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/signing.rs"]
mod signing;
#[path = "support/spends.rs"]
mod spends;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use std::collections::BTreeMap;

use bitcoin2050_script::{ScriptFlags, VerificationFlags};
use generator::SeededGenerator;
use hostile_spends::{Form, RECENT_BLOCKS, hostile_spend, rules_of_every_block};

const DEFAULT_SPENDS: u64 = 20_000;
const DEFAULT_SEED: u64 = 0x2212_2026;

fn environment_number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

/// For each form, the spends that are valid under the rules of a recent block, and all of them.
fn tally_of_hostile_spends() -> BTreeMap<Form, (u64, u64)> {
    let mut draws = SeededGenerator::new(environment_number("SEED", DEFAULT_SEED));
    let sets = rules_of_every_block();
    let mut tally = BTreeMap::new();
    for _ in 0..environment_number("SPENDS", DEFAULT_SPENDS) {
        let (form, pair) = hostile_spend(&mut draws);
        let mut is_valid = false;
        for (position, (_, rules)) in sets.iter().enumerate() {
            let verdict = pair.verify(VerificationFlags::from(*rules));
            is_valid |= verdict.is_ok() && position == RECENT_BLOCKS;
        }
        let counts: &mut (u64, u64) = tally.entry(form).or_default();
        counts.0 += u64::from(is_valid);
        counts.1 += 1;
    }
    tally
}

#[test]
fn breaking_no_hostile_script_stops_the_judge() {
    // Both verdicts are met in every form but garbage, or the campaign would show little.
    for (form, (valid_count, drawn_count)) in tally_of_hostile_spends() {
        assert!(valid_count < drawn_count, "{form:?}");
        assert!(valid_count > 0 || form == Form::Garbage, "{form:?}");
    }
}

/// The five eras and the two exceptions have seven sets of rules, all different.
#[test]
fn derived_every_era_of_mainnet_has_its_own_rules() {
    let sets = rules_of_every_block();

    assert_eq!(sets.len(), 7);
    for (position, (name, rules)) in sets.iter().enumerate() {
        for (other_name, other_rules) in &sets[position + 1..] {
            assert_ne!(rules, other_rules, "{name} and {other_name}");
        }
    }
    assert_eq!(sets[5].1, ScriptFlags::NONE);
}
