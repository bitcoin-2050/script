// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every case of `tx_valid.json` and `tx_invalid.json` that a script decides:
//!
//! - a valid case passes under every flag except those it excludes, still passes when any flag is
//!   removed, and fails as soon as one excluded flag comes back;
//! - an invalid case fails under its flags, still fails when any flag is added, and passes as soon
//!   as one of its flags is removed.
//!
//! The nine `BADTX` cases break a rule of transactions, not of scripts: they are not judged here.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::{SpentOutput, VerificationFlag, VerificationFlags};
use generator::SeededGenerator;
use transactions::{decode_transaction, spent_outputs_in_input_order, verify_every_input};
use vectors::{TX_INVALID_JSON, TX_VALID_JSON, TransactionTestCase, parse_flag_list};

const VALID_CASE_COUNT: usize = 121;
const INVALID_SCRIPT_CASE_COUNT: usize = 84;
const BAD_TRANSACTION_CASE_COUNT: usize = 9;
const BAD_TRANSACTION_MARKER: &str = "BADTX";
const RANDOM_COMBINATIONS_PER_FLAG: usize = 4;
const RANDOM_COMBINATION_SEED: u64 = 0x1203;

/// A set of flags as a bit mask, one bit per flag in the order of `VerificationFlag::ALL`: the way
/// to complement it.
type FlagMask = u32;

fn bit_of(flag: VerificationFlag) -> FlagMask {
    let position = VerificationFlag::ALL
        .iter()
        .position(|known| *known == flag)
        .unwrap();
    1 << position
}

fn mask_of(flags: &[VerificationFlag]) -> FlagMask {
    flags.iter().fold(0, |mask, flag| mask | bit_of(*flag))
}

fn every_flag_mask() -> FlagMask {
    mask_of(&VerificationFlag::ALL)
}

fn flags_of(mask: FlagMask) -> VerificationFlags {
    let mut flags = Vec::new();
    for flag in VerificationFlag::ALL {
        if mask & bit_of(flag) != 0 {
            flags.push(flag);
        }
    }
    VerificationFlags::new(&flags).unwrap_or_else(|error| panic!("{error:?} for {mask:#x}"))
}

/// Without P2SH, WITNESS goes; without WITNESS, CLEANSTACK goes.
fn trimmed(mut mask: FlagMask) -> FlagMask {
    if mask & bit_of(VerificationFlag::P2sh) == 0 {
        mask &= !bit_of(VerificationFlag::Witness);
    }
    if mask & bit_of(VerificationFlag::Witness) == 0 {
        mask &= !bit_of(VerificationFlag::CleanStack);
    }
    mask
}

/// CLEANSTACK brings WITNESS, and WITNESS brings P2SH.
fn filled(mut mask: FlagMask) -> FlagMask {
    if mask & bit_of(VerificationFlag::CleanStack) != 0 {
        mask |= bit_of(VerificationFlag::Witness);
    }
    if mask & bit_of(VerificationFlag::Witness) != 0 {
        mask |= bit_of(VerificationFlag::P2sh);
    }
    mask
}

/// The set with one flag removed, then trimmed, for each flag whose removal changes it.
fn each_with_one_flag_removed(mask: FlagMask) -> Vec<FlagMask> {
    let mut combinations = Vec::new();
    for flag in VerificationFlag::ALL {
        let reduced = trimmed(mask & !bit_of(flag));
        if reduced != mask && !combinations.contains(&reduced) {
            combinations.push(reduced);
        }
    }
    combinations
}

fn random_mask(generator: &mut SeededGenerator) -> FlagMask {
    let drawn = u32::try_from(generator.below(1 << VerificationFlag::ALL.len())).unwrap();
    drawn & every_flag_mask()
}

struct PreparedCase {
    text: String,
    transaction: Transaction,
    spent_outputs: Vec<SpentOutput>,
    flag_mask: FlagMask,
}

fn prepared(case: &TransactionTestCase) -> PreparedCase {
    let transaction = decode_transaction(&case.transaction_hex);
    let spent_outputs = spent_outputs_in_input_order(&transaction, &case.spent);
    PreparedCase {
        text: case.text.clone(),
        transaction,
        spent_outputs,
        flag_mask: mask_of(&parse_flag_list(&case.flag_field)),
    }
}

impl PreparedCase {
    fn passes(&self, mask: FlagMask) -> bool {
        verify_every_input(&self.transaction, &self.spent_outputs, flags_of(mask)).is_ok()
    }
}

fn valid_cases() -> Vec<PreparedCase> {
    let cases = vectors::transaction_test_cases(TX_VALID_JSON);
    cases.iter().map(prepared).collect()
}

fn invalid_script_cases() -> Vec<PreparedCase> {
    let mut cases = vectors::transaction_test_cases(TX_INVALID_JSON);
    cases.retain(|case| case.flag_field != BAD_TRANSACTION_MARKER);
    cases.iter().map(prepared).collect()
}

#[test]
fn passing_every_valid_case_passes_under_every_flag_but_its_excluded_ones() {
    let cases = valid_cases();
    for case in &cases {
        let mask = every_flag_mask() & !case.flag_mask;
        assert!(case.passes(mask), "{}", case.text);
    }
    assert_eq!(cases.len(), VALID_CASE_COUNT);
}

#[test]
fn breaking_every_invalid_case_fails_under_its_flags() {
    let cases = invalid_script_cases();
    for case in &cases {
        assert!(!case.passes(case.flag_mask), "{}", case.text);
    }
    assert_eq!(cases.len(), INVALID_SCRIPT_CASE_COUNT);
}

#[test]
fn neutral_a_valid_case_stays_valid_with_any_flag_removed() {
    let mut generator = SeededGenerator::new(RANDOM_COMBINATION_SEED);
    for case in &valid_cases() {
        for flag in VerificationFlag::ALL {
            let mask = trimmed(every_flag_mask() & !(case.flag_mask | bit_of(flag)));
            assert!(case.passes(mask), "{flag:?} removed: {}", case.text);
        }
        for _ in 0..RANDOM_COMBINATIONS_PER_FLAG * VerificationFlag::ALL.len() {
            let removed = random_mask(&mut generator);
            let mask = trimmed(every_flag_mask() & !(case.flag_mask | removed));
            assert!(case.passes(mask), "{removed:#x} removed: {}", case.text);
        }
    }
}

#[test]
fn neutral_an_invalid_case_stays_invalid_with_any_flag_added() {
    let mut generator = SeededGenerator::new(RANDOM_COMBINATION_SEED);
    for case in &invalid_script_cases() {
        for flag in VerificationFlag::ALL {
            let mask = filled(case.flag_mask | bit_of(flag));
            assert!(!case.passes(mask), "{flag:?} added: {}", case.text);
        }
        for _ in 0..RANDOM_COMBINATIONS_PER_FLAG * VerificationFlag::ALL.len() {
            let added = random_mask(&mut generator);
            let mask = filled(case.flag_mask | added);
            assert!(!case.passes(mask), "{added:#x} added: {}", case.text);
        }
    }
}

#[test]
fn inverse_a_valid_case_fails_when_any_excluded_flag_comes_back() {
    for case in &valid_cases() {
        for reduced_exclusions in each_with_one_flag_removed(case.flag_mask) {
            let mask = every_flag_mask() & !reduced_exclusions;
            assert!(!case.passes(mask), "{mask:#x}: {}", case.text);
        }
    }
}

#[test]
fn inverse_an_invalid_case_passes_when_any_of_its_flags_is_removed() {
    for case in &invalid_script_cases() {
        for reduced_flags in each_with_one_flag_removed(case.flag_mask) {
            assert!(
                case.passes(reduced_flags),
                "{reduced_flags:#x}: {}",
                case.text
            );
        }
    }
}

#[test]
fn derived_the_bad_transaction_cases_are_the_only_ones_left_out() {
    let cases = vectors::transaction_test_cases(TX_INVALID_JSON);
    let bad_transaction_count = cases
        .iter()
        .filter(|case| case.flag_field == BAD_TRANSACTION_MARKER)
        .count();
    assert_eq!(bad_transaction_count, BAD_TRANSACTION_CASE_COUNT);
    assert_eq!(
        cases.len(),
        INVALID_SCRIPT_CASE_COUNT + BAD_TRANSACTION_CASE_COUNT
    );
}
