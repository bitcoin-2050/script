// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every case of `script_tests.json` gets the verdict of the vector and its exact error, and keeps
//! its verdict when flags are added to a failure or taken from a success.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::{InputError, VerificationFlag, VerificationFlags};
use generator::SeededGenerator;
use transactions::credit_and_spend;
use vectors::{ScriptTestCase, error_named, script_test_cases, script_test_flags};

/// The cases of the file, its five templates left out (`taproot_vectors.rs` builds them).
const VALID_CASE_COUNT: usize = 674;
const INVALID_CASE_COUNT: usize = 558;
/// Sets of flags drawn for each case: enough to vary, few enough for a build without
/// optimisations.
const FLAG_VARIATIONS_PER_CASE: usize = 32;
const FLAG_VARIATION_SEED: u64 = 0x1201;

fn our_result(case: &ScriptTestCase, flags: VerificationFlags) -> Result<(), InputError> {
    let pair = credit_and_spend(
        &case.script_pubkey,
        case.amount_sats,
        &case.script_sig,
        &case.witness,
    );
    pair.verify(flags)
}

#[test]
fn passing_every_valid_case_is_valid() {
    let mut checked = 0;
    for case in script_test_cases() {
        if case.expected_error_name != "OK" {
            continue;
        }
        let flags = script_test_flags(&case.flag_names);
        assert_eq!(our_result(&case, flags), Ok(()), "{}", case.text);
        checked += 1;
    }
    assert_eq!(checked, VALID_CASE_COUNT);
}

#[test]
fn breaking_every_invalid_case_fails_with_its_exact_error() {
    let mut checked = 0;
    for case in script_test_cases() {
        if case.expected_error_name == "OK" {
            continue;
        }
        let expected_error = error_named(&case.expected_error_name);
        let flags = script_test_flags(&case.flag_names);
        let expected = Err(InputError::Script(expected_error));
        assert_eq!(our_result(&case, flags), expected, "{}", case.text);
        checked += 1;
    }
    assert_eq!(checked, INVALID_CASE_COUNT);
}

/// A random set of flags: each one time in two.
fn random_flags(generator: &mut SeededGenerator) -> Vec<VerificationFlag> {
    let mut drawn = Vec::new();
    for flag in VerificationFlag::ALL {
        if generator.one_in(2) {
            drawn.push(flag);
        }
    }
    drawn
}

/// The flags of a variation: fewer flags for a valid case, more for an invalid one.
fn varied_flags(
    case_flags: VerificationFlags,
    drawn: &[VerificationFlag],
    is_valid_case: bool,
) -> Option<VerificationFlags> {
    let mut combined = Vec::new();
    for flag in VerificationFlag::ALL {
        let is_drawn = drawn.contains(&flag);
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
    // Some sets cannot be verified: they are left out.
    VerificationFlags::new(&combined).ok()
}

#[test]
fn neutral_fewer_flags_on_a_valid_case_or_more_on_an_invalid_one_keep_the_verdict() {
    let mut generator = SeededGenerator::new(FLAG_VARIATION_SEED);
    let mut variations = 0;
    for case in script_test_cases() {
        let is_valid_case = case.expected_error_name == "OK";
        let case_flags = script_test_flags(&case.flag_names);
        for _ in 0..FLAG_VARIATIONS_PER_CASE {
            let drawn = random_flags(&mut generator);
            let Some(flags) = varied_flags(case_flags, &drawn, is_valid_case) else {
                continue;
            };
            let result = our_result(&case, flags);
            let is_valid = result == Ok(());
            assert_eq!(is_valid, is_valid_case, "{} under {flags:?}", case.text);
            variations += 1;
        }
    }
    let case_count = VALID_CASE_COUNT + INVALID_CASE_COUNT;
    assert!(variations > case_count * FLAG_VARIATIONS_PER_CASE / 2);
}

#[test]
fn derived_no_case_of_the_file_is_lost() {
    let cases = script_test_cases();
    let valid_count = cases
        .iter()
        .filter(|case| case.expected_error_name == "OK")
        .count();
    assert_eq!(valid_count, VALID_CASE_COUNT);
    assert_eq!(cases.len(), VALID_CASE_COUNT + INVALID_CASE_COUNT);
}
