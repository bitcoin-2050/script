// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The flags, those of consensus and those of policy apart, the names of the errors, and the test
//! vectors, which must stay those their README names.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{BlockHash, Hash256, Sha256};
use bitcoin2050_script::{
    FlagCombinationError, InputError, ScriptError, ScriptFlags, VerificationFlag, VerificationFlags,
};
use script_text::encode_hex;
use vectors::{SCRIPT_TESTS_JSON, SIGHASH_JSON, TX_INVALID_JSON, TX_VALID_JSON};

/// The name of every flag.
const FLAG_NAMES: [&str; 21] = [
    "P2SH",
    "STRICTENC",
    "DERSIG",
    "LOW_S",
    "NULLDUMMY",
    "SIGPUSHONLY",
    "MINIMALDATA",
    "DISCOURAGE_UPGRADABLE_NOPS",
    "CLEANSTACK",
    "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY",
    "WITNESS",
    "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
    "MINIMALIF",
    "NULLFAIL",
    "WITNESS_PUBKEYTYPE",
    "CONST_SCRIPTCODE",
    "TAPROOT",
    "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
    "DISCOURAGE_OP_SUCCESS",
    "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
];

/// The flags a block enforces.
const CONSENSUS_FLAG_NAMES: [&str; 7] = [
    "P2SH",
    "DERSIG",
    "NULLDUMMY",
    "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY",
    "WITNESS",
    "TAPROOT",
];

/// The SHA-256 of each file of vectors (`tests/data/README.md`).
const VECTOR_FINGERPRINTS: [(&str, &str); 4] = [
    (
        "script_tests.json",
        "ae33396cb90b14bf7b85b3a4ed7dd3aea2b75cb728c4cab673d26cd2baad603f",
    ),
    (
        "sighash.json",
        "52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924",
    ),
    (
        "tx_valid.json",
        "f8a9e275c581aa24650695bd2b1c718d30f948452934accee83cb32331a9a7a0",
    ),
    (
        "tx_invalid.json",
        "0c02ce44ff3a880458f9569a25589315a07f924fcaadac828613d4615776ca52",
    ),
];

#[test]
fn passing_every_flag_alone_is_a_valid_combination_except_the_dependent_ones() {
    for flag in VerificationFlag::ALL {
        let alone = VerificationFlags::new(&[flag]);
        let depends_on_others = matches!(
            flag,
            VerificationFlag::Witness | VerificationFlag::CleanStack
        );
        assert_eq!(alone.is_err(), depends_on_others, "{flag:?}");
    }
}

#[test]
fn breaking_witness_without_p2sh_is_refused() {
    let result = VerificationFlags::new(&[VerificationFlag::Witness]);
    assert_eq!(result, Err(FlagCombinationError::WitnessWithoutP2sh));
}

#[test]
fn breaking_cleanstack_without_witness_is_refused() {
    let result = VerificationFlags::new(&[VerificationFlag::P2sh, VerificationFlag::CleanStack]);
    assert_eq!(result, Err(FlagCombinationError::CleanStackWithoutWitness));
}

#[test]
fn neutral_policy_flags_never_come_from_a_block() {
    let ordinary_hash = BlockHash::from_hash(Hash256::from_bytes([0x42; 32]));
    for height in [0, 363_725, 481_824, 900_000] {
        let block_rules =
            ScriptFlags::for_block(Network::Mainnet, BlockHeight::new(height), &ordinary_hash);
        let flags = VerificationFlags::from(block_rules);
        for flag in VerificationFlag::ALL {
            if flags.contains(flag) {
                assert!(flag.is_consensus(), "{flag:?} at {height}");
            }
        }
    }
}

#[test]
fn inverse_removing_then_adding_a_flag_gives_the_same_set() {
    let every_consensus_flag = VerificationFlags::from(ScriptFlags::POST_TAPROOT);
    for flag in [
        VerificationFlag::Taproot,
        VerificationFlag::NullDummy,
        VerificationFlag::DerSignatures,
    ] {
        let removed = every_consensus_flag.without(flag).unwrap();
        assert!(!removed.contains(flag));
        assert_eq!(removed.with(flag).unwrap(), every_consensus_flag);
    }
}

#[test]
fn neutral_adding_a_flag_already_present_changes_nothing() {
    let every_consensus_flag = VerificationFlags::from(ScriptFlags::POST_TAPROOT);
    for flag in VerificationFlag::ALL {
        if !every_consensus_flag.contains(flag) {
            continue;
        }
        assert_eq!(
            every_consensus_flag.with(flag),
            Ok(every_consensus_flag),
            "{flag:?}"
        );
    }
}

#[test]
fn derived_every_flag_has_the_name_of_the_vectors() {
    let names: Vec<&str> = VerificationFlag::ALL
        .iter()
        .map(|flag| flag.name())
        .collect();
    assert_eq!(names, FLAG_NAMES);
}

#[test]
fn derived_the_consensus_flags_are_those_of_a_block() {
    let mut consensus_names: Vec<&str> = Vec::new();
    for flag in VerificationFlag::ALL {
        if flag.is_consensus() {
            consensus_names.push(flag.name());
        }
    }
    assert_eq!(consensus_names, CONSENSUS_FLAG_NAMES);
    let post_taproot = VerificationFlags::from(ScriptFlags::POST_TAPROOT);
    for flag in VerificationFlag::ALL {
        assert_eq!(post_taproot.contains(flag), flag.is_consensus(), "{flag:?}");
    }
}

#[test]
fn derived_every_error_has_its_own_name() {
    let mut names: Vec<&str> = ScriptError::ALL.iter().map(|error| error.name()).collect();
    let count = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), count);
}

#[test]
fn derived_an_error_displays_its_name_or_the_wrong_call() {
    assert_eq!(
        ScriptError::EvalFalse.to_string(),
        "script error EVAL_FALSE"
    );
    let invalid_input = InputError::Script(ScriptError::SignatureNullDummy);
    assert_eq!(
        invalid_input.to_string(),
        "invalid input: script error SIG_NULLDUMMY"
    );
    let wrong_call = InputError::InputIndexOutOfRange {
        input_index: 3,
        input_count: 2,
    };
    assert_eq!(
        wrong_call.to_string(),
        "input 3 asked of a transaction of 2 inputs"
    );
}

#[test]
fn derived_the_vectors_are_the_files_their_readme_names() {
    let contents = [
        SCRIPT_TESTS_JSON,
        SIGHASH_JSON,
        TX_VALID_JSON,
        TX_INVALID_JSON,
    ];
    for ((file_name, expected_fingerprint), content) in VECTOR_FINGERPRINTS.iter().zip(contents) {
        let fingerprint = encode_hex(&Sha256::digest(content.as_bytes()));
        assert_eq!(fingerprint, *expected_fingerprint, "{file_name}");
    }
}

/// The standard flags are a set a caller could make, all the rules of consensus in it.
#[test]
fn derived_the_standard_flags_are_every_flag_but_one() {
    let mut flags = VerificationFlag::ALL.to_vec();
    flags.retain(|flag| *flag != VerificationFlag::SignaturePushOnly);

    assert_eq!(
        VerificationFlags::new(&flags),
        Ok(VerificationFlags::STANDARD)
    );
    for flag in VerificationFlag::ALL {
        assert!(!flag.is_consensus() || VerificationFlags::STANDARD.contains(flag));
    }
}
