// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every error says what went wrong and with which values, and is a standard error, so that it goes
//! through `Box<dyn Error>`.

use std::error::Error;

use bitcoin2050_script::sighash::SignatureHashError;
use bitcoin2050_script::taproot::CommitmentError;
use bitcoin2050_script::{
    FlagCombinationError, InputError, ScriptError, ScriptFlagsError, SignatureError,
};

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), *expected_text);
    }
}

#[test]
fn derived_a_signature_refused_says_why() {
    assert_texts(&[
        (
            &SignatureError::MalformedPublicKey,
            "the public key is not a point of the curve",
        ),
        (
            &SignatureError::MalformedEcdsaSignature,
            "the ECDSA signature is not DER",
        ),
        (
            &SignatureError::MalformedXOnlyPublicKey,
            "the 32-byte public key is not the x coordinate of a point of the curve",
        ),
        (
            &SignatureError::Mismatch,
            "the signature does not match the key and the message",
        ),
        (
            &SignatureError::TweakMismatch,
            "the output key is not the internal key tweaked by the commitment",
        ),
        (
            &CommitmentError::ControlBlockSize { size_bytes: 34 },
            "a control block of 34 bytes, not 33 plus a multiple of 32 up to 4129",
        ),
        (
            &CommitmentError::Mismatch,
            "the output key does not commit to the script",
        ),
    ]);
}

#[test]
fn derived_a_signature_hash_that_cannot_be_computed_says_why() {
    assert_texts(&[
        (
            &SignatureHashError::InputIndexOutOfRange {
                input_index: 2,
                input_count: 1,
            },
            "input 2 asked of a transaction of 1 inputs",
        ),
        (
            &SignatureHashError::SpentOutputCountMismatch {
                input_count: 1,
                spent_output_count: 3,
            },
            "3 spent outputs for a transaction of 1 inputs",
        ),
        (
            &SignatureHashError::UndefinedTaprootHashType { hash_type: 4 },
            "hash type 0x04 is not defined for taproot",
        ),
        (
            &SignatureHashError::TaprootSingleWithoutOutput {
                input_index: 2,
                output_count: 1,
            },
            "SIGHASH_SINGLE on input 2 of a transaction of 1 outputs",
        ),
    ]);
}

#[test]
fn derived_rules_that_need_another_say_which() {
    assert_texts(&[
        (
            &FlagCombinationError::CleanStackWithoutWitness,
            "the CLEANSTACK flag needs the WITNESS and P2SH flags",
        ),
        (
            &FlagCombinationError::WitnessWithoutP2sh,
            "the WITNESS flag needs the P2SH flag",
        ),
        (
            &ScriptFlagsError::WitnessWithoutPayToScriptHash,
            "the WITNESS rule needs the P2SH rule",
        ),
    ]);
}

/// An input refused leads to the rule its scripts break; an input that does not exist breaks none.
#[test]
fn derived_an_input_refused_leads_to_the_rule_it_breaks() {
    let refused = InputError::Script(ScriptError::EvalFalse);
    let no_such_input = InputError::InputIndexOutOfRange {
        input_index: 2,
        input_count: 1,
    };

    assert_eq!(
        refused.to_string(),
        format!("invalid input: {}", ScriptError::EvalFalse)
    );
    let source = refused.source().map(ToString::to_string);
    assert_eq!(source, Some(ScriptError::EvalFalse.to_string()));
    assert_eq!(
        no_such_input.to_string(),
        "input 2 asked of a transaction of 1 inputs"
    );
    assert!(no_such_input.source().is_none());
}

/// The coins given are not one for each input: no rule is broken, and the message says how many there are of each.
#[test]
fn derived_a_missing_coin_is_told_apart_from_a_missing_input() {
    let missing_coin = InputError::SpentOutputCount {
        input_count: 2,
        spent_output_count: 1,
    };

    assert_eq!(
        missing_coin.to_string(),
        "the spent outputs are not one for each input: 1 given, for 2 inputs"
    );
    assert!(missing_coin.source().is_none());
}

/// Every error has a sentence of several words, short enough for a line, and not its name again.
#[test]
fn derived_every_script_error_has_a_sentence_for_a_person() {
    for error in ScriptError::ALL {
        let sentence = error.explanation();
        let is_a_sentence = sentence.contains(' ') && !sentence.starts_with(error.name());
        assert!(is_a_sentence, "{}: {sentence}", error.name());
        assert!(
            sentence.len() <= 100,
            "{}: {} characters",
            error.name(),
            sentence.len()
        );
    }
    assert_eq!(
        ScriptError::SignatureNullFail.explanation(),
        ScriptError::EvalFalse.explanation(),
        "the same mistake, under the rules of relay and under those of a block"
    );
}

/// A rule that guards no payment may hold an `OP_RETURN`: whoever wrote it has no coin to look for.
#[test]
fn neutral_the_sentence_of_op_return_is_right_without_a_coin() {
    let sentence = ScriptError::OpReturn.explanation();
    assert!(sentence.contains("`OP_RETURN`"), "{sentence}");
    assert!(!sentence.contains("coin"), "{sentence}");
}
