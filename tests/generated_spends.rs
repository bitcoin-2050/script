// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The spends drawn from a seed, for the fuzz targets and the other tests: the signed ones must
//! verify when nothing damaged them, otherwise those tests would only ever see failures, and the
//! format of the fuzz cases must read back what it wrote.

#[path = "support/fuzz_case.rs"]
mod fuzz_case;
#[path = "support/generator.rs"]
mod generator;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/signing.rs"]
mod signing;
#[path = "support/spend_generator.rs"]
mod spend_generator;

#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::{
    InputError, ScriptError, SignatureVerifier, TransactionDigests, VerificationFlag,
    VerificationFlags,
};
use fuzz_case::{FuzzCase, decode_fuzz_case, encode_fuzz_case, flags_of_word, word_of_flags};
use generator::SeededGenerator;
use spend_generator::{GeneratedSpend, generated_spend, mutated};
use transactions::verdict_on;

const DRAWN_SPEND_COUNT: usize = 600;
const DRAW_SEED: u64 = 0x1206;
/// The shapes signed for the transaction as drawn: valid intact under every consensus
/// rule (the lock times and the HTLC refund are drawn to fail half of the time, and the
/// random scripts carry no signature).
const ALWAYS_VALID_SHAPES: [&str; 7] = [
    "p2pk",
    "p2pkh",
    "bare multisig",
    "p2sh multisig",
    "p2wpkh",
    "p2sh-p2wpkh",
    "p2wsh multisig",
];

fn post_taproot_flags() -> VerificationFlags {
    let mut consensus_flags = Vec::new();
    for flag in VerificationFlag::ALL {
        if flag.is_consensus() {
            consensus_flags.push(flag);
        }
    }
    VerificationFlags::new(&consensus_flags).unwrap()
}

fn verdict_of(spend: &GeneratedSpend, flags: VerificationFlags) -> Result<(), InputError> {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    verdict_on(&verifier, &digests, spend.input_index, flags)
}

#[test]
fn passing_every_intact_signed_shape_verifies_under_every_consensus_rule() {
    let mut generator = SeededGenerator::new(DRAW_SEED);
    let mut verified = 0;
    for _ in 0..DRAWN_SPEND_COUNT {
        let spend = generated_spend(&mut generator);
        if !ALWAYS_VALID_SHAPES.contains(&spend.shape) {
            continue;
        }
        assert_eq!(
            verdict_of(&spend, post_taproot_flags()),
            Ok(()),
            "{spend:?}"
        );
        verified += 1;
    }
    assert!(verified > DRAWN_SPEND_COUNT / 2, "{verified}");
}

#[test]
fn breaking_a_byte_flipped_at_the_end_of_the_spending_data_fails_every_signed_shape() {
    let mut generator = SeededGenerator::new(DRAW_SEED);
    for _ in 0..DRAWN_SPEND_COUNT {
        let mut spend = generated_spend(&mut generator);
        if !ALWAYS_VALID_SHAPES.contains(&spend.shape) {
            continue;
        }
        let input = &mut spend.transaction.inputs[spend.input_index];
        // Before the last byte: the last byte of S when a signature ends the data, else
        // a byte of the key or the redeem script, whose hash then no longer matches.
        let flip_before_the_last_byte = |signature_holder: &mut Vec<u8>| {
            let position = signature_holder.len() - 2;
            signature_holder[position] ^= 0x01;
        };
        if input.witness.is_empty() {
            flip_before_the_last_byte(&mut input.script_sig);
        } else {
            let last_signature = input.witness.item_count() - 2;
            input
                .witness
                .edit(|items| flip_before_the_last_byte(&mut items[last_signature]));
        }
        // A P2PKH scriptSig ends with the key, whose hash then fails `OP_EQUALVERIFY`;
        // every other shape ends with a signature or a redeem script, and leaves false.
        let expected_error = if spend.shape == "p2pkh" {
            ScriptError::EqualVerify
        } else {
            ScriptError::EvalFalse
        };
        let result = verdict_of(&spend, post_taproot_flags());
        assert_eq!(result, Err(InputError::Script(expected_error)), "{spend:?}");
    }
}

#[test]
fn neutral_the_draws_are_the_same_on_every_run() {
    let mut first = SeededGenerator::new(DRAW_SEED);
    let mut second = SeededGenerator::new(DRAW_SEED);
    for _ in 0..50 {
        let first_signed = generated_spend(&mut first);
        let first_spend = mutated(&mut first, first_signed);
        let second_signed = generated_spend(&mut second);
        let second_spend = mutated(&mut second, second_signed);
        assert_eq!(first_spend.transaction, second_spend.transaction);
        assert_eq!(first_spend.spent_outputs, second_spend.spent_outputs);
    }
}

#[test]
fn inverse_a_fuzz_case_reads_back_as_written() {
    let mut generator = SeededGenerator::new(DRAW_SEED);
    for case_number in 0..200 {
        let signed = generated_spend(&mut generator);
        let spend = mutated(&mut generator, signed);
        let flag_word = u32::try_from(generator.below(1 << VerificationFlag::ALL.len())).unwrap();
        let case = FuzzCase {
            flags: flags_of_word(flag_word),
            input_index: spend.input_index,
            transaction: spend.transaction,
            spent_outputs: spend.spent_outputs,
        };
        let bytes = encode_fuzz_case(&case).unwrap();
        let read_back = decode_fuzz_case(&bytes).unwrap();
        assert_eq!(read_back.flags, case.flags, "{case_number}");
        assert_eq!(read_back.input_index, case.input_index);
        assert_eq!(read_back.transaction, case.transaction);
        assert_eq!(read_back.spent_outputs, case.spent_outputs);
    }
}

#[test]
fn derived_a_flag_word_always_gives_a_valid_set() {
    for flag_word in [0, u32::MAX, 1 << 8, 1 << 11, (1 << 8) | (1 << 11)] {
        let flags = flags_of_word(flag_word);
        let round_trip = flags_of_word(word_of_flags(flags));
        assert_eq!(round_trip, flags, "{flag_word:#x}");
    }
}
