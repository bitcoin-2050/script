// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Eight spends, each broken in one way or not at all, under ten thousand mixes of the twenty-one flags: a spend fails when the mix holds a flag
//! that its fault breaks, and never otherwise. They are those that nodes check themselves with: a block of before a rule must stay valid, and a
//! block of after it must not pass. Where they come from is in the `NOTICE` file at the root.

#[path = "support/generator.rs"]
mod generator;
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

use bitcoin2050_primitives::Witness;
use bitcoin2050_script::{VerificationFlag, VerificationFlags};
use generator::SeededGenerator;
use script_text::pushed;
use signing::{compressed_key, hash160_of, secret_key};
use spends::{
    SIGHASH_ALL, joined, key_hash_script, legacy_signature, p2sh_output, pay_to_key_script, script,
    segwit_v0_signature, unsigned_spend, witness_v0_output,
};
use taproot_spends::{edit_witness, key_path_spend, keypair};
use transactions::CreditAndSpend;

const MIX_COUNT: usize = 10_000;
/// The hash type that signs the whole of a taproot spend, and is not written.
const SIGHASH_DEFAULT: u8 = 0;
const LOCK_TIME: u32 = 100;
/// The version from which the sequence of an input is a lock.
const VERSION_OF_RELATIVE_LOCKS: i32 = 2;
const SIGNER: u8 = 7;

/// A mix of flags as nodes draw it: those that a flag needs come with it.
fn drawn_flags(generator: &mut SeededGenerator) -> VerificationFlags {
    let bits = generator.next_u64();
    let mut drawn: Vec<VerificationFlag> = VerificationFlag::ALL
        .into_iter()
        .enumerate()
        .filter(|(place, _)| (bits >> place) & 1 == 1)
        .map(|(_, flag)| flag)
        .collect();
    let needs_witness = [VerificationFlag::CleanStack, VerificationFlag::Taproot];
    if needs_witness.iter().any(|flag| drawn.contains(flag)) {
        drawn.push(VerificationFlag::Witness);
    }
    if drawn.contains(&VerificationFlag::Witness) {
        drawn.push(VerificationFlag::P2sh);
    }
    VerificationFlags::new(&drawn).unwrap()
}

/// The spend fails under each mix that holds one of `broken`, and passes under all the others; both happen.
fn check_under_any_flags(pair: &CreditAndSpend, broken: &[VerificationFlag]) {
    let mut generator = SeededGenerator::new(2_050);
    let mut passed_count = 0;
    for _ in 0..MIX_COUNT {
        let flags = drawn_flags(&mut generator);
        let is_broken = broken.iter().any(|flag| flags.contains(*flag));
        let verdict = pair.verify(flags);
        assert_eq!(verdict.is_ok(), !is_broken, "{verdict:?} under {flags:?}");
        passed_count += usize::from(verdict.is_ok());
    }
    assert!(passed_count > 0);
    assert_eq!(passed_count == MIX_COUNT, broken.is_empty());
}

/// A signature with a byte of zero after it, which is no strict DER.
fn spend_with_a_padded_signature() -> CreditAndSpend {
    let signer = secret_key(SIGNER);
    let output = pay_to_key_script(&compressed_key(&signer));
    let mut pair = unsigned_spend(&output);
    let mut signature = legacy_signature(&pair, &signer, &output, SIGHASH_ALL);
    signature.insert(signature.len() - 1, 0);
    pair.spend.inputs[0].script_sig = pushed(&signature);
    pair
}

/// A script whose hash is the right one, and no signature for it.
fn spend_of_a_script_hash_without_its_signature() -> CreditAndSpend {
    let hidden = pay_to_key_script(&compressed_key(&secret_key(SIGNER)));
    let mut pair = unsigned_spend(&p2sh_output(&hidden));
    pair.spend.inputs[0].script_sig = pushed(&hidden);
    pair
}

/// A signed spend of an output locked by `lock_word`, which asks for `asked`: the transaction waits for a hundred.
fn spend_of_a_lock(lock_word: &str, asked: &str) -> CreditAndSpend {
    let signer = secret_key(SIGNER);
    let output = joined(&[
        &script(&format!("{lock_word} DROP")),
        &pay_to_key_script(&compressed_key(&signer)),
    ]);
    let mut pair = unsigned_spend(&output);
    if lock_word == "CHECKSEQUENCEVERIFY" {
        pair.spend.version = VERSION_OF_RELATIVE_LOCKS;
        pair.spend.inputs[0].sequence = LOCK_TIME;
    } else {
        pair.spend.lock_time = LOCK_TIME;
        pair.spend.inputs[0].sequence = 0;
    }
    let signature = legacy_signature(&pair, &signer, &output, SIGHASH_ALL);
    pair.spend.inputs[0].script_sig = joined(&[&pushed(&signature), &script(asked)]);
    pair
}

fn spend_of_a_witness_key() -> CreditAndSpend {
    let signer = secret_key(SIGNER);
    let public_key = compressed_key(&signer);
    let mut pair = unsigned_spend(&witness_v0_output(&hash160_of(&public_key)));
    let script_code = key_hash_script(&public_key);
    let signature = segwit_v0_signature(&pair, &signer, &script_code, SIGHASH_ALL);
    pair.spend.inputs[0].witness = Witness::from_items(vec![signature, public_key]);
    pair
}

#[test]
fn passing_a_spend_without_a_fault_is_valid_under_any_flags() {
    check_under_any_flags(&spend_of_a_witness_key(), &[]);
    let taproot = key_path_spend(&keypair(SIGNER), SIGHASH_DEFAULT, None);
    check_under_any_flags(&taproot, &[]);
}

#[test]
fn breaking_a_signature_that_is_no_strict_der_fails_under_the_flags_that_read_it() {
    let broken = [
        VerificationFlag::DerSignatures,
        VerificationFlag::LowS,
        VerificationFlag::StrictEncoding,
    ];
    check_under_any_flags(&spend_with_a_padded_signature(), &broken);
}

#[test]
fn neutral_the_script_behind_a_hash_counts_from_its_own_flag_on() {
    let pair = spend_of_a_script_hash_without_its_signature();
    check_under_any_flags(&pair, &[VerificationFlag::P2sh]);
}

/// A lock of one more than what the transaction waits for fails under its own flag alone; the right one never does.
#[test]
fn inverse_a_lock_fails_when_it_is_too_long_and_under_its_own_flag() {
    let locks = [
        ("CHECKLOCKTIMEVERIFY", VerificationFlag::CheckLockTimeVerify),
        ("CHECKSEQUENCEVERIFY", VerificationFlag::CheckSequenceVerify),
    ];
    for (lock_word, flag) in locks {
        check_under_any_flags(&spend_of_a_lock(lock_word, "101"), &[flag]);
        check_under_any_flags(&spend_of_a_lock(lock_word, "100"), &[]);
    }
}

#[test]
fn derived_a_witness_lost_or_damaged_counts_from_the_flag_that_reads_it() {
    let mut without_witness = spend_of_a_witness_key();
    without_witness.spend.inputs[0].witness = Witness::default();
    check_under_any_flags(&without_witness, &[VerificationFlag::Witness]);

    let mut damaged = key_path_spend(&keypair(SIGNER), SIGHASH_DEFAULT, None);
    edit_witness(&mut damaged, |items| items[0][63] ^= 1);
    check_under_any_flags(&damaged, &[VerificationFlag::Taproot]);
}
