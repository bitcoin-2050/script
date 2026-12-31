// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The three signature hashes against those of rust-bitcoin, on transactions drawn from a seed, for
//! every hash type each scheme defines: a difference would be a bug in one of the two.

#[path = "support/generator.rs"]
mod generator;
#[path = "support/random_transactions.rs"]
mod random_transactions;

use bitcoin::hashes::Hash;
use bitcoin::sighash::{Annex, EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{Amount, ScriptBuf, TxOut};
use bitcoin2050_script::{
    SpentOutput,
    sighash::{TaprootExtension, TapscriptLeaf, TransactionDigests, legacy_signature_hash},
};
use generator::SeededGenerator;
use random_transactions::{as_rust_bitcoin, random_transaction};

/// Generated transactions per test: enough to reach every branch many times.
const TRANSACTION_COUNT: u64 = 64;

/// The six ECDSA hash types rust-bitcoin names, and the seven BIP341 ones.
const ECDSA_HASH_TYPES: [EcdsaSighashType; 6] = [
    EcdsaSighashType::All,
    EcdsaSighashType::None,
    EcdsaSighashType::Single,
    EcdsaSighashType::AllPlusAnyoneCanPay,
    EcdsaSighashType::NonePlusAnyoneCanPay,
    EcdsaSighashType::SinglePlusAnyoneCanPay,
];
const TAPROOT_HASH_TYPES: [TapSighashType; 7] = [
    TapSighashType::Default,
    TapSighashType::All,
    TapSighashType::None,
    TapSighashType::Single,
    TapSighashType::AllPlusAnyoneCanPay,
    TapSighashType::NonePlusAnyoneCanPay,
    TapSighashType::SinglePlusAnyoneCanPay,
];

/// Random spent outputs, one per input.
fn spent_outputs(generator: &mut SeededGenerator, count: usize) -> Vec<SpentOutput> {
    (0..count)
        .map(|_| {
            let script_length = usize::try_from(generator.below(40)).unwrap();
            SpentOutput {
                amount_sats: generator.below(2_100_000_000_000_000),
                script_pubkey: generator.byte_vector(script_length),
            }
        })
        .collect()
}

fn as_tx_outs(spent_outputs: &[SpentOutput]) -> Vec<TxOut> {
    spent_outputs
        .iter()
        .map(|spent_output| TxOut {
            value: Amount::from_sat(spent_output.amount_sats),
            script_pubkey: ScriptBuf::from_bytes(spent_output.script_pubkey.clone()),
        })
        .collect()
}

/// First opcode that is not a push (`OP_1NEGATE`), and `OP_CODESEPARATOR`.
const FIRST_NON_PUSH_OPCODE: u8 = 0x4f;
const OP_CODESEPARATOR: u8 = 0xab;

/// A script code that reads to its end and holds no `OP_CODESEPARATOR`. rust-bitcoin keeps a
/// separator, and a script cut inside a push, as they are; consensus drops the first and stops at
/// the second, which the vectors check (`sighash_vectors.rs`).
fn script_code(generator: &mut SeededGenerator) -> Vec<u8> {
    let operation_count = generator.below(12);
    let mut script = Vec::new();
    for _ in 0..operation_count {
        if generator.below(3) == 0 {
            let push_length = generator.below(21);
            script.push(u8::try_from(push_length).unwrap());
            script.extend(generator.byte_vector(usize::try_from(push_length).unwrap()));
            continue;
        }
        let span = u64::from(u8::MAX - FIRST_NON_PUSH_OPCODE) + 1;
        let opcode = FIRST_NON_PUSH_OPCODE + u8::try_from(generator.below(span)).unwrap();
        if opcode != OP_CODESEPARATOR {
            script.push(opcode);
        }
    }
    script
}

#[test]
fn passing_legacy_hashes_equal_rust_bitcoins() {
    let mut generator = SeededGenerator::new(0x0701);
    for _ in 0..TRANSACTION_COUNT {
        let input_count = 1 + usize::try_from(generator.below(4)).unwrap();
        let output_count = usize::try_from(generator.below(4)).unwrap();
        let transaction = random_transaction(&mut generator, input_count, output_count);
        let reference = as_rust_bitcoin(&transaction);
        let cache = SighashCache::new(&reference);
        let script_code = script_code(&mut generator);
        let script = ScriptBuf::from_bytes(script_code.clone());
        for input_index in 0..input_count {
            let hash_type = u32::try_from(generator.below(256)).unwrap();

            let ours = legacy_signature_hash(
                &transaction,
                input_index,
                &script_code,
                i32::try_from(hash_type).unwrap(),
            )
            .unwrap();
            let theirs = cache
                .legacy_signature_hash(input_index, &script, hash_type)
                .unwrap();

            assert_eq!(
                ours.digest,
                theirs.to_byte_array(),
                "hash type {hash_type:#x}"
            );
        }
    }
}

/// `SIGHASH_SINGLE` on an input past the last output signs the number one: an old bug that
/// consensus keeps, and rust-bitcoin too.
#[test]
fn breaking_legacy_single_without_output_signs_the_number_one() {
    let mut generator = SeededGenerator::new(0x0702);
    let transaction = random_transaction(&mut generator, 3, 1);
    let reference = as_rust_bitcoin(&transaction);
    let cache = SighashCache::new(&reference);
    let script = ScriptBuf::from_bytes(vec![0x51]);

    let ours = legacy_signature_hash(&transaction, 2, &[0x51], 0x03).unwrap();
    let theirs = cache.legacy_signature_hash(2, &script, 0x03).unwrap();

    let mut number_one = [0_u8; 32];
    number_one[0] = 1;
    assert_eq!(ours.digest, number_one);
    assert_eq!(theirs.to_byte_array(), number_one);
    assert_eq!(ours.compressions, 0);
}

#[test]
fn passing_bip143_hashes_equal_rust_bitcoins() {
    let mut generator = SeededGenerator::new(0x0703);
    for _ in 0..TRANSACTION_COUNT {
        let input_count = 1 + usize::try_from(generator.below(4)).unwrap();
        let output_count = usize::try_from(generator.below(4)).unwrap();
        let transaction = random_transaction(&mut generator, input_count, output_count);
        let spent = spent_outputs(&mut generator, input_count);
        let digests = TransactionDigests::new(&transaction, &spent).unwrap();
        let reference = as_rust_bitcoin(&transaction);
        let mut cache = SighashCache::new(&reference);
        let script_code = script_code(&mut generator);
        let script = ScriptBuf::from_bytes(script_code.clone());
        for (input_index, spent_output) in spent.iter().enumerate() {
            for hash_type in ECDSA_HASH_TYPES {
                let amount = Amount::from_sat(spent_output.amount_sats);
                let ours = digests
                    .segwit_v0(
                        input_index,
                        &script_code,
                        i32::try_from(hash_type.to_u32()).unwrap(),
                    )
                    .unwrap();
                let theirs = cache
                    .p2wsh_signature_hash(input_index, &script, amount, hash_type)
                    .unwrap();

                assert_eq!(ours.digest, theirs.to_byte_array(), "{hash_type:?}");
            }
        }
    }
}

/// A leaf and an annex for some inputs, nothing for the others.
fn random_extension<'annex>(
    generator: &mut SeededGenerator,
    annex: &'annex [u8],
) -> TaprootExtension<'annex> {
    let has_annex = generator.below(2) == 1;
    let has_leaf = generator.below(2) == 1;
    TaprootExtension {
        annex: has_annex.then_some(annex),
        leaf: has_leaf.then(|| TapscriptLeaf {
            tapleaf_hash: generator.bytes::<32>(),
            code_separator_position: u32::try_from(generator.below(3)).unwrap(),
        }),
    }
}

fn rust_bitcoin_taproot_hash(
    cache: &mut SighashCache<&bitcoin::Transaction>,
    prevouts: &[TxOut],
    input_index: usize,
    extension: &TaprootExtension<'_>,
    hash_type: TapSighashType,
) -> Option<[u8; 32]> {
    let annex = extension.annex.map(|annex| Annex::new(annex).unwrap());
    let leaf = extension.leaf.map(|leaf| {
        (
            TapLeafHash::from_byte_array(leaf.tapleaf_hash),
            leaf.code_separator_position,
        )
    });
    let prevouts = Prevouts::All(prevouts);
    cache
        .taproot_signature_hash(input_index, &prevouts, annex, leaf, hash_type)
        .ok()
        .map(Hash::to_byte_array)
}

#[test]
fn passing_bip341_hashes_equal_rust_bitcoins() {
    let mut generator = SeededGenerator::new(0x0704);
    let annex = [0x50, 0x01, 0x02, 0x03];
    for _ in 0..TRANSACTION_COUNT {
        let input_count = 1 + usize::try_from(generator.below(4)).unwrap();
        let output_count = usize::try_from(generator.below(4)).unwrap();
        let transaction = random_transaction(&mut generator, input_count, output_count);
        let spent = spent_outputs(&mut generator, input_count);
        let digests = TransactionDigests::new(&transaction, &spent).unwrap();
        let reference = as_rust_bitcoin(&transaction);
        let mut cache = SighashCache::new(&reference);
        let prevouts = as_tx_outs(&spent);
        for input_index in 0..input_count {
            let extension = random_extension(&mut generator, &annex);
            for hash_type in TAPROOT_HASH_TYPES {
                let ours = digests
                    .taproot(input_index, hash_type as u8, &extension)
                    .ok()
                    .map(|signature_hash| signature_hash.digest);
                let theirs = rust_bitcoin_taproot_hash(
                    &mut cache,
                    &prevouts,
                    input_index,
                    &extension,
                    hash_type,
                );

                assert_eq!(ours, theirs, "{hash_type:?}, input {input_index}");
            }
        }
    }
}
