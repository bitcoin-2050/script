// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Transactions drawn from a seed, and the same ones as rust-bitcoin reads them.

#![allow(
    dead_code,
    reason = "each user of the transactions uses a different part of the support"
)]

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};

use super::generator::SeededGenerator;

/// A transaction with `input_count` inputs and `output_count` outputs, random outpoints,
/// sequences, values and scripts, and empty script signatures and witnesses.
pub(crate) fn random_transaction(
    generator: &mut SeededGenerator,
    input_count: usize,
    output_count: usize,
) -> Transaction {
    let mut inputs = Vec::new();
    for _ in 0..input_count {
        inputs.push(TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(generator.bytes::<32>())),
                output_index: u32::try_from(generator.below(4)).unwrap(),
            },
            script_sig: Vec::new(),
            sequence: u32::try_from(generator.below(u64::from(u32::MAX))).unwrap(),
            witness: Witness::default(),
        });
    }
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let script_length = usize::try_from(generator.below(40)).unwrap();
        outputs.push(TransactionOutput {
            value: SerializedAmount(i64::try_from(generator.below(2_100_000_000_000_000)).unwrap()),
            script_pubkey: generator.byte_vector(script_length).into(),
        });
    }
    Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: u32::try_from(generator.below(1_000_000)).unwrap(),
    }
}

/// The same transaction as rust-bitcoin reads it.
pub(crate) fn as_rust_bitcoin(transaction: &Transaction) -> bitcoin::Transaction {
    let encoding = transaction.encode(TransactionEncoding::WithWitness);
    bitcoin::consensus::deserialize(&encoding).unwrap()
}
