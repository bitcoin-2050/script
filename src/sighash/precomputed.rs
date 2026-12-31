// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hashes BIP143 and BIP341 share between the inputs of a transaction, made once per
//! transaction: without them, hashing would grow with the square of the number of inputs (BIP143,
//! "Motivation").

use std::sync::OnceLock;

use bitcoin2050_primitives::Transaction;

use super::SpentOutputs;
use super::serialize::{write_amount, write_outpoint, write_output, write_script};
use crate::hashing::{DIGEST_BYTES, MeteredSha256};

/// The single SHA-256 of the prevouts, sequences and outputs: BIP341 signs them as they
/// are, BIP143 hashes them once more.
#[derive(Debug, Clone, Copy)]
struct SharedHashes {
    prevouts: [u8; DIGEST_BYTES],
    sequences: [u8; DIGEST_BYTES],
    outputs: [u8; DIGEST_BYTES],
    compressions: u64,
}

impl SharedHashes {
    fn new(transaction: &Transaction) -> Self {
        let mut prevouts = MeteredSha256::new();
        let mut sequences = MeteredSha256::new();
        for input in &transaction.inputs {
            write_outpoint(&mut prevouts, &input.previous_output);
            sequences.update(&input.sequence.to_le_bytes());
        }
        let mut outputs = MeteredSha256::new();
        for output in &transaction.outputs {
            write_output(&mut outputs, output);
        }
        let (prevouts, prevout_compressions) = prevouts.finalize();
        let (sequences, sequence_compressions) = sequences.finalize();
        let (outputs, output_compressions) = outputs.finalize();
        Self {
            prevouts,
            sequences,
            outputs,
            compressions: prevout_compressions + sequence_compressions + output_compressions,
        }
    }
}

/// BIP143's `hashPrevouts`, `hashSequence` and `hashOutputs`: double SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SegwitV0Hashes {
    /// Double SHA-256 of every outpoint.
    pub hash_prevouts: [u8; DIGEST_BYTES],
    /// Double SHA-256 of every sequence.
    pub hash_sequence: [u8; DIGEST_BYTES],
    /// Double SHA-256 of every output.
    pub hash_outputs: [u8; DIGEST_BYTES],
    /// SHA-256 compressions of the second passes (the first ones are the shared hashes').
    pub compressions: u64,
}

impl SegwitV0Hashes {
    fn new(shared: &SharedHashes) -> Self {
        let (hash_prevouts, prevout_compressions) = sha256_of_digest(&shared.prevouts);
        let (hash_sequence, sequence_compressions) = sha256_of_digest(&shared.sequences);
        let (hash_outputs, output_compressions) = sha256_of_digest(&shared.outputs);
        Self {
            hash_prevouts,
            hash_sequence,
            hash_outputs,
            compressions: prevout_compressions + sequence_compressions + output_compressions,
        }
    }
}

fn sha256_of_digest(digest: &[u8; DIGEST_BYTES]) -> ([u8; DIGEST_BYTES], u64) {
    let mut hasher = MeteredSha256::new();
    hasher.update(digest);
    hasher.finalize()
}

/// BIP341's `sha_prevouts`, `sha_amounts`, `sha_scriptpubkeys`, `sha_sequences` and
/// `sha_outputs`: single SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TaprootHashes {
    /// SHA-256 of every outpoint.
    pub prevouts: [u8; DIGEST_BYTES],
    /// SHA-256 of every spent amount.
    pub amounts: [u8; DIGEST_BYTES],
    /// SHA-256 of every spent script, each with its length.
    pub script_pubkeys: [u8; DIGEST_BYTES],
    /// SHA-256 of every sequence.
    pub sequences: [u8; DIGEST_BYTES],
    /// SHA-256 of every output.
    pub outputs: [u8; DIGEST_BYTES],
    /// SHA-256 compressions of the two hashes over the spent outputs (the other three
    /// are the shared hashes').
    pub compressions: u64,
}

impl TaprootHashes {
    fn new(shared: &SharedHashes, spent_outputs: SpentOutputs<'_>) -> Self {
        let mut amounts = MeteredSha256::new();
        let mut script_pubkeys = MeteredSha256::new();
        for spent_output in spent_outputs.iter() {
            write_amount(&mut amounts, spent_output.amount_sats);
            write_script(&mut script_pubkeys, spent_output.script_pubkey);
        }
        let (amounts, amount_compressions) = amounts.finalize();
        let (script_pubkeys, script_compressions) = script_pubkeys.finalize();
        Self {
            prevouts: shared.prevouts,
            amounts,
            script_pubkeys,
            sequences: shared.sequences,
            outputs: shared.outputs,
            compressions: amount_compressions + script_compressions,
        }
    }
}

/// The hashes every signature of a transaction shares, each made once, at its first use, by
/// whichever thread needs it first; the others wait for it.
///
/// Those of BIP341 read the script of every coin the transaction spends, ten thousand bytes
/// each at the most: threads that share the inputs of a large transaction must share these
/// too, or each reads them all again.
#[derive(Debug, Default)]
pub struct TransactionHashes {
    shared: OnceLock<SharedHashes>,
    segwit_v0: OnceLock<SegwitV0Hashes>,
    taproot: OnceLock<TaprootHashes>,
}

impl TransactionHashes {
    fn shared(&self, transaction: &Transaction) -> &SharedHashes {
        self.shared.get_or_init(|| SharedHashes::new(transaction))
    }

    pub(super) fn segwit_v0(&self, transaction: &Transaction) -> &SegwitV0Hashes {
        self.segwit_v0
            .get_or_init(|| SegwitV0Hashes::new(self.shared(transaction)))
    }

    pub(super) fn taproot(
        &self,
        transaction: &Transaction,
        spent_outputs: SpentOutputs<'_>,
    ) -> &TaprootHashes {
        self.taproot
            .get_or_init(|| TaprootHashes::new(self.shared(transaction), spent_outputs))
    }

    /// SHA-256 compressions spent on them so far.
    #[must_use]
    pub fn compressions(&self) -> u64 {
        let shared_compressions = self.shared.get().map_or(0, |hashes| hashes.compressions);
        let segwit_v0_compressions = self.segwit_v0.get().map_or(0, |hashes| hashes.compressions);
        let taproot_compressions = self.taproot.get().map_or(0, |hashes| hashes.compressions);
        shared_compressions + segwit_v0_compressions + taproot_compressions
    }
}
