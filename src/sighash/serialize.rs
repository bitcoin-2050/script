// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pieces of a transaction the signature hashes are made of, written straight into a hasher.

use bitcoin2050_primitives::{ByteSink, OutPoint, TransactionOutput, write_compact_size};

/// Writes a length or a count as a `CompactSize`.
pub(crate) fn write_length(sink: &mut impl ByteSink, length: usize) {
    // A length in memory fits in 64 bits.
    let length = u64::try_from(length).unwrap_or(u64::MAX);
    write_compact_size(sink, length);
}

/// A script as serialized inside a transaction: its length, then its bytes.
pub(crate) fn write_script(sink: &mut impl ByteSink, script: &[u8]) {
    write_length(sink, script.len());
    sink.write_bytes(script);
}

/// The previous output an input spends: txid, then the 4-byte output index.
pub(super) fn write_outpoint(sink: &mut impl ByteSink, outpoint: &OutPoint) {
    sink.write_bytes(outpoint.txid.as_hash().as_bytes());
    sink.write_bytes(&outpoint.output_index.to_le_bytes());
}

/// An amount in satoshis. A transaction writes a signed number; a spent amount is at most 21
/// million bitcoins, and reads the same signed or not.
pub(super) fn write_amount(sink: &mut impl ByteSink, amount_sats: u64) {
    sink.write_bytes(&amount_sats.to_le_bytes());
}

/// An output: its value as serialized, then its script.
pub(super) fn write_output(sink: &mut impl ByteSink, output: &TransactionOutput) {
    sink.write_bytes(&output.value.0.to_le_bytes());
    write_script(sink, &output.script_pubkey);
}
