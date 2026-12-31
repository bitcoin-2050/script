// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The BIP143 signature hash, for witness version 0.
//!
//! Unlike a legacy signature, one with `SIGHASH_SINGLE` and no output at its position signs a zero
//! `hashOutputs`, not the number one.

use bitcoin2050_primitives::{ByteSink, Transaction};

use super::message::SignatureMessage;
use super::precomputed::SegwitV0Hashes;
use super::serialize::{write_amount, write_outpoint, write_output, write_script};
use super::{
    LEGACY_BASE_TYPE_MASK, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, SignatureHashError,
};
use crate::hashing::{DIGEST_BYTES, MeteredSha256};

/// What BIP143 writes in place of a hash the hash type leaves out.
const ZERO_HASH: [u8; DIGEST_BYTES] = [0; DIGEST_BYTES];

/// The input being signed.
#[derive(Debug, Clone, Copy)]
pub(super) struct SignedInput<'script> {
    pub(super) input_index: usize,
    /// The script code, written with its length and without any change.
    pub(super) script_code: &'script [u8],
    pub(super) amount_sats: u64,
}

/// What a signature of `input` signs under BIP143 with a hash type of the kind of
/// `hash_type`, up to the hash type itself.
pub(super) fn signature_message(
    transaction: &Transaction,
    hashes: &SegwitV0Hashes,
    input: &SignedInput<'_>,
    hash_type: i32,
) -> Result<SignatureMessage, SignatureHashError> {
    let Some(signed_input) = transaction.inputs.get(input.input_index) else {
        return Err(SignatureHashError::InputIndexOutOfRange {
            input_index: input.input_index,
            input_count: transaction.inputs.len(),
        });
    };
    let base_type = hash_type & LEGACY_BASE_TYPE_MASK;
    let is_single = base_type == i32::from(SIGHASH_SINGLE);
    let is_none = base_type == i32::from(SIGHASH_NONE);
    let is_anyone_can_pay = hash_type & i32::from(SIGHASH_ANYONECANPAY) != 0;

    let hash_prevouts = if is_anyone_can_pay {
        ZERO_HASH
    } else {
        hashes.hash_prevouts
    };
    let signs_every_sequence = !is_anyone_can_pay && !is_single && !is_none;
    let hash_sequence = if signs_every_sequence {
        hashes.hash_sequence
    } else {
        ZERO_HASH
    };
    let (hash_outputs, single_output_compressions) =
        outputs_hash(transaction, hashes, input.input_index, base_type);

    let mut message_hasher = MeteredSha256::new();
    message_hasher.write_bytes(&transaction.version.to_le_bytes());
    message_hasher.write_bytes(&hash_prevouts);
    message_hasher.write_bytes(&hash_sequence);
    write_outpoint(&mut message_hasher, &signed_input.previous_output);
    write_script(&mut message_hasher, input.script_code);
    write_amount(&mut message_hasher, input.amount_sats);
    message_hasher.write_bytes(&signed_input.sequence.to_le_bytes());
    message_hasher.write_bytes(&hash_outputs);
    message_hasher.write_bytes(&transaction.lock_time.to_le_bytes());
    Ok(SignatureMessage::Hashed {
        hasher: message_hasher,
        other_compressions: single_output_compressions,
    })
}

/// `hashOutputs` and the compressions it took here: every output's hash is shared, the
/// single output's is computed for this input, and the others sign zero.
fn outputs_hash(
    transaction: &Transaction,
    hashes: &SegwitV0Hashes,
    input_index: usize,
    base_type: i32,
) -> ([u8; DIGEST_BYTES], u64) {
    let is_single = base_type == i32::from(SIGHASH_SINGLE);
    let is_none = base_type == i32::from(SIGHASH_NONE);
    if !is_single && !is_none {
        return (hashes.hash_outputs, 0);
    }
    let matching_output = transaction.outputs.get(input_index);
    let (true, Some(output)) = (is_single, matching_output) else {
        return (ZERO_HASH, 0);
    };
    let mut output_hasher = MeteredSha256::new();
    write_output(&mut output_hasher, output);
    output_hasher.finalize_double()
}
