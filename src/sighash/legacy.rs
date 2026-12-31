// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The legacy signature hash, for every script before segwit.
//!
//! The transaction is written with the script code in place of the script of the signed input,
//! and with the scripts of the others empty; it is hashed twice, the four bytes of the hash type
//! at the end.

use bitcoin2050_primitives::{ByteSink, Transaction, TransactionInput};

use super::message::SignatureMessage;
use super::serialize::{write_length, write_outpoint, write_output};
use super::{
    LEGACY_BASE_TYPE_MASK, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, SignatureHash,
    SignatureHashError,
};
use crate::hashing::MeteredSha256;
use crate::opcode::OP_CODESEPARATOR;
use crate::reader::Instructions;

/// The value written for the outputs `SIGHASH_SINGLE` leaves out.
const NULL_OUTPUT_VALUE: i64 = -1;

/// The empty script, as serialized: a zero length.
const EMPTY_SCRIPT: [u8; 1] = [0x00];

/// The sequence written for the other inputs under `SIGHASH_NONE` and `SIGHASH_SINGLE`.
const ZEROED_SEQUENCE: u32 = 0;

/// Which outputs the hash type signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignedOutputs {
    All,
    None,
    Single,
}

/// What the hash type changes in the serialization.
#[derive(Debug, Clone, Copy)]
struct Layout {
    input_index: usize,
    is_anyone_can_pay: bool,
    signed_outputs: SignedOutputs,
}

impl Layout {
    fn for_hash_type(input_index: usize, hash_type: i32) -> Self {
        let signed_outputs = match hash_type & LEGACY_BASE_TYPE_MASK {
            base_type if base_type == i32::from(SIGHASH_NONE) => SignedOutputs::None,
            base_type if base_type == i32::from(SIGHASH_SINGLE) => SignedOutputs::Single,
            _ => SignedOutputs::All,
        };
        Self {
            input_index,
            is_anyone_can_pay: hash_type & i32::from(SIGHASH_ANYONECANPAY) != 0,
            signed_outputs,
        }
    }

    fn zeroes_other_sequences(self) -> bool {
        self.signed_outputs != SignedOutputs::All
    }
}

/// The legacy signature hash of input `input_index` over `script_code`, for the full
/// 32-bit `hash_type`: all four bytes are signed, though a signature carries only one.
///
/// # Errors
///
/// [`SignatureHashError::InputIndexOutOfRange`].
pub fn legacy_signature_hash(
    transaction: &Transaction,
    input_index: usize,
    script_code: &[u8],
    hash_type: i32,
) -> Result<SignatureHash, SignatureHashError> {
    let message = signature_message(transaction, input_index, script_code, hash_type)?;
    Ok(message.into_hash_with(hash_type))
}

/// What a signature of input `input_index` signs with a hash type of the kind of
/// `hash_type`, up to the hash type itself.
pub(super) fn signature_message(
    transaction: &Transaction,
    input_index: usize,
    script_code: &[u8],
    hash_type: i32,
) -> Result<SignatureMessage, SignatureHashError> {
    if input_index >= transaction.inputs.len() {
        return Err(SignatureHashError::InputIndexOutOfRange {
            input_index,
            input_count: transaction.inputs.len(),
        });
    }
    let layout = Layout::for_hash_type(input_index, hash_type);
    let has_matching_output = input_index < transaction.outputs.len();
    if layout.signed_outputs == SignedOutputs::Single && !has_matching_output {
        return Ok(SignatureMessage::SingleWithoutOutput);
    }
    let mut hasher = MeteredSha256::new();
    hasher.write_bytes(&transaction.version.to_le_bytes());
    write_inputs(&mut hasher, transaction, script_code, layout);
    write_outputs(&mut hasher, transaction, layout);
    hasher.write_bytes(&transaction.lock_time.to_le_bytes());
    Ok(SignatureMessage::Hashed {
        hasher,
        other_compressions: 0,
    })
}

fn write_inputs(
    sink: &mut impl ByteSink,
    transaction: &Transaction,
    script_code: &[u8],
    layout: Layout,
) {
    if layout.is_anyone_can_pay {
        write_length(sink, 1);
        if let Some(signed_input) = transaction.inputs.get(layout.input_index) {
            write_signed_input(sink, signed_input, script_code);
        }
        return;
    }
    write_length(sink, transaction.inputs.len());
    for (position, input) in transaction.inputs.iter().enumerate() {
        if position == layout.input_index {
            write_signed_input(sink, input, script_code);
        } else {
            write_other_input(sink, input, layout);
        }
    }
}

fn write_signed_input(sink: &mut impl ByteSink, input: &TransactionInput, script_code: &[u8]) {
    write_outpoint(sink, &input.previous_output);
    write_script_code_without_separators(sink, script_code);
    sink.write_bytes(&input.sequence.to_le_bytes());
}

fn write_other_input(sink: &mut impl ByteSink, input: &TransactionInput, layout: Layout) {
    write_outpoint(sink, &input.previous_output);
    sink.write_bytes(&EMPTY_SCRIPT);
    let sequence = if layout.zeroes_other_sequences() {
        ZEROED_SEQUENCE
    } else {
        input.sequence
    };
    sink.write_bytes(&sequence.to_le_bytes());
}

fn write_outputs(sink: &mut impl ByteSink, transaction: &Transaction, layout: Layout) {
    let signed_outputs = match layout.signed_outputs {
        SignedOutputs::All => transaction.outputs.as_slice(),
        SignedOutputs::None => &[],
        // Only called when the matching output exists.
        SignedOutputs::Single => transaction
            .outputs
            .get(..=layout.input_index)
            .unwrap_or_default(),
    };
    write_length(sink, signed_outputs.len());
    for (position, output) in signed_outputs.iter().enumerate() {
        let is_blanked =
            layout.signed_outputs == SignedOutputs::Single && position != layout.input_index;
        if is_blanked {
            sink.write_bytes(&NULL_OUTPUT_VALUE.to_le_bytes());
            sink.write_bytes(&EMPTY_SCRIPT);
        } else {
            write_output(sink, output);
        }
    }
}

/// The script code without its `OP_CODESEPARATOR`s, behind its length.
///
/// The length written is that of the whole script, less one byte per separator. When a push is
/// cut by the end of the script, the bytes stop there but the length does not change: a quirk of
/// the first node that signatures of the chain depend on.
fn write_script_code_without_separators(sink: &mut impl ByteSink, script_code: &[u8]) {
    let separator_count = code_separator_count(script_code);
    write_length(sink, script_code.len().saturating_sub(separator_count));
    let mut chunk_start = 0;
    let mut readable_end = 0;
    // Every position comes from an instruction read, so it is within the script code: the empty
    // fallbacks below are never taken.
    for instruction in Instructions::new(script_code) {
        let instruction = match instruction {
            Ok(instruction) => instruction,
            Err(cut_push) => {
                readable_end = cut_push.stop_position;
                break;
            }
        };
        readable_end = instruction.next_position;
        if instruction.opcode == OP_CODESEPARATOR {
            let separator_position = instruction.next_position - 1;
            let chunk = script_code.get(chunk_start..separator_position);
            sink.write_bytes(chunk.unwrap_or_default());
            chunk_start = instruction.next_position;
        }
    }
    let last_chunk = script_code.get(chunk_start..readable_end);
    sink.write_bytes(last_chunk.unwrap_or_default());
}

/// The `OP_CODESEPARATOR`s met before the end, or before the first push that is cut.
fn code_separator_count(script_code: &[u8]) -> usize {
    let mut separator_count = 0;
    for instruction in Instructions::new(script_code) {
        if instruction.is_ok_and(|instruction| instruction.opcode == OP_CODESEPARATOR) {
            separator_count += 1;
        }
    }
    separator_count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{OP_CHECKSIG, OP_DUP};

    fn script_code_bytes(script_code: &[u8]) -> Vec<u8> {
        let mut written = Vec::new();
        write_script_code_without_separators(&mut written, script_code);
        written
    }

    #[test]
    fn passing_separators_are_dropped_and_counted_out_of_the_length() {
        let script_code = [OP_DUP, OP_CODESEPARATOR, OP_CHECKSIG, OP_CODESEPARATOR];

        assert_eq!(script_code_bytes(&script_code), [2, OP_DUP, OP_CHECKSIG]);
    }

    #[test]
    fn breaking_script_cut_inside_a_push_is_written_only_up_to_the_cut() {
        // The push announces five bytes and has one: the length says 3, one byte follows.
        let script_code = [OP_DUP, 0x05, 0xaa];

        assert_eq!(script_code_bytes(&script_code), [3, OP_DUP, 0x05]);
    }

    #[test]
    fn neutral_script_without_separator_is_written_whole() {
        let script_code = [OP_DUP, 0x01, 0xab, OP_CHECKSIG];

        assert_eq!(
            script_code_bytes(&script_code),
            [4, OP_DUP, 0x01, 0xab, OP_CHECKSIG]
        );
    }

    #[test]
    fn inverse_layout_of_single_anyone_can_pay_keeps_both_flags() {
        let layout = Layout::for_hash_type(2, 0x83);

        assert!(layout.is_anyone_can_pay);
        assert_eq!(layout.signed_outputs, SignedOutputs::Single);
        assert!(layout.zeroes_other_sequences());
    }

    #[test]
    fn derived_unknown_base_type_signs_every_output() {
        assert_eq!(
            Layout::for_hash_type(0, 0x04).signed_outputs,
            SignedOutputs::All
        );
        assert_eq!(
            Layout::for_hash_type(0, 0x22).signed_outputs,
            SignedOutputs::None
        );
    }
}
