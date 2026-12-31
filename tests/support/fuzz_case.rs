// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One input to judge, read from bytes: the input of the fuzz targets, and the way back, to make a
//! first corpus.
//!
//! The flags, four bytes; the selector of the input, one byte; the transaction with its witnesses;
//! then, for each input, the amount of the output it spends, eight bytes, and its script behind a
//! length of two bytes. Every length is bounded by what is left to read.

#![allow(
    dead_code,
    reason = "each user of the format uses a different part of it"
)]

use bitcoin2050_primitives::{ByteReader, Transaction, TransactionEncoding};
use bitcoin2050_script::{SpentOutput, VerificationFlag, VerificationFlags};

/// One case: an input, its transaction, the outputs spent, the flags.
#[derive(Debug, Clone)]
pub(crate) struct FuzzCase {
    pub(crate) flags: VerificationFlags,
    pub(crate) input_index: usize,
    pub(crate) transaction: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
}

/// The flags of a flag word, completed into a set that can be verified.
pub(crate) fn flags_of_word(flag_word: u32) -> VerificationFlags {
    let mut flags = Vec::new();
    for (bit_position, flag) in VerificationFlag::ALL.into_iter().enumerate() {
        if flag_word & (1 << bit_position) != 0 {
            flags.push(flag);
        }
    }
    if flags.contains(&VerificationFlag::CleanStack) {
        flags.push(VerificationFlag::Witness);
    }
    if flags.contains(&VerificationFlag::Witness) {
        flags.push(VerificationFlag::P2sh);
    }
    // Completed as above, the set is always a valid one.
    VerificationFlags::new(&flags).unwrap_or(VerificationFlags::NONE)
}

/// The flag word of `flags`.
pub(crate) fn word_of_flags(flags: VerificationFlags) -> u32 {
    let mut flag_word = 0;
    for (bit_position, flag) in VerificationFlag::ALL.into_iter().enumerate() {
        if flags.contains(flag) {
            flag_word |= 1 << bit_position;
        }
    }
    flag_word
}

/// The case `bytes` hold, or `None` for bytes that do not form one.
pub(crate) fn decode_fuzz_case(bytes: &[u8]) -> Option<FuzzCase> {
    let mut reader = ByteReader::new(bytes);
    let flags = flags_of_word(reader.read_u32_le().ok()?);
    let input_selector = usize::from(reader.read_u8().ok()?);
    let transaction = Transaction::decode(&mut reader).ok()?;
    let input_count = transaction.inputs.len();
    let input_index = input_selector.checked_rem(input_count)?;
    let mut spent_outputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let amount_sats = reader.read_u64_le().ok()?;
        let script_length = usize::from(reader.read_u16_le().ok()?);
        let script_pubkey = reader.read_bytes(script_length).ok()?.to_vec();
        spent_outputs.push(SpentOutput {
            amount_sats,
            script_pubkey,
        });
    }
    Some(FuzzCase {
        flags,
        input_index,
        transaction,
        spent_outputs,
    })
}

/// The bytes of `case`, which [`decode_fuzz_case`] reads back.
pub(crate) fn encode_fuzz_case(case: &FuzzCase) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend(word_of_flags(case.flags).to_le_bytes());
    bytes.push(u8::try_from(case.input_index).ok()?);
    bytes.extend(case.transaction.encode(TransactionEncoding::WithWitness));
    for spent_output in &case.spent_outputs {
        bytes.extend(spent_output.amount_sats.to_le_bytes());
        let script_length = u16::try_from(spent_output.script_pubkey.len()).ok()?;
        bytes.extend(script_length.to_le_bytes());
        bytes.extend(&spent_output.script_pubkey);
    }
    Some(bytes)
}
