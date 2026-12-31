// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The BIP341 signature hash, for the key path of taproot and, with what BIP342 adds, for
//! tapscripts.
//!
//! Two ways lead to the same message. [`signature_hash`] hashes the annex and the
//! `SIGHASH_SINGLE` output for each signature. [`signature_hash_with_input_hashes`] takes them
//! already hashed, once per input. Without the second one, a valid block whose inputs carry a
//! large annex, or spend next to a large output, with many signatures each, would cost the square
//! of its size in hashing.

use bitcoin2050_primitives::{ByteSink, Transaction};

use super::precomputed::TaprootHashes;
use super::serialize::{write_outpoint, write_output, write_script};
use super::{
    SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_DEFAULT, SIGHASH_SINGLE, SignatureHash,
    SignatureHashError, SpentOutputs,
};
use crate::hashing::{DIGEST_BYTES, MeteredSha256, Tag, tagged_hasher};

/// BIP341 `hash_type & 3`: which outputs are signed.
const OUTPUT_TYPE_MASK: u8 = 0x03;
/// The only epoch defined (BIP341).
const EPOCH: u8 = 0x00;
/// `ext_flag` of a key path spend and of a tapscript (BIP341, BIP342).
const KEY_PATH_EXTENSION_FLAG: u8 = 0;
const TAPSCRIPT_EXTENSION_FLAG: u8 = 1;
/// BIP342 `key_version` of 32-byte keys.
const TAPSCRIPT_KEY_VERSION: u8 = 0x00;
/// The highest hash types defined for each input mode (BIP341: `0x00..=0x03`,
/// `0x81..=0x83`).
const LAST_DEFINED_HASH_TYPE: u8 = SIGHASH_SINGLE;
const FIRST_ANYONE_CAN_PAY_HASH_TYPE: u8 = SIGHASH_ANYONECANPAY | SIGHASH_ALL;
const LAST_ANYONE_CAN_PAY_HASH_TYPE: u8 = SIGHASH_ANYONECANPAY | SIGHASH_SINGLE;

/// The tapscript leaf being executed (BIP342).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapscriptLeaf {
    /// The leaf's tagged hash.
    pub tapleaf_hash: [u8; DIGEST_BYTES],
    /// The position of the last executed `OP_CODESEPARATOR`, counted in instructions, or
    /// [`TapscriptLeaf::NO_CODE_SEPARATOR`].
    pub code_separator_position: u32,
}

impl TapscriptLeaf {
    /// The position when no `OP_CODESEPARATOR` was executed (BIP342).
    pub const NO_CODE_SEPARATOR: u32 = u32::MAX;
}

/// What the spend adds to the message: an annex, and the leaf for a tapscript.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaprootExtension<'annex> {
    /// The annex, with its `0x50` first byte, when the witness carries one.
    pub annex: Option<&'annex [u8]>,
    /// The executed leaf; `None` for the key path.
    pub leaf: Option<TapscriptLeaf>,
}

/// What every input of a transaction shares.
pub(super) struct MessageParts<'transaction> {
    pub(super) transaction: &'transaction Transaction,
    pub(super) spent_outputs: SpentOutputs<'transaction>,
    pub(super) hashes: &'transaction TaprootHashes,
}

/// A 32-byte digest and the SHA-256 compressions it took.
type CountedDigest = ([u8; DIGEST_BYTES], u64);

/// The parts of the message that belong to the spent input and its leaf, the annex
/// already hashed and the single output hashed on demand: only a `SIGHASH_SINGLE`
/// signature asks for it.
struct SpendParts<SingleOutputHash: FnOnce() -> Option<CountedDigest>> {
    annex_hash: Option<[u8; DIGEST_BYTES]>,
    leaf: Option<TapscriptLeaf>,
    single_output_hash: SingleOutputHash,
}

/// The BIP341 signature hash of input `input_index`, the annex and the single output
/// hashed for this signature alone; their compressions are counted in the result.
pub(super) fn signature_hash(
    message: &MessageParts<'_>,
    input_index: usize,
    hash_type: u8,
    extension: &TaprootExtension<'_>,
) -> Result<SignatureHash, SignatureHashError> {
    let annex = extension.annex.map(counted_annex_hash);
    let annex_compressions = annex.map_or(0, |(_, compressions)| compressions);
    let spend = SpendParts {
        annex_hash: annex.map(|(digest, _)| digest),
        leaf: extension.leaf,
        single_output_hash: || single_output_hash(message.transaction, input_index),
    };
    let mut hash = message_hash(message, input_index, hash_type, spend)?;
    hash.compressions += annex_compressions;
    Ok(hash)
}

/// The BIP341 signature hash of input `input_index`, with the annex hash and the single
/// output hash computed once for the input by the caller: the result counts the
/// compressions of the message alone.
pub(super) fn signature_hash_with_input_hashes(
    message: &MessageParts<'_>,
    input_index: usize,
    hash_type: u8,
    input_hashes: &InputHashParts<'_>,
) -> Result<SignatureHash, SignatureHashError> {
    let spend = SpendParts {
        annex_hash: input_hashes.annex_hash,
        leaf: input_hashes.leaf,
        single_output_hash: || {
            let (digest, _) = (input_hashes.single_output_hash)()?;
            Some((digest, 0))
        },
    };
    message_hash(message, input_index, hash_type, spend)
}

/// What [`signature_hash_with_input_hashes`] takes from the input: its annex hash, its
/// leaf, and its single output hash, kept by the caller.
pub(super) struct InputHashParts<'input> {
    pub(super) annex_hash: Option<[u8; DIGEST_BYTES]>,
    pub(super) leaf: Option<TapscriptLeaf>,
    pub(super) single_output_hash: &'input dyn Fn() -> Option<CountedDigest>,
}

/// BIP341 `sha_annex`: the SHA-256 of the annex, its length written first.
///
/// Make it once per input, whatever the number of signatures: an annex can be as large as a block.
#[must_use]
pub fn annex_hash(annex: &[u8]) -> [u8; DIGEST_BYTES] {
    counted_annex_hash(annex).0
}

fn counted_annex_hash(annex: &[u8]) -> CountedDigest {
    let mut annex_hasher = MeteredSha256::new();
    write_script(&mut annex_hasher, annex);
    annex_hasher.finalize()
}

/// BIP341 `sha_single_output`: the SHA-256 of the output at the input's own position, or
/// `None` when the transaction has none there.
pub(super) fn single_output_hash(
    transaction: &Transaction,
    input_index: usize,
) -> Option<CountedDigest> {
    let output = transaction.outputs.get(input_index)?;
    let mut output_hasher = MeteredSha256::new();
    write_output(&mut output_hasher, output);
    Some(output_hasher.finalize())
}

/// The message itself, in BIP341's order, from the parts already hashed.
fn message_hash(
    message: &MessageParts<'_>,
    input_index: usize,
    hash_type: u8,
    spend: SpendParts<impl FnOnce() -> Option<CountedDigest>>,
) -> Result<SignatureHash, SignatureHashError> {
    let is_defined = hash_type <= LAST_DEFINED_HASH_TYPE
        || (FIRST_ANYONE_CAN_PAY_HASH_TYPE..=LAST_ANYONE_CAN_PAY_HASH_TYPE).contains(&hash_type);
    if !is_defined {
        return Err(SignatureHashError::UndefinedTaprootHashType { hash_type });
    }
    let output_type = if hash_type == SIGHASH_DEFAULT {
        SIGHASH_ALL
    } else {
        hash_type & OUTPUT_TYPE_MASK
    };
    let is_anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    let transaction = message.transaction;

    let mut hasher = tagged_hasher(Tag::Sighash);
    hasher.write_bytes(&[EPOCH, hash_type]);
    hasher.write_bytes(&transaction.version.to_le_bytes());
    hasher.write_bytes(&transaction.lock_time.to_le_bytes());
    if !is_anyone_can_pay {
        write_input_hashes(&mut hasher, message.hashes);
    }
    if output_type == SIGHASH_ALL {
        hasher.write_bytes(&message.hashes.outputs);
    }
    let spend_type = spend_type(spend.leaf.is_some(), spend.annex_hash.is_some());
    write_spent_input(&mut hasher, message, input_index, hash_type, spend_type)?;
    if let Some(annex_hash) = spend.annex_hash {
        hasher.write_bytes(&annex_hash);
    }
    let mut extra_compressions = 0;
    if output_type == SIGHASH_SINGLE {
        let Some((single_output_hash, output_compressions)) = (spend.single_output_hash)() else {
            return Err(SignatureHashError::TaprootSingleWithoutOutput {
                input_index,
                output_count: transaction.outputs.len(),
            });
        };
        hasher.write_bytes(&single_output_hash);
        extra_compressions += output_compressions;
    }
    if let Some(leaf) = spend.leaf {
        write_leaf(&mut hasher, &leaf);
    }
    let (digest, compressions) = hasher.finalize();
    Ok(SignatureHash {
        digest,
        compressions: compressions + extra_compressions,
    })
}

fn write_input_hashes(sink: &mut impl ByteSink, hashes: &TaprootHashes) {
    sink.write_bytes(&hashes.prevouts);
    sink.write_bytes(&hashes.amounts);
    sink.write_bytes(&hashes.script_pubkeys);
    sink.write_bytes(&hashes.sequences);
}

/// BIP341 `spend_type`: `ext_flag * 2 + annex_present`.
fn spend_type(has_leaf: bool, has_annex: bool) -> u8 {
    let extension_flag = if has_leaf {
        TAPSCRIPT_EXTENSION_FLAG
    } else {
        KEY_PATH_EXTENSION_FLAG
    };
    (extension_flag << 1) | u8::from(has_annex)
}

/// `spend_type`, then the input itself (whole under `ANYONECANPAY`, its index otherwise).
/// The annex hash follows, written by the caller.
fn write_spent_input(
    sink: &mut impl ByteSink,
    message: &MessageParts<'_>,
    input_index: usize,
    hash_type: u8,
    spend_type: u8,
) -> Result<(), SignatureHashError> {
    let transaction = message.transaction;
    let (Some(input), Some(spent_output)) = (
        transaction.inputs.get(input_index),
        message.spent_outputs.get(input_index),
    ) else {
        return Err(SignatureHashError::InputIndexOutOfRange {
            input_index,
            input_count: transaction.inputs.len(),
        });
    };
    sink.write_bytes(&[spend_type]);
    if hash_type & SIGHASH_ANYONECANPAY != 0 {
        write_outpoint(sink, &input.previous_output);
        sink.write_bytes(&spent_output.amount_sats.to_le_bytes());
        write_script(sink, spent_output.script_pubkey);
        sink.write_bytes(&input.sequence.to_le_bytes());
    } else {
        // A block holds far fewer than 2^32 inputs.
        let position = u32::try_from(input_index).unwrap_or(u32::MAX);
        sink.write_bytes(&position.to_le_bytes());
    }
    Ok(())
}

fn write_leaf(sink: &mut impl ByteSink, leaf: &TapscriptLeaf) {
    sink.write_bytes(&leaf.tapleaf_hash);
    sink.write_bytes(&[TAPSCRIPT_KEY_VERSION]);
    sink.write_bytes(&leaf.code_separator_position.to_le_bytes());
}
