// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signature hashes: the 32 bytes each signature signs.
//!
//! - Legacy, for scripts before segwit, with its quirks: `SIGHASH_SINGLE` without a matching
//!   output signs the number one, `OP_CODESEPARATOR` is dropped from the script code, and a
//!   script code cut inside a push is hashed up to the cut.
//! - BIP143, for witness version 0.
//! - BIP341, for taproot, key path and tapscript (BIP342).
//!
//! A node that judges signatures only needs [`TransactionDigests`]. A wallet uses it too, to know
//! what to sign.
//!
//! Every hash reports the SHA-256 compressions it made: hashing is what a hostile transaction
//! makes others pay, and a count is the same on every machine.

mod legacy;
mod message;
mod precomputed;
mod segwit_v0;
mod serialize;
mod spent;
mod taproot;

use std::fmt;
use std::sync::OnceLock;

use bitcoin2050_primitives::Transaction;

use crate::hashing::DIGEST_BYTES;

pub use legacy::legacy_signature_hash;
pub(crate) use message::{CachedSignatureHash, SignatureMessageCache};
pub use precomputed::{SegwitV0Hashes, TaprootHashes, TransactionHashes};
pub(crate) use serialize::{write_length, write_script};
pub use spent::{NegativeAmount, SpentOutput, SpentOutputRef, SpentOutputSource, SpentOutputs};
use taproot::single_output_hash;
pub use taproot::{TaprootExtension, TapscriptLeaf, annex_hash};

/// `SIGHASH_ALL`: sign every input and every output.
pub const SIGHASH_ALL: u8 = 0x01;
/// `SIGHASH_NONE`: sign no output.
pub const SIGHASH_NONE: u8 = 0x02;
/// `SIGHASH_SINGLE`: sign the output at the input's own position only.
pub const SIGHASH_SINGLE: u8 = 0x03;
/// `SIGHASH_ANYONECANPAY`: sign this input only.
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;
/// BIP341 `SIGHASH_DEFAULT`: a 64-byte signature, signing as `SIGHASH_ALL` does.
pub const SIGHASH_DEFAULT: u8 = 0x00;

/// The bits of a legacy or BIP143 hash type that select the outputs: `0x21` is `SIGHASH_ALL` with
/// a stray bit, and `0x04`, none of the three types, signs every output.
pub(crate) const LEGACY_BASE_TYPE_MASK: i32 = 0x1f;

/// A signature hash and the SHA-256 compressions computing it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureHash {
    /// The 32-byte message the signature signs.
    pub digest: [u8; DIGEST_BYTES],
    /// SHA-256 compressions made for this hash alone, the shared per-transaction hashes
    /// left out (see [`TransactionDigests::precomputation_compressions`]).
    pub compressions: u64,
}

/// Why a signature hash cannot be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureHashError {
    /// The input does not exist: an error of the caller.
    InputIndexOutOfRange {
        /// The index asked for.
        input_index: usize,
        /// Inputs of the transaction.
        input_count: usize,
    },
    /// The spent outputs are not one per input: an error of the caller.
    SpentOutputCountMismatch {
        /// Inputs of the transaction.
        input_count: usize,
        /// Spent outputs given.
        spent_output_count: usize,
    },
    /// A BIP341 hash type other than `0x00..=0x03` and `0x81..=0x83`.
    UndefinedTaprootHashType {
        /// The hash type found.
        hash_type: u8,
    },
    /// BIP341 `SIGHASH_SINGLE` for an input without an output at its position.
    TaprootSingleWithoutOutput {
        /// The input signed.
        input_index: usize,
        /// Outputs of the transaction.
        output_count: usize,
    },
}

impl fmt::Display for SignatureHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureHashError::InputIndexOutOfRange {
                input_index,
                input_count,
            } => write!(
                formatter,
                "input {input_index} asked of a transaction of {input_count} inputs"
            ),
            SignatureHashError::SpentOutputCountMismatch {
                input_count,
                spent_output_count,
            } => write!(
                formatter,
                "{spent_output_count} spent outputs for a transaction of {input_count} inputs"
            ),
            SignatureHashError::UndefinedTaprootHashType { hash_type } => {
                write!(
                    formatter,
                    "hash type {hash_type:#04x} is not defined for taproot"
                )
            }
            SignatureHashError::TaprootSingleWithoutOutput {
                input_index,
                output_count,
            } => write!(
                formatter,
                "SIGHASH_SINGLE on input {input_index} of a transaction of {output_count} outputs"
            ),
        }
    }
}

impl std::error::Error for SignatureHashError {}

/// The signature hashes of one transaction, with the hashes BIP143 and BIP341 share
/// between its inputs made once, on first use. Make one per transaction, and share it between
/// threads.
#[derive(Debug)]
pub struct TransactionDigests<'transaction> {
    transaction: &'transaction Transaction,
    spent_outputs: SpentOutputs<'transaction>,
    own_hashes: TransactionHashes,
    /// Those of a transaction judged by several threads, used instead of its own.
    lent_hashes: Option<&'transaction TransactionHashes>,
}

impl<'transaction> TransactionDigests<'transaction> {
    /// The digests of `transaction`, whose inputs spend `spent_outputs`, in order.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::SpentOutputCountMismatch`].
    pub fn new(
        transaction: &'transaction Transaction,
        spent_outputs: &'transaction [SpentOutput],
    ) -> Result<Self, SignatureHashError> {
        Self::with_spent(transaction, SpentOutputs::from(spent_outputs))
    }

    /// The digests of `transaction`, whose inputs spend `spent_outputs`, in order, read
    /// where they are.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::SpentOutputCountMismatch`].
    pub fn with_spent(
        transaction: &'transaction Transaction,
        spent_outputs: SpentOutputs<'transaction>,
    ) -> Result<Self, SignatureHashError> {
        if spent_outputs.count() != transaction.inputs.len() {
            return Err(SignatureHashError::SpentOutputCountMismatch {
                input_count: transaction.inputs.len(),
                spent_output_count: spent_outputs.count(),
            });
        }
        Ok(Self {
            transaction,
            spent_outputs,
            own_hashes: TransactionHashes::default(),
            lent_hashes: None,
        })
    }

    /// The same digests, on `hashes` when some are lent: they must serve this transaction,
    /// spending these outputs, and no other.
    #[must_use]
    pub fn sharing(mut self, hashes: Option<&'transaction TransactionHashes>) -> Self {
        self.lent_hashes = hashes;
        self
    }

    fn hashes(&self) -> &TransactionHashes {
        self.lent_hashes.unwrap_or(&self.own_hashes)
    }

    /// The transaction.
    #[must_use]
    pub fn transaction(&self) -> &'transaction Transaction {
        self.transaction
    }

    /// The outputs its inputs spend.
    #[must_use]
    pub fn spent_outputs(&self) -> SpentOutputs<'transaction> {
        self.spent_outputs
    }

    /// The legacy signature hash of input `input_index` (see [`legacy_signature_hash`]).
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`].
    pub fn legacy(
        &self,
        input_index: usize,
        script_code: &[u8],
        hash_type: i32,
    ) -> Result<SignatureHash, SignatureHashError> {
        legacy_signature_hash(self.transaction, input_index, script_code, hash_type)
    }

    /// The BIP143 signature hash of input `input_index`, which spends
    /// `spent_outputs[input_index]`.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`].
    pub fn segwit_v0(
        &self,
        input_index: usize,
        script_code: &[u8],
        hash_type: i32,
    ) -> Result<SignatureHash, SignatureHashError> {
        let message = self.segwit_v0_message(input_index, script_code, hash_type)?;
        Ok(message.into_hash_with(hash_type))
    }

    fn segwit_v0_message(
        &self,
        input_index: usize,
        script_code: &[u8],
        hash_type: i32,
    ) -> Result<message::SignatureMessage, SignatureHashError> {
        let spent_output = self.spent_output(input_index)?;
        let hashes = self.segwit_v0_hashes();
        let input = segwit_v0::SignedInput {
            input_index,
            script_code,
            amount_sats: spent_output.amount_sats,
        };
        segwit_v0::signature_message(self.transaction, hashes, &input, hash_type)
    }

    /// [`TransactionDigests::legacy`], taken from `cache` or kept there: a cache serves one
    /// input and one signature version.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`].
    pub(crate) fn legacy_cached(
        &self,
        cache: &mut SignatureMessageCache,
        input_index: usize,
        script_code: &[u8],
        hash_type: i32,
    ) -> Result<CachedSignatureHash, SignatureHashError> {
        cache.hash_of(script_code, hash_type, || {
            legacy::signature_message(self.transaction, input_index, script_code, hash_type)
        })
    }

    /// [`TransactionDigests::segwit_v0`], taken from `cache` or kept there: a cache serves
    /// one input and one signature version.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`].
    pub(crate) fn segwit_v0_cached(
        &self,
        cache: &mut SignatureMessageCache,
        input_index: usize,
        script_code: &[u8],
        hash_type: i32,
    ) -> Result<CachedSignatureHash, SignatureHashError> {
        cache.hash_of(script_code, hash_type, || {
            self.segwit_v0_message(input_index, script_code, hash_type)
        })
    }

    /// The BIP341 signature hash of input `input_index`, for the key path or, with a
    /// leaf in `extension`, for a tapscript.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`],
    /// [`SignatureHashError::UndefinedTaprootHashType`] or
    /// [`SignatureHashError::TaprootSingleWithoutOutput`].
    pub fn taproot(
        &self,
        input_index: usize,
        hash_type: u8,
        extension: &TaprootExtension<'_>,
    ) -> Result<SignatureHash, SignatureHashError> {
        self.spent_output(input_index)?;
        let message = self.taproot_message();
        taproot::signature_hash(&message, input_index, hash_type, extension)
    }

    /// What every BIP341 message of the transaction shares.
    fn taproot_message(&self) -> taproot::MessageParts<'_> {
        taproot::MessageParts {
            transaction: self.transaction,
            spent_outputs: self.spent_outputs,
            hashes: self.taproot_hashes(),
        }
    }

    /// The BIP341 hashes shared by every input, computed on first use.
    pub fn taproot_hashes(&self) -> &TaprootHashes {
        self.hashes().taproot(self.transaction, self.spent_outputs)
    }

    /// The BIP143 hashes shared by every input, computed on first use.
    pub fn segwit_v0_hashes(&self) -> &SegwitV0Hashes {
        self.hashes().segwit_v0(self.transaction)
    }

    /// SHA-256 compressions spent on the per-transaction hashes so far: paid once per
    /// transaction, whatever the number of inputs.
    #[must_use]
    pub fn precomputation_compressions(&self) -> u64 {
        self.hashes().compressions()
    }

    fn spent_output(
        &self,
        input_index: usize,
    ) -> Result<SpentOutputRef<'transaction>, SignatureHashError> {
        self.spent_outputs
            .get(input_index)
            .ok_or(SignatureHashError::InputIndexOutOfRange {
                input_index,
                input_count: self.transaction.inputs.len(),
            })
    }
}

/// The hashes the BIP341 signatures of one input share, each made at most once: that of the
/// annex, which the caller gives ([`annex_hash`]), and that of the output at the input's
/// position, made for the first `SIGHASH_SINGLE` signature and kept.
///
/// [`TransactionDigests::taproot`] hashes both again for every signature: on an input
/// whose many signatures sit next to a large annex or a large output, that costs the
/// square of the witness size. The digests made here are the same.
#[derive(Debug)]
pub(crate) struct TaprootInputDigests<'digests, 'transaction> {
    digests: &'digests TransactionDigests<'transaction>,
    input_index: usize,
    annex_hash: Option<[u8; DIGEST_BYTES]>,
    single_output_hash: OnceLock<Option<([u8; DIGEST_BYTES], u64)>>,
}

impl<'digests, 'transaction> TaprootInputDigests<'digests, 'transaction> {
    /// The shared hashes of input `input_index`, whose annex hashes to `annex_hash` (from
    /// [`annex_hash`]; `None` when the witness has no annex).
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`].
    pub(crate) fn new(
        digests: &'digests TransactionDigests<'transaction>,
        input_index: usize,
        annex_hash: Option<[u8; DIGEST_BYTES]>,
    ) -> Result<Self, SignatureHashError> {
        digests.spent_output(input_index)?;
        Ok(Self {
            digests,
            input_index,
            annex_hash,
            single_output_hash: OnceLock::new(),
        })
    }

    /// The BIP341 signature hash of the input for `hash_type`, for the key path or, with
    /// `leaf`, for a tapscript. Equal to [`TransactionDigests::taproot`] with the annex
    /// whose hash this input holds; its compressions are those of the message alone (see
    /// [`TaprootInputDigests::precomputation_compressions`]).
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::UndefinedTaprootHashType`] or
    /// [`SignatureHashError::TaprootSingleWithoutOutput`].
    pub(crate) fn signature_hash(
        &self,
        hash_type: u8,
        leaf: Option<TapscriptLeaf>,
    ) -> Result<SignatureHash, SignatureHashError> {
        let message = self.digests.taproot_message();
        let kept_single_output_hash = || {
            let computed = self
                .single_output_hash
                .get_or_init(|| single_output_hash(self.digests.transaction, self.input_index));
            *computed
        };
        let input_hashes = taproot::InputHashParts {
            annex_hash: self.annex_hash,
            leaf,
            single_output_hash: &kept_single_output_hash,
        };
        taproot::signature_hash_with_input_hashes(
            &message,
            self.input_index,
            hash_type,
            &input_hashes,
        )
    }

    /// SHA-256 compressions of the hash of the single output, once it was made.
    pub(crate) fn precomputation_compressions(&self) -> u64 {
        let single_output_hash = self.single_output_hash.get().copied().flatten();
        single_output_hash.map_or(0, |(_, compressions)| compressions)
    }
}
