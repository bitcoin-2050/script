// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a legacy or BIP143 signature signs, hashed up to its hash type.
//!
//! The four bytes of the hash type come last, and only three things in it change what comes
//! before them: 120 of the 256 hash types a signature can carry sign the same bytes. A script
//! whose every signature has another hash type would hash the whole transaction once for each, a
//! hundred times in one input, if only finished hashes were kept. [`SignatureMessageCache`] keeps
//! the state just before the hash type instead.

use super::{
    LEGACY_BASE_TYPE_MASK, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, SignatureHash,
};
use crate::hashing::{DIGEST_BYTES, MeteredSha256};

/// What a legacy signature signs with `SIGHASH_SINGLE` when the transaction has no output at the
/// input's position: the number one. Such a signature can be used again on any other transaction:
/// a bug of the first node, kept by consensus.
const SINGLE_WITHOUT_OUTPUT_DIGEST: [u8; DIGEST_BYTES] = {
    let mut one = [0_u8; DIGEST_BYTES];
    one[0] = 1;
    one
};

/// Every output, none or one, each with every input or this one alone.
const HASH_TYPE_KIND_COUNT: usize = 6;

/// The hash types that sign the same bytes but for their own four.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HashTypeKind {
    position: usize,
}

impl HashTypeKind {
    fn of_hash_type(hash_type: i32) -> HashTypeKind {
        let base_type = hash_type & LEGACY_BASE_TYPE_MASK;
        let signed_outputs = if base_type == i32::from(SIGHASH_NONE) {
            1
        } else if base_type == i32::from(SIGHASH_SINGLE) {
            2
        } else {
            0
        };
        let signs_one_input = hash_type & i32::from(SIGHASH_ANYONECANPAY) != 0;
        HashTypeKind {
            position: 3 * usize::from(signs_one_input) + signed_outputs,
        }
    }
}

/// A signature message, whole but for its hash type.
#[derive(Debug, Clone)]
pub(crate) enum SignatureMessage {
    /// The bytes hashed so far, and the compressions spent beside them for this message.
    Hashed {
        hasher: MeteredSha256,
        other_compressions: u64,
    },
    /// Legacy `SIGHASH_SINGLE` without an output at the input's position: nothing is hashed.
    SingleWithoutOutput,
}

impl SignatureMessage {
    /// The hash signed with `hash_type`, which must be of the kind the message was made for.
    /// Its count of compressions holds what it added: the message's own the first time only.
    fn hash_with(&mut self, hash_type: i32) -> SignatureHash {
        let (hasher, other_compressions) = match self {
            SignatureMessage::Hashed {
                hasher,
                other_compressions,
            } => (hasher, other_compressions),
            SignatureMessage::SingleWithoutOutput => {
                return SignatureHash {
                    digest: SINGLE_WITHOUT_OUTPUT_DIGEST,
                    compressions: 0,
                };
            }
        };
        let mut finished = hasher.clone();
        finished.update(&hash_type.to_le_bytes());
        let (digest, message_compressions) = finished.finalize_double();
        let compressions = message_compressions.saturating_add(*other_compressions);
        hasher.leave_out_whole_blocks();
        *other_compressions = 0;
        SignatureHash {
            digest,
            compressions,
        }
    }

    /// The hash of a message used once.
    pub(crate) fn into_hash_with(mut self, hash_type: i32) -> SignatureHash {
        self.hash_with(hash_type)
    }
}

/// A message kept, and the last hash made from it.
#[derive(Debug, Clone)]
struct KeptMessage {
    script_code: Vec<u8>,
    message: SignatureMessage,
    last_hash_type: i32,
    last_digest: [u8; DIGEST_BYTES],
}

/// The last signature message of each kind of hash type, for the signatures of one input
/// under one signature version.
#[derive(Debug, Clone, Default)]
pub(crate) struct SignatureMessageCache {
    kept_messages: [Option<KeptMessage>; HASH_TYPE_KIND_COUNT],
}

/// A signature hash asked of the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachedSignatureHash {
    /// The very hash made last for the same request: no work.
    Kept([u8; DIGEST_BYTES]),
    /// Made now, from a kept message or a new one: the work it added.
    Computed(SignatureHash),
}

impl CachedSignatureHash {
    /// The 32-byte message the signature signs.
    pub(crate) const fn digest(&self) -> [u8; DIGEST_BYTES] {
        match self {
            CachedSignatureHash::Kept(digest) => *digest,
            CachedSignatureHash::Computed(hash) => hash.digest,
        }
    }
}

impl SignatureMessageCache {
    /// The hash signed over `script_code` with `hash_type`; `hash_message` makes the message
    /// when none is kept for them.
    pub(super) fn hash_of<Failure>(
        &mut self,
        script_code: &[u8],
        hash_type: i32,
        hash_message: impl FnOnce() -> Result<SignatureMessage, Failure>,
    ) -> Result<CachedSignatureHash, Failure> {
        let kind = HashTypeKind::of_hash_type(hash_type);
        // A kind's position is always within the array: the fallback keeps nothing.
        let Some(slot) = self.kept_messages.get_mut(kind.position) else {
            let hash = hash_message()?.into_hash_with(hash_type);
            return Ok(CachedSignatureHash::Computed(hash));
        };
        if let Some(kept) = slot
            && kept.script_code == script_code
        {
            return Ok(kept.hash_with(hash_type));
        }
        let mut message = hash_message()?;
        let hash = message.hash_with(hash_type);
        *slot = Some(KeptMessage {
            script_code: script_code.to_vec(),
            message,
            last_hash_type: hash_type,
            last_digest: hash.digest,
        });
        Ok(CachedSignatureHash::Computed(hash))
    }
}

impl KeptMessage {
    fn hash_with(&mut self, hash_type: i32) -> CachedSignatureHash {
        if self.last_hash_type == hash_type {
            return CachedSignatureHash::Kept(self.last_digest);
        }
        let hash = self.message.hash_with(hash_type);
        self.last_hash_type = hash_type;
        self.last_digest = hash.digest;
        CachedSignatureHash::Computed(hash)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput,
        Txid, Witness,
    };

    use super::*;
    use crate::sighash::{SpentOutput, TransactionDigests};

    const SCRIPT_CODE: [u8; 3] = [0x51, 0x75, 0x51];
    const OTHER_SCRIPT_CODE: [u8; 2] = [0x52, 0x75];
    /// Two inputs and one output: `SIGHASH_SINGLE` has no output for the second input.
    const INPUT_WITHOUT_OUTPUT: usize = 1;

    fn transaction() -> Transaction {
        let input = |index: u8| TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
                output_index: u32::from(index),
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Witness::default(),
        };
        Transaction {
            version: 2,
            inputs: vec![input(1), input(2)],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(1_000),
                script_pubkey: vec![0x51; 200].into(),
            }],
            lock_time: 0,
        }
    }

    fn spent_outputs() -> Vec<SpentOutput> {
        let spent = SpentOutput {
            amount_sats: 5_000,
            script_pubkey: vec![0x51],
        };
        vec![spent.clone(), spent]
    }

    /// Every hash type a signature can carry, for both inputs and both versions, in an order
    /// that comes back to each kind again and again.
    #[test]
    fn passing_every_hash_type_gets_from_the_cache_the_hash_made_without_it() {
        let (transaction, spent_outputs) = (transaction(), spent_outputs());
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        for input_index in 0..2 {
            let mut legacy_cache = SignatureMessageCache::default();
            let mut segwit_cache = SignatureMessageCache::default();
            for hash_type in 0..=0xff {
                let legacy = digests
                    .legacy_cached(&mut legacy_cache, input_index, &SCRIPT_CODE, hash_type)
                    .unwrap();
                let segwit = digests
                    .segwit_v0_cached(&mut segwit_cache, input_index, &SCRIPT_CODE, hash_type)
                    .unwrap();
                let plain_legacy = digests.legacy(input_index, &SCRIPT_CODE, hash_type);
                let plain_segwit = digests.segwit_v0(input_index, &SCRIPT_CODE, hash_type);
                assert_eq!(
                    legacy.digest(),
                    plain_legacy.unwrap().digest,
                    "{hash_type:#x}"
                );
                assert_eq!(
                    segwit.digest(),
                    plain_segwit.unwrap().digest,
                    "{hash_type:#x}"
                );
            }
        }
    }

    #[test]
    fn breaking_a_message_kept_for_a_script_never_serves_another() {
        let (transaction, spent_outputs) = (transaction(), spent_outputs());
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let mut cache = SignatureMessageCache::default();
        let first = digests
            .legacy_cached(&mut cache, 0, &SCRIPT_CODE, 1)
            .unwrap();

        let other = digests
            .legacy_cached(&mut cache, 0, &OTHER_SCRIPT_CODE, 1)
            .unwrap();

        let plain = digests.legacy(0, &OTHER_SCRIPT_CODE, 1).unwrap();
        assert_eq!(other, CachedSignatureHash::Computed(plain));
        assert_ne!(other.digest(), first.digest());
    }

    /// Two scripts of the same length are still two scripts: so are those that two signatures sign, each taken out in turn of a
    /// script that holds both.
    #[test]
    fn breaking_a_message_kept_for_a_script_never_serves_another_of_the_same_length() {
        const SCRIPT_CODE_OF_THE_SAME_LENGTH: [u8; 3] = [0x52, 0x75, 0x51];
        let (transaction, spent_outputs) = (transaction(), spent_outputs());
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let mut legacy_cache = SignatureMessageCache::default();
        let mut segwit_cache = SignatureMessageCache::default();
        for script_code in [SCRIPT_CODE, SCRIPT_CODE_OF_THE_SAME_LENGTH, SCRIPT_CODE] {
            let legacy = digests.legacy_cached(&mut legacy_cache, 0, &script_code, 1);
            let segwit = digests.segwit_v0_cached(&mut segwit_cache, 0, &script_code, 1);

            let plain_legacy = digests.legacy(0, &script_code, 1).unwrap();
            let plain_segwit = digests.segwit_v0(0, &script_code, 1).unwrap();
            assert_eq!(legacy, Ok(CachedSignatureHash::Computed(plain_legacy)));
            assert_eq!(segwit, Ok(CachedSignatureHash::Computed(plain_segwit)));
        }
    }

    /// The first hash of a message counts what it counted without the cache.
    #[test]
    fn neutral_the_first_hash_counts_the_same_work_as_without_the_cache() {
        let (transaction, spent_outputs) = (transaction(), spent_outputs());
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let single = i32::from(SIGHASH_SINGLE);
        for hash_type in [1, 2, single, 0x81, 0x82, 0x83] {
            let mut cache = SignatureMessageCache::default();
            let cached = digests.segwit_v0_cached(&mut cache, 0, &SCRIPT_CODE, hash_type);
            let plain = digests.segwit_v0(0, &SCRIPT_CODE, hash_type).unwrap();
            assert_eq!(cached, Ok(CachedSignatureHash::Computed(plain)));
        }
    }

    /// Back to a hash type already seen: the same hash, whatever came between.
    #[test]
    fn inverse_a_hash_type_met_again_gets_its_first_hash_back() {
        let (transaction, spent_outputs) = (transaction(), spent_outputs());
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let mut cache = SignatureMessageCache::default();
        let mut hash_with = |hash_type| {
            let hash =
                digests.legacy_cached(&mut cache, INPUT_WITHOUT_OUTPUT, &SCRIPT_CODE, hash_type);
            hash.unwrap()
        };

        let first = hash_with(0x01);
        let between = hash_with(0x21);
        let single_without_output = hash_with(0x03);
        let again = hash_with(0x01);

        assert_eq!(again.digest(), first.digest());
        assert_ne!(between.digest(), first.digest());
        assert_eq!(single_without_output.digest(), SINGLE_WITHOUT_OUTPUT_DIGEST);
        assert_eq!(hash_with(0x01), CachedSignatureHash::Kept(first.digest()));
    }

    #[test]
    fn derived_there_are_six_kinds_of_hash_types() {
        let mut seen = [false; HASH_TYPE_KIND_COUNT];
        for hash_type in 0..=0xff {
            let position = HashTypeKind::of_hash_type(hash_type).position;
            let base = hash_type & LEGACY_BASE_TYPE_MASK;
            let expected = 3 * usize::from(hash_type & 0x80 != 0)
                + 2 * usize::from(base == 3)
                + usize::from(base == 2);
            assert_eq!(position, expected, "{hash_type:#x}");
            seen[position] = true;
        }
        assert!(seen.iter().all(|is_seen| *is_seen));
    }
}
