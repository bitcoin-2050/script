// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the output of a taproot script path commits to (BIP341, "Script validation rules"): the
//! hash of the leaf, the Merkle path of the control block, the tweak, and the check that the
//! output key is the internal key tweaked by it.

use std::fmt;

use bitcoin2050_primitives::write_compact_size;

use crate::hashing::{DIGEST_BYTES, Tag, tagged_hasher};
use crate::signature::{SignatureVerifier, TAP_TWEAK_BYTES, TweakedKey, X_ONLY_PUBLIC_KEY_BYTES};

/// The size of a control block without a path: its first byte and the internal key.
pub const CONTROL_BLOCK_BASE_BYTES: usize = 1 + X_ONLY_PUBLIC_KEY_BYTES;
/// The size of one node of the Merkle path.
pub const CONTROL_BLOCK_NODE_BYTES: usize = DIGEST_BYTES;
/// The deepest path allowed (BIP341).
pub const CONTROL_BLOCK_MAX_NODE_COUNT: usize = 128;
/// The largest control block, 4,129 bytes.
pub const CONTROL_BLOCK_MAX_BYTES: usize =
    CONTROL_BLOCK_BASE_BYTES + CONTROL_BLOCK_NODE_BYTES * CONTROL_BLOCK_MAX_NODE_COUNT;
/// The bits of the control block's first byte that hold the leaf version.
pub const LEAF_VERSION_MASK: u8 = 0xfe;
/// The leaf version of tapscript (BIP342).
pub const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;
/// The parity bit of the control block's first byte.
const OUTPUT_KEY_PARITY_BIT: u8 = 0x01;
/// The first byte of an annex (BIP341).
pub const ANNEX_TAG: u8 = 0x50;
/// An annex can only follow at least one other witness element (BIP341).
const SMALLEST_WITNESS_WITH_ANNEX: usize = 2;

/// The annex of a taproot witness: with two elements or more, a last element that
/// starts with [`ANNEX_TAG`] (BIP341, "Script validation rules").
#[must_use]
pub fn annex_of(witness_items: &[Vec<u8>]) -> Option<&[u8]> {
    let last_item = witness_items.last().map(Vec::as_slice);
    annex_at_the_end(witness_items.len(), last_item)
}

/// [`annex_of`], from what it depends on: how many items the witness has, and the last one.
pub(crate) fn annex_at_the_end(item_count: usize, last_item: Option<&[u8]>) -> Option<&[u8]> {
    if item_count < SMALLEST_WITNESS_WITH_ANNEX {
        return None;
    }
    let last = last_item?;
    if last.first() != Some(&ANNEX_TAG) {
        return None;
    }
    Some(last)
}

/// Why a script path spend does not commit to its output key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentError {
    /// The control block does not have 33 bytes plus a multiple of 32, up to 4,129.
    ControlBlockSize {
        /// Size found.
        size_bytes: usize,
    },
    /// The output key is not the internal key tweaked by the script tree.
    Mismatch,
}

impl fmt::Display for CommitmentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitmentError::ControlBlockSize { size_bytes } => write!(
                formatter,
                "a control block of {size_bytes} bytes, not 33 plus a multiple of 32 up to 4129"
            ),
            CommitmentError::Mismatch => {
                formatter.write_str("the output key does not commit to the script")
            }
        }
    }
}

impl std::error::Error for CommitmentError {}

/// A control block whose size is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlBlock<'witness> {
    /// The leaf version, parity bit cleared.
    pub leaf_version: u8,
    /// The parity of the output key's y coordinate.
    pub has_odd_y: bool,
    /// The internal key.
    pub internal_key: &'witness [u8; X_ONLY_PUBLIC_KEY_BYTES],
    /// The Merkle path, 32 bytes per node, from the leaf up.
    pub path: &'witness [u8],
}

impl<'witness> ControlBlock<'witness> {
    /// Reads a control block.
    ///
    /// # Errors
    ///
    /// [`CommitmentError::ControlBlockSize`].
    pub fn parse(bytes: &'witness [u8]) -> Result<Self, CommitmentError> {
        let size_error = CommitmentError::ControlBlockSize {
            size_bytes: bytes.len(),
        };
        let is_size_valid = (CONTROL_BLOCK_BASE_BYTES..=CONTROL_BLOCK_MAX_BYTES)
            .contains(&bytes.len())
            && (bytes.len() - CONTROL_BLOCK_BASE_BYTES).is_multiple_of(CONTROL_BLOCK_NODE_BYTES);
        if !is_size_valid {
            return Err(size_error);
        }
        let (base, path) = bytes.split_at(CONTROL_BLOCK_BASE_BYTES);
        let Some((&first_byte, internal_key)) = base.split_first() else {
            return Err(size_error);
        };
        let internal_key = internal_key.try_into().map_err(|_| size_error)?;
        Ok(Self {
            leaf_version: first_byte & LEAF_VERSION_MASK,
            has_odd_y: first_byte & OUTPUT_KEY_PARITY_BIT != 0,
            internal_key,
            path,
        })
    }
}

/// `TaggedHash("TapLeaf", leaf_version || compact_size(script) || script)`.
#[must_use]
pub fn tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut hasher = tagged_hasher(Tag::Leaf);
    hasher.update(&[leaf_version]);
    let mut length_prefix = Vec::new();
    // A length in memory fits in 64 bits.
    let script_length = u64::try_from(script.len()).unwrap_or(u64::MAX);
    write_compact_size(&mut length_prefix, script_length);
    hasher.update(&length_prefix);
    hasher.update(script);
    hasher.into_digest()
}

/// The Merkle root reached from `leaf_hash` through `path`: each step hashes the two
/// children in lexicographic order under the tag `TapBranch`.
#[must_use]
pub fn merkle_root(leaf_hash: [u8; DIGEST_BYTES], path: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut node = leaf_hash;
    let (sibling_nodes, _) = path.as_chunks::<CONTROL_BLOCK_NODE_BYTES>();
    for sibling in sibling_nodes {
        let (smaller, larger) = if node.as_slice() < sibling.as_slice() {
            (&node, sibling)
        } else {
            (sibling, &node)
        };
        let mut hasher = tagged_hasher(Tag::Branch);
        hasher.update(smaller);
        hasher.update(larger);
        node = hasher.into_digest();
    }
    node
}

/// `TaggedHash("TapTweak", internal_key || merkle_root)`.
#[must_use]
pub fn tap_tweak(
    internal_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
    merkle_root: &[u8; DIGEST_BYTES],
) -> [u8; TAP_TWEAK_BYTES] {
    let mut hasher = tagged_hasher(Tag::Tweak);
    hasher.update(internal_key);
    hasher.update(merkle_root);
    hasher.into_digest()
}

/// Checks that `output_key` commits to `script` under `control_block`, and gives the hash of the
/// leaf, which the signatures of a tapscript sign.
///
/// # Errors
///
/// [`CommitmentError::Mismatch`].
pub fn verify_commitment(
    verifier: &SignatureVerifier,
    control_block: &ControlBlock<'_>,
    output_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
    script: &[u8],
) -> Result<[u8; DIGEST_BYTES], CommitmentError> {
    let tapleaf_hash = tapleaf_hash(control_block.leaf_version, script);
    let root = merkle_root(tapleaf_hash, control_block.path);
    let tweak = tap_tweak(control_block.internal_key, &root);
    let tweaked_key = TweakedKey {
        x_only_key: output_key,
        has_odd_y: control_block.has_odd_y,
    };
    // Whether the internal key is no key at all or gives another output key, nothing commits to
    // the script.
    verifier
        .verify_taproot_tweak(control_block.internal_key, tweaked_key, tweak)
        .map_err(|_| CommitmentError::Mismatch)?;
    Ok(tapleaf_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_smallest_control_block_has_no_path() {
        let mut bytes = [0x02; CONTROL_BLOCK_BASE_BYTES];
        bytes[0] = TAPSCRIPT_LEAF_VERSION | OUTPUT_KEY_PARITY_BIT;

        let control_block = ControlBlock::parse(&bytes).unwrap();

        assert_eq!(control_block.leaf_version, TAPSCRIPT_LEAF_VERSION);
        assert!(control_block.has_odd_y);
        assert_eq!(control_block.path, &[] as &[u8]);
    }

    #[test]
    fn breaking_control_block_between_two_node_counts_is_refused_with_its_size() {
        let bytes = [0xc0; CONTROL_BLOCK_BASE_BYTES + 1];

        assert_eq!(
            ControlBlock::parse(&bytes),
            Err(CommitmentError::ControlBlockSize {
                size_bytes: CONTROL_BLOCK_BASE_BYTES + 1
            })
        );
    }

    #[test]
    fn breaking_control_block_one_node_too_deep_is_refused() {
        let bytes = vec![0xc0; CONTROL_BLOCK_MAX_BYTES + CONTROL_BLOCK_NODE_BYTES];

        assert!(matches!(
            ControlBlock::parse(&bytes),
            Err(CommitmentError::ControlBlockSize { .. })
        ));
    }

    #[test]
    fn neutral_branch_hash_does_not_depend_on_the_order_of_the_children() {
        let left = [0x11; DIGEST_BYTES];
        let right = [0x22; DIGEST_BYTES];

        let from_left = merkle_root(left, &right);
        let from_right = merkle_root(right, &left);

        assert_eq!(from_left, from_right);
    }

    #[test]
    fn inverse_empty_path_gives_back_the_leaf() {
        let leaf = [0x33; DIGEST_BYTES];

        assert_eq!(merkle_root(leaf, &[]), leaf);
    }

    #[test]
    fn passing_an_annex_is_the_last_of_two_elements_or_more() {
        let annex = vec![ANNEX_TAG, 0x01];
        let with_annex = [vec![0x01; 64], annex.clone()];

        assert_eq!(annex_of(&with_annex), Some(annex.as_slice()));
    }

    #[test]
    fn breaking_a_last_element_without_the_tag_is_not_an_annex() {
        let witness = [vec![0x01; 64], vec![0x51, 0x01]];

        assert_eq!(annex_of(&witness), None);
    }

    #[test]
    fn neutral_an_empty_last_element_is_not_an_annex() {
        let witness = [vec![0x01; 64], Vec::new()];

        assert_eq!(annex_of(&witness), None);
    }

    /// Alone, what looks like an annex is the signature of a key path spend.
    #[test]
    fn inverse_a_lone_element_is_never_an_annex() {
        let lone_element = [vec![ANNEX_TAG, 0x01]];

        assert_eq!(annex_of(&lone_element), None);
        assert_eq!(annex_of(&[]), None);
    }

    #[test]
    fn derived_the_largest_control_block_has_4129_bytes() {
        assert_eq!(CONTROL_BLOCK_MAX_BYTES, 4129);
    }
}
