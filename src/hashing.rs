// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SHA-256 that counts its work: the number of 64-byte blocks each hash compresses, which is what
//! a hash costs whatever the machine.
//!
//! Tagged hashes (BIP340) start from the state after `SHA256(tag) || SHA256(tag)`, exactly one
//! block, compressed once per process.

use std::sync::LazyLock;

use bitcoin2050_primitives::{ByteSink, Sha256, ripemd160};

/// SHA-256 digest size.
pub(crate) const DIGEST_BYTES: usize = 32;

/// SHA-256 compresses 64-byte blocks (FIPS 180-4, section 5.1.1).
const SHA256_BLOCK_BYTES: u64 = 64;

/// A tagged hash starts with the tag's digest twice: exactly one block (BIP340).
const TAG_PREFIX_BYTES: u64 = 64;

/// The padding adds at least one `0x80` byte and the 8-byte message length.
const SHA256_MINIMUM_PADDING_BYTES: u64 = 9;

/// Compressions SHA-256 makes for a message of `message_bytes`.
fn sha256_compressions(message_bytes: u64) -> u64 {
    message_bytes
        .saturating_add(SHA256_MINIMUM_PADDING_BYTES)
        .div_ceil(SHA256_BLOCK_BYTES)
}

/// SHA-256 that remembers how many bytes it was fed, to count its compressions.
#[derive(Debug, Clone)]
pub(crate) struct MeteredSha256 {
    hasher: Sha256,
    message_bytes: u64,
    /// Blocks already compressed and counted elsewhere: those of a tag, compressed once per
    /// process, or those of a signature message, counted with its first hash.
    midstate_blocks: u64,
}

impl MeteredSha256 {
    /// A hasher with no input.
    pub(crate) fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            message_bytes: 0,
            midstate_blocks: 0,
        }
    }

    /// Adds bytes to the message.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        // A length in memory fits in 64 bits.
        let added_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.message_bytes = self.message_bytes.saturating_add(added_bytes);
    }

    /// The digest, and the compressions this hash made beyond its starting midstate.
    pub(crate) fn finalize(self) -> ([u8; DIGEST_BYTES], u64) {
        let compressions =
            sha256_compressions(self.message_bytes).saturating_sub(self.midstate_blocks);
        (self.hasher.finalize(), compressions)
    }

    /// The digest alone.
    pub(crate) fn into_digest(self) -> [u8; DIGEST_BYTES] {
        self.hasher.finalize()
    }

    /// Leaves the whole blocks fed so far out of the count from now on: a hash made again
    /// from this state does not compress them again.
    pub(crate) fn leave_out_whole_blocks(&mut self) {
        self.midstate_blocks = self.message_bytes / SHA256_BLOCK_BYTES;
    }

    /// SHA-256 applied twice: the second pass hashes 32 bytes, one compression.
    pub(crate) fn finalize_double(self) -> ([u8; DIGEST_BYTES], u64) {
        let (first_digest, first_compressions) = self.finalize();
        let mut second_pass = MeteredSha256::new();
        second_pass.update(&first_digest);
        let (digest, second_compressions) = second_pass.finalize();
        (digest, first_compressions + second_compressions)
    }
}

impl ByteSink for MeteredSha256 {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// The BIP340 tags this crate hashes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tag {
    /// `TapSighash`: the BIP341 signature message.
    Sighash,
    /// `TapLeaf`: a leaf of the script tree.
    Leaf,
    /// `TapBranch`: an inner node of the script tree.
    Branch,
    /// `TapTweak`: the tweak of the internal key.
    Tweak,
}

impl Tag {
    fn name(self) -> &'static [u8] {
        match self {
            Tag::Sighash => b"TapSighash",
            Tag::Leaf => b"TapLeaf",
            Tag::Branch => b"TapBranch",
            Tag::Tweak => b"TapTweak",
        }
    }
}

/// The midstate of each tag, computed on first use and never changed after.
struct TagMidstates {
    sighash: MeteredSha256,
    leaf: MeteredSha256,
    branch: MeteredSha256,
    tweak: MeteredSha256,
}

static TAG_MIDSTATES: LazyLock<TagMidstates> = LazyLock::new(|| TagMidstates {
    sighash: tag_midstate(Tag::Sighash),
    leaf: tag_midstate(Tag::Leaf),
    branch: tag_midstate(Tag::Branch),
    tweak: tag_midstate(Tag::Tweak),
});

/// The state after `SHA256(tag) || SHA256(tag)`: exactly one block.
fn tag_midstate(tag: Tag) -> MeteredSha256 {
    let tag_digest = Sha256::digest(tag.name());
    let mut midstate = MeteredSha256::new();
    midstate.update(&tag_digest);
    midstate.update(&tag_digest);
    midstate.midstate_blocks = TAG_PREFIX_BYTES / SHA256_BLOCK_BYTES;
    midstate
}

/// A hasher for the BIP340 tagged hash `tag`, its prefix already compressed.
pub(crate) fn tagged_hasher(tag: Tag) -> MeteredSha256 {
    let midstates = &*TAG_MIDSTATES;
    match tag {
        Tag::Sighash => midstates.sighash.clone(),
        Tag::Leaf => midstates.leaf.clone(),
        Tag::Branch => midstates.branch.clone(),
        Tag::Tweak => midstates.tweak.clone(),
    }
}

/// Size of a `HASH160` digest.
pub(crate) const HASH160_BYTES: usize = 20;

/// `RIPEMD160(SHA256(data))`: the hash of the key or of the script in P2PKH, P2WPKH and P2SH.
pub(crate) fn hash160(data: &[u8]) -> [u8; HASH160_BYTES] {
    ripemd160(&Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of the empty message (FIPS 180-4 examples).
    const EMPTY_MESSAGE_SHA256: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];

    #[test]
    fn passing_empty_message_digest_and_one_compression() {
        let (digest, compressions) = MeteredSha256::new().finalize();

        assert_eq!(digest, EMPTY_MESSAGE_SHA256);
        assert_eq!(compressions, 1);
    }

    #[test]
    fn breaking_message_one_byte_too_long_for_one_block_needs_two() {
        assert_eq!(sha256_compressions(55), 1);
        assert_eq!(sha256_compressions(56), 2);
    }

    #[test]
    fn neutral_splitting_the_input_changes_neither_digest_nor_count() {
        let mut whole = MeteredSha256::new();
        whole.update(&[0x5a; 200]);
        let mut split = MeteredSha256::new();
        split.update(&[0x5a; 7]);
        split.update(&[0x5a; 193]);

        assert_eq!(whole.finalize(), split.finalize());
    }

    #[test]
    fn inverse_tagged_midstate_equals_hashing_the_prefix_again() {
        let tag_digest = Sha256::digest(b"TapLeaf");
        let mut from_scratch = MeteredSha256::new();
        from_scratch.update(&tag_digest);
        from_scratch.update(&tag_digest);
        from_scratch.update(b"leaf");
        let mut from_midstate = tagged_hasher(Tag::Leaf);
        from_midstate.update(b"leaf");

        let (scratch_digest, scratch_compressions) = from_scratch.finalize();
        let (midstate_digest, midstate_compressions) = from_midstate.finalize();

        assert_eq!(scratch_digest, midstate_digest);
        assert_eq!(scratch_compressions, midstate_compressions + 1);
    }

    #[test]
    fn derived_double_sha256_costs_one_more_compression() {
        let mut hasher = MeteredSha256::new();
        hasher.update(b"abc");

        let (_, compressions) = hasher.finalize_double();

        assert_eq!(compressions, 2);
    }

    #[test]
    fn derived_the_hash160_of_a_known_key() {
        // BIP143, "Native P2WPKH": the key 025476c2... hashes to 1d0f172a...
        let public_key = [
            0x02, 0x54, 0x76, 0xc2, 0xe8, 0x31, 0x88, 0x36, 0x8d, 0xa1, 0xff, 0x3e, 0x29, 0x2e,
            0x7a, 0xca, 0xfc, 0xdb, 0x35, 0x66, 0xbb, 0x0a, 0xd2, 0x53, 0xf6, 0x2f, 0xc7, 0x0f,
            0x07, 0xae, 0xee, 0x63, 0x57,
        ];

        let digest = hash160(&public_key);

        assert_eq!(digest.get(..4), Some(&[0x1d, 0x0f, 0x17, 0x2a][..]));
    }

    /// The blocks already hashed are left out, and what is not a whole block yet is not.
    #[test]
    fn derived_only_whole_blocks_are_left_out_of_the_count() {
        for (fed_bytes, compressions_left) in
            [(63, 2), (64, 1), (130, 1), (192, 1), (247, 1), (248, 2)]
        {
            let mut hasher = MeteredSha256::new();
            hasher.update(&vec![0x5a; fed_bytes]);
            hasher.leave_out_whole_blocks();

            let (_digest, compressions) = hasher.finalize();

            assert_eq!(compressions, compressions_left, "{fed_bytes} bytes");
        }
    }
}
