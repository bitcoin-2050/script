// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keys, signatures and the hashes they sign. The signatures are libsecp256k1's, over the
//! signature hashes of this crate, which the vectors check.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use bitcoin_hashes::{Hash, hash160};
use bitcoin2050_primitives::{Sha256, Transaction};
use bitcoin2050_script::{SpentOutput, sighash::TransactionDigests};
use secp256k1::ecdsa::Signature;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

/// The tag of a hybrid public key with an even, or odd, y coordinate (BIP-less legacy
/// encoding that libsecp256k1 still parses).
const HYBRID_EVEN_TAG: u8 = 0x06;
const HYBRID_ODD_TAG: u8 = 0x07;
const DER_SEQUENCE_LENGTH_POSITION: usize = 1;
const DER_R_LENGTH_POSITION: usize = 3;
const DER_R_START: usize = 4;

/// A secret key made of one repeated byte (`1..=0x7f` stays below the group order).
pub(crate) fn secret_key(repeated_byte: u8) -> SecretKey {
    SecretKey::from_slice(&[repeated_byte; 32]).unwrap()
}

pub(crate) fn compressed_key(secret_key: &SecretKey) -> Vec<u8> {
    let public_key = PublicKey::from_secret_key(&Secp256k1::signing_only(), secret_key);
    public_key.serialize().to_vec()
}

pub(crate) fn uncompressed_key(secret_key: &SecretKey) -> Vec<u8> {
    let public_key = PublicKey::from_secret_key(&Secp256k1::signing_only(), secret_key);
    public_key.serialize_uncompressed().to_vec()
}

/// The hybrid encoding of the key: the uncompressed one, tagged with the y parity.
pub(crate) fn hybrid_key(secret_key: &SecretKey) -> Vec<u8> {
    let mut key = uncompressed_key(secret_key);
    let has_odd_y = key[64] & 1 == 1;
    key[0] = if has_odd_y {
        HYBRID_ODD_TAG
    } else {
        HYBRID_EVEN_TAG
    };
    key
}

/// A low-S strict-DER signature of `digest`, then the hash type byte.
pub(crate) fn sign(secret_key: &SecretKey, digest: [u8; 32], hash_type: u8) -> Vec<u8> {
    let signing = Secp256k1::signing_only();
    let signature = signing.sign_ecdsa(&Message::from_digest(digest), secret_key);
    let mut encoded = signature.serialize_der().to_vec();
    encoded.push(hash_type);
    encoded
}

/// The same signature with S replaced by its negation, `n - S`: still valid, but high.
pub(crate) fn with_high_s(signature_with_hash_type: &[u8]) -> Vec<u8> {
    let (der, hash_type) = signature_with_hash_type.split_at(signature_with_hash_type.len() - 1);
    let compact = Signature::from_der(der).unwrap().serialize_compact();
    let (r_bytes, s_bytes) = compact.split_at(32);
    let negated_s = SecretKey::from_slice(s_bytes)
        .unwrap()
        .negate()
        .secret_bytes();
    let mut high_compact = [0; 64];
    high_compact[..32].copy_from_slice(r_bytes);
    high_compact[32..].copy_from_slice(&negated_s);
    let mut encoded = Signature::from_compact(&high_compact)
        .unwrap()
        .serialize_der()
        .to_vec();
    encoded.extend_from_slice(hash_type);
    encoded
}

/// The same signature with a needless zero byte before R: lax DER accepts it, strict
/// DER (BIP66) does not.
pub(crate) fn with_padded_r(signature_with_hash_type: &[u8]) -> Vec<u8> {
    let mut padded = signature_with_hash_type.to_vec();
    padded[DER_SEQUENCE_LENGTH_POSITION] += 1;
    padded[DER_R_LENGTH_POSITION] += 1;
    padded.insert(DER_R_START, 0x00);
    padded
}

pub(crate) fn hash160_of(data: &[u8]) -> Vec<u8> {
    hash160::Hash::hash(data).to_byte_array().to_vec()
}

pub(crate) fn sha256_of(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// The legacy hash input `input_index` signs with `script_code`.
pub(crate) fn legacy_digest(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    input_index: usize,
    script_code: &[u8],
    hash_type: u8,
) -> [u8; 32] {
    let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
    let hash = digests
        .legacy(input_index, script_code, i32::from(hash_type))
        .unwrap();
    hash.digest
}

/// The BIP143 hash input `input_index` signs with `script_code`.
pub(crate) fn segwit_v0_digest(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    input_index: usize,
    script_code: &[u8],
    hash_type: u8,
) -> [u8; 32] {
    let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
    let hash = digests
        .segwit_v0(input_index, script_code, i32::from(hash_type))
        .unwrap();
    hash.digest
}
