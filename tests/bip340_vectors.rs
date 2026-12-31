// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The vectors of BIP340 (`bip340-test-vectors.csv`), valid and invalid signatures.

use bitcoin::hex::FromHex;
use bitcoin2050_script::{SignatureError, SignatureVerifier};

const BIP340_VECTORS: &str = include_str!("data/bip340-test-vectors.csv");

/// Rows of the file, and those with a message of 32 bytes: the others are not for Bitcoin.
const VECTOR_COUNT: usize = 19;
const THIRTY_TWO_BYTE_MESSAGE_COUNT: usize = 15;

/// The vectors whose public key is not the x coordinate of a point of the curve.
const INVALID_KEY_VECTORS: [usize; 2] = [5, 14];

struct Vector {
    index: usize,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    is_valid: bool,
}

fn vectors() -> Vec<Vector> {
    let mut vectors = Vec::new();
    for line in BIP340_VECTORS.lines().skip(1) {
        let fields: Vec<&str> = line.split(',').collect();
        vectors.push(Vector {
            index: fields[0].parse().unwrap(),
            public_key: Vec::<u8>::from_hex(fields[2]).unwrap(),
            message: Vec::<u8>::from_hex(fields[4]).unwrap(),
            signature: Vec::<u8>::from_hex(fields[5]).unwrap(),
            is_valid: fields[6] == "TRUE",
        });
    }
    vectors
}

fn verify(vector: &Vector) -> Result<(), SignatureError> {
    let message: [u8; 32] = vector.message.as_slice().try_into().unwrap();
    let signature: [u8; 64] = vector.signature.as_slice().try_into().unwrap();
    let public_key: [u8; 32] = vector.public_key.as_slice().try_into().unwrap();
    SignatureVerifier::new().verify_schnorr(&message, &signature, &public_key)
}

fn bitcoin_vectors() -> Vec<Vector> {
    vectors()
        .into_iter()
        .filter(|vector| vector.message.len() == 32)
        .collect()
}

#[test]
fn passing_every_valid_vector_verifies() {
    for vector in bitcoin_vectors().iter().filter(|vector| vector.is_valid) {
        assert_eq!(verify(vector), Ok(()), "vector {}", vector.index);
    }
}

#[test]
fn breaking_every_invalid_vector_is_refused_with_its_reason() {
    for vector in bitcoin_vectors().iter().filter(|vector| !vector.is_valid) {
        let expected = if INVALID_KEY_VECTORS.contains(&vector.index) {
            SignatureError::MalformedXOnlyPublicKey
        } else {
            SignatureError::Mismatch
        };

        assert_eq!(verify(vector), Err(expected), "vector {}", vector.index);
    }
}

/// A valid signature checked against another valid vector's key fails: the verdict
/// depends on the key, not only on the signature.
#[test]
fn neutral_valid_signature_under_another_key_is_a_mismatch() {
    let vectors = bitcoin_vectors();
    let mut swapped = Vector {
        index: vectors[1].index,
        public_key: vectors[2].public_key.clone(),
        message: vectors[1].message.clone(),
        signature: vectors[1].signature.clone(),
        is_valid: false,
    };

    assert_eq!(verify(&swapped), Err(SignatureError::Mismatch));
    swapped.public_key.clone_from(&vectors[1].public_key);
    assert_eq!(verify(&swapped), Ok(()));
}

/// Flipping the message of a valid vector breaks it; flipping it back restores it.
#[test]
fn inverse_flipping_the_message_twice_gives_the_verdict_back() {
    let mut vector = bitcoin_vectors().into_iter().next().unwrap();
    vector.message[0] ^= 0x80;
    let flipped = verify(&vector);
    vector.message[0] ^= 0x80;

    assert_eq!(flipped, Err(SignatureError::Mismatch));
    assert_eq!(verify(&vector), Ok(()));
}

#[test]
fn derived_vector_counts_match_the_file() {
    assert_eq!(vectors().len(), VECTOR_COUNT);
    assert_eq!(bitcoin_vectors().len(), THIRTY_TWO_BYTE_MESSAGE_COUNT);
}
