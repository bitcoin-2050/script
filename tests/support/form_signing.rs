// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keys and signatures for the common forms, drawn from a seed.

#![allow(
    dead_code,
    reason = "each user of the keys uses a different part of the support"
)]

use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

use super::generator::SeededGenerator;

/// A secret key drawn from the generator (a draw beyond the group order is redrawn).
pub(crate) fn random_secret_key(generator: &mut SeededGenerator) -> SecretKey {
    loop {
        if let Ok(secret_key) = SecretKey::from_slice(&generator.bytes::<32>()) {
            return secret_key;
        }
    }
}

/// An ECDSA signature in the form a script carries: low-S strict DER, then the hash type.
pub(crate) fn ecdsa_signature(secret_key: &SecretKey, digest: [u8; 32], hash_type: u8) -> Vec<u8> {
    let signing = Secp256k1::signing_only();
    let signature = signing.sign_ecdsa(&Message::from_digest(digest), secret_key);
    let mut encoded = signature.serialize_der().to_vec();
    encoded.push(hash_type);
    encoded
}

/// A BIP340 signature, with the hash type appended unless it is `SIGHASH_DEFAULT`.
pub(crate) fn schnorr_signature(keypair: &Keypair, digest: [u8; 32], hash_type: u8) -> Vec<u8> {
    let signing = Secp256k1::signing_only();
    let signature = signing.sign_schnorr_no_aux_rand(&Message::from_digest(digest), keypair);
    let mut encoded = signature.serialize().to_vec();
    if hash_type != 0 {
        encoded.push(hash_type);
    }
    encoded
}

pub(crate) fn compressed_key(secret_key: &SecretKey) -> [u8; 33] {
    PublicKey::from_secret_key(&Secp256k1::signing_only(), secret_key).serialize()
}

pub(crate) fn keypair(secret_key: &SecretKey) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::signing_only(), secret_key)
}

pub(crate) fn x_only_key(keypair: &Keypair) -> [u8; 32] {
    let (x_only, _parity): (XOnlyPublicKey, _) = keypair.x_only_public_key();
    x_only.serialize()
}
