// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verdicts of the crate against those of an older libsecp256k1, on signatures drawn from a seed: good ones,
//! ones with a bit changed, and numbers at the limits of the curve. A difference would split a node from the network.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

#[path = "support/generator.rs"]
mod generator;

use bitcoin2050_script::{SignatureError, SignatureVerifier, TweakedKey};
use generator::SeededGenerator;
use secp256k1::{
    All, Keypair, Message, Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey, ecdsa,
    schnorr,
};

/// The draws of each test.
const ROUND_COUNT: usize = 1_000;

/// The order of the group of secp256k1, big-endian (SEC 2, section 2.4.1).
const CURVE_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];
/// The prime of its field, big-endian.
const FIELD_PRIME: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

type Verdict = Result<(), SignatureError>;

/// Both libraries: the crate's verifier, and the older one asked in the same order.
struct BothCurves {
    crate_verifier: SignatureVerifier,
    older: Secp256k1<All>,
}

impl BothCurves {
    fn new() -> BothCurves {
        BothCurves {
            crate_verifier: SignatureVerifier::new(),
            older: Secp256k1::new(),
        }
    }

    /// The verdict on an ECDSA signature, the same from both.
    fn ecdsa(&self, hash: &[u8; 32], der: &[u8], key: &[u8]) -> Verdict {
        let verdict = self.crate_verifier.verify_ecdsa(hash, der, key);
        assert_eq!(
            verdict,
            self.older_ecdsa(hash, der, key),
            "hash {hash:02x?}, signature {der:02x?}, key {key:02x?}"
        );
        verdict
    }

    fn older_ecdsa(&self, hash: &[u8; 32], der: &[u8], key: &[u8]) -> Verdict {
        let key = PublicKey::from_slice(key).map_err(|_| SignatureError::MalformedPublicKey)?;
        let mut signature = ecdsa::Signature::from_der_lax(der)
            .map_err(|_| SignatureError::MalformedEcdsaSignature)?;
        signature.normalize_s();
        self.older
            .verify_ecdsa(&Message::from_digest(*hash), &signature, &key)
            .map_err(|_| SignatureError::Mismatch)
    }

    /// The verdict on a BIP340 signature, the same from both.
    fn schnorr(&self, hash: &[u8; 32], signature: &[u8; 64], key: &[u8; 32]) -> Verdict {
        let verdict = self.crate_verifier.verify_schnorr(hash, signature, key);
        assert_eq!(
            verdict,
            self.older_schnorr(hash, signature, key),
            "hash {hash:02x?}, signature {signature:02x?}, key {key:02x?}"
        );
        verdict
    }

    fn older_schnorr(&self, hash: &[u8; 32], signature: &[u8; 64], key: &[u8; 32]) -> Verdict {
        let key =
            XOnlyPublicKey::from_slice(key).map_err(|_| SignatureError::MalformedXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(signature).unwrap();
        self.older
            .verify_schnorr(&signature, &Message::from_digest(*hash), &key)
            .map_err(|_| SignatureError::Mismatch)
    }

    /// The verdict on a taproot tweak, the same from both.
    fn tweak(&self, internal: &[u8; 32], output: TweakedKey<'_>, tweak: [u8; 32]) -> Verdict {
        let verdict = self
            .crate_verifier
            .verify_taproot_tweak(internal, output, tweak);
        assert_eq!(
            verdict,
            self.older_tweak(internal, output, tweak),
            "internal key {internal:02x?}, output {output:02x?}, tweak {tweak:02x?}"
        );
        verdict
    }

    fn older_tweak(&self, internal: &[u8; 32], output: TweakedKey<'_>, tweak: [u8; 32]) -> Verdict {
        let internal = XOnlyPublicKey::from_slice(internal)
            .map_err(|_| SignatureError::MalformedXOnlyPublicKey)?;
        let tweak = Scalar::from_be_bytes(tweak).map_err(|_| SignatureError::TweakMismatch)?;
        let (tweaked, parity) = internal
            .add_tweak(&self.older, &tweak)
            .map_err(|_| SignatureError::TweakMismatch)?;
        let is_the_output = tweaked.serialize() == *output.x_only_key
            && (parity == Parity::Odd) == output.has_odd_y;
        if !is_the_output {
            return Err(SignatureError::TweakMismatch);
        }
        Ok(())
    }

    fn keypair(&self, generator: &mut SeededGenerator) -> Keypair {
        loop {
            if let Ok(secret_key) = SecretKey::from_slice(&generator.bytes::<32>()) {
                return Keypair::from_secret_key(&self.older, &secret_key);
            }
        }
    }
}

/// `number` plus `step`, big-endian, modulo 2^256.
fn moved_by(number: [u8; 32], step: i16) -> [u8; 32] {
    let mut moved = number;
    let mut carry = step;
    for byte in moved.iter_mut().rev() {
        let sum = i16::from(*byte) + carry;
        *byte = sum.rem_euclid(256).to_le_bytes()[0];
        carry = sum.div_euclid(256);
    }
    moved
}

/// The numbers where a rule of the curve changes, and those beside them.
fn numbers_at_the_limits() -> Vec<[u8; 32]> {
    let mut half_order = CURVE_ORDER;
    let mut carried = 0;
    for byte in &mut half_order {
        let shifted = (*byte >> 1) | (carried << 7);
        carried = *byte & 1;
        *byte = shifted;
    }
    let mut numbers = Vec::new();
    for limit in [[0; 32], half_order, CURVE_ORDER, FIELD_PRIME, [0xFF; 32]] {
        for step in -2..=2 {
            numbers.push(moved_by(limit, step));
        }
    }
    numbers
}

/// `bytes` with one bit changed, drawn from the generator.
fn with_a_bit_changed<const COUNT: usize>(
    generator: &mut SeededGenerator,
    bytes: [u8; COUNT],
) -> [u8; COUNT] {
    let mut changed = bytes;
    changed[generator.index_below(COUNT)] ^= 1 << generator.below(8);
    changed
}

/// `r` and `s` as DER writes them, whatever their values.
fn der_of(compact: &[u8; 64]) -> Vec<u8> {
    let mut integers = Vec::new();
    for number in compact.as_chunks::<32>().0 {
        // One zero byte more, so that no integer is negative: the lax parser takes it.
        integers.extend_from_slice(&[0x02, 33, 0]);
        integers.extend_from_slice(number);
    }
    let mut der = vec![0x30, u8::try_from(integers.len()).unwrap()];
    der.extend_from_slice(&integers);
    der
}

#[test]
fn passing_good_signatures_are_good_for_both() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(1);
    for _ in 0..ROUND_COUNT {
        let keypair = both.keypair(&mut generator);
        let hash = generator.bytes::<32>();
        let message = Message::from_digest(hash);
        let der = both.older.sign_ecdsa(&message, &keypair.secret_key());
        let signature = both.older.sign_schnorr_no_aux_rand(&message, &keypair);
        let x_only_key = keypair.x_only_public_key().0.serialize();

        for key in [
            keypair.public_key().serialize().to_vec(),
            keypair.public_key().serialize_uncompressed().to_vec(),
        ] {
            assert_eq!(both.ecdsa(&hash, &der.serialize_der(), &key), Ok(()));
        }
        assert_eq!(
            both.schnorr(&hash, &signature.serialize(), &x_only_key),
            Ok(())
        );
    }
}

/// One bit changed in the hash, in the signature or in the key: never good, and refused for the same reason.
#[test]
fn breaking_a_changed_bit_is_refused_by_both_for_the_same_reason() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(2);
    for _ in 0..ROUND_COUNT {
        let keypair = both.keypair(&mut generator);
        let hash = generator.bytes::<32>();
        let message = Message::from_digest(hash);
        let compact = both
            .older
            .sign_ecdsa(&message, &keypair.secret_key())
            .serialize_compact();
        let key = keypair.public_key().serialize();
        let signature = both
            .older
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .serialize();
        let x_only_key = keypair.x_only_public_key().0.serialize();
        let other_hash = with_a_bit_changed(&mut generator, hash);
        let other_compact = with_a_bit_changed(&mut generator, compact);
        let other_key = with_a_bit_changed(&mut generator, key);
        let other_signature = with_a_bit_changed(&mut generator, signature);
        let other_x_only_key = with_a_bit_changed(&mut generator, x_only_key);

        assert_eq!(
            both.ecdsa(&other_hash, &der_of(&compact), &key),
            Err(SignatureError::Mismatch)
        );
        assert_ne!(both.ecdsa(&hash, &der_of(&other_compact), &key), Ok(()));
        assert_ne!(both.ecdsa(&hash, &der_of(&compact), &other_key), Ok(()));
        assert_eq!(
            both.schnorr(&other_hash, &signature, &x_only_key),
            Err(SignatureError::Mismatch)
        );
        assert_eq!(
            both.schnorr(&hash, &other_signature, &x_only_key),
            Err(SignatureError::Mismatch)
        );
        assert_ne!(both.schnorr(&hash, &signature, &other_x_only_key), Ok(()));
    }
}

/// Zero, the order, half of it, the prime of the field and their neighbours, in the place of every number.
#[test]
fn breaking_numbers_at_the_limits_get_the_same_verdict() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(3);
    let keypair = both.keypair(&mut generator);
    let key = keypair.public_key().serialize();
    let x_only_key = keypair.x_only_public_key().0.serialize();
    let limits = numbers_at_the_limits();
    for first in &limits {
        for second in &limits {
            let mut pair = [0; 64];
            pair[..32].copy_from_slice(first);
            pair[32..].copy_from_slice(second);
            let output = TweakedKey {
                x_only_key: second,
                has_odd_y: false,
            };

            assert_ne!(both.ecdsa(first, &der_of(&pair), &key), Ok(()));
            assert_ne!(both.schnorr(first, &pair, &x_only_key), Ok(()));
            assert_ne!(both.schnorr(&x_only_key, &pair, first), Ok(()));
            assert_ne!(both.tweak(&x_only_key, output, *first), Ok(()));
            assert_ne!(both.tweak(first, output, *second), Ok(()));
        }
    }
}

/// S or its opposite, in DER as wallets write it or with bytes to spare: the network takes them all.
#[test]
fn neutral_the_ways_to_write_a_signature_do_not_change_its_verdict() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(4);
    for _ in 0..ROUND_COUNT {
        let keypair = both.keypair(&mut generator);
        let hash = generator.bytes::<32>();
        let signature = both
            .older
            .sign_ecdsa(&Message::from_digest(hash), &keypair.secret_key());
        let compact = signature.serialize_compact();
        let mut opposite = compact;
        let opposite_s = SecretKey::from_slice(&compact[32..]).unwrap().negate();
        opposite[32..].copy_from_slice(&opposite_s.secret_bytes());
        let mut with_bytes_after = der_of(&compact);
        with_bytes_after.extend_from_slice(&generator.bytes::<5>());
        let mut hybrid_key = keypair.public_key().serialize_uncompressed();
        hybrid_key[0] = 0x06 | (hybrid_key[64] & 1);

        for der in [der_of(&compact), der_of(&opposite), with_bytes_after] {
            assert_eq!(both.ecdsa(&hash, &der, &hybrid_key), Ok(()));
        }
        hybrid_key[0] ^= 1;
        assert_eq!(
            both.ecdsa(&hash, &der_of(&compact), &hybrid_key),
            Err(SignatureError::MalformedPublicKey)
        );
    }
}

/// A key tweaked by the older library is found again by the crate, and nothing else passes for it.
#[test]
fn inverse_a_tweaked_key_is_found_again_from_its_internal_key() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(5);
    for _ in 0..ROUND_COUNT {
        let keypair = both.keypair(&mut generator);
        let internal = keypair.x_only_public_key().0;
        let tweak = generator.bytes::<32>();
        let scalar = Scalar::from_be_bytes(tweak).unwrap();
        let (tweaked, parity) = internal.add_tweak(&both.older, &scalar).unwrap();
        let output = tweaked.serialize();
        let has_odd_y = parity == Parity::Odd;
        let expected = TweakedKey {
            x_only_key: &output,
            has_odd_y,
        };
        let of_the_other_parity = TweakedKey {
            x_only_key: &output,
            has_odd_y: !has_odd_y,
        };
        let other_tweak = with_a_bit_changed(&mut generator, tweak);

        assert_eq!(both.tweak(&internal.serialize(), expected, tweak), Ok(()));
        for (refused, refused_tweak) in [(of_the_other_parity, tweak), (expected, other_tweak)] {
            assert_eq!(
                both.tweak(&internal.serialize(), refused, refused_tweak),
                Err(SignatureError::TweakMismatch)
            );
        }
    }
}

/// Bytes that nobody signed, of any length: whatever they are taken for, it is the same thing.
#[test]
fn derived_random_bytes_are_read_the_same_way() {
    let both = BothCurves::new();
    let mut generator = SeededGenerator::new(6);
    for _ in 0..ROUND_COUNT {
        let hash = generator.bytes::<32>();
        let compact = generator.bytes::<64>();
        let mut key = generator.bytes::<33>();
        key[0] = 0x02 | (key[0] & 1);
        let signature_length = generator.index_below(80);
        let mut any_signature = generator.byte_vector(signature_length);
        let key_length = generator.index_below(70);
        let any_key = generator.byte_vector(key_length);
        // The lengths stay on one byte: longer ones are refused by the crate before any library reads them.
        for byte in &mut any_signature {
            *byte &= 0x7F;
        }

        assert_ne!(both.ecdsa(&hash, &der_of(&compact), &key), Ok(()));
        assert_ne!(both.ecdsa(&hash, &any_signature, &key), Ok(()));
        assert_ne!(both.ecdsa(&hash, &der_of(&compact), &any_key), Ok(()));
        assert_ne!(
            both.schnorr(&hash, &compact, &generator.bytes::<32>()),
            Ok(())
        );
    }
}
