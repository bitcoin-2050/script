// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Verifying one signature with one key.
//!
//! Consensus is laxer than libsecp256k1 on ECDSA: a signature with a high S is valid, and so is
//! one whose DER is not strict, as long as BIP66 does not apply. The chain holds such signatures.
//! Strict DER is therefore a rule of the scripts, not of this module. A BIP340 signature is
//! verified as it is.

use std::fmt;
use std::sync::Arc;

use curve::ecdsa::Signature as EcdsaSignature;
use curve::schnorr::Signature as SchnorrSignature;
use curve::{Message, Parity, PublicKey, Scalar, XOnlyPublicKey};

use crate::recent_keys::RecentKeys;

/// The size of a signature hash: a SHA-256 digest.
pub const SIGNATURE_HASH_BYTES: usize = 32;

/// The size of a BIP340 signature.
pub const SCHNORR_SIGNATURE_BYTES: usize = 64;

/// The size of a BIP340 public key: the x coordinate alone.
pub const X_ONLY_PUBLIC_KEY_BYTES: usize = 32;

/// Why a signature does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The public key is neither a compressed, an uncompressed nor a hybrid encoding of a
    /// point of the curve.
    MalformedPublicKey,
    /// The ECDSA signature is not DER, even for the lax parser.
    MalformedEcdsaSignature,
    /// The x coordinate is not that of a point of the curve: no BIP340 key has it.
    MalformedXOnlyPublicKey,
    /// The signature is well formed but does not match the key and the signature hash.
    Mismatch,
    /// The taproot output key is not the internal key tweaked by the commitment.
    TweakMismatch,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            SignatureError::MalformedPublicKey => "the public key is not a point of the curve",
            SignatureError::MalformedEcdsaSignature => "the ECDSA signature is not DER",
            SignatureError::MalformedXOnlyPublicKey => {
                "the 32-byte public key is not the x coordinate of a point of the curve"
            }
            SignatureError::Mismatch => "the signature does not match the key and the message",
            SignatureError::TweakMismatch => {
                "the output key is not the internal key tweaked by the commitment"
            }
        };
        formatter.write_str(reason)
    }
}

impl std::error::Error for SignatureError {}

/// The size of a BIP341 tweak: a tagged SHA-256 digest, read as a scalar.
pub const TAP_TWEAK_BYTES: usize = 32;

/// A taproot output key and the parity of its point's y coordinate (BIP341: the
/// low bit of the control block's first byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TweakedKey<'key> {
    /// The x-only output key, as the output script holds it.
    pub x_only_key: &'key [u8; X_ONLY_PUBLIC_KEY_BYTES],
    /// True when the tweaked point has an odd y coordinate.
    pub has_odd_y: bool,
}

/// The DER tags of a sequence and of an integer, and the bit of a long-form length.
const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_INTEGER_TAG: u8 = 0x02;
const DER_LONG_FORM_BIT: u8 = 0x80;
/// The network refuses a length of R or S that still takes this many bytes once its leading
/// zero bytes are skipped. The lax parser of libsecp256k1 refuses only eight: the two differ for
/// a length of 2^24 or more, so for a signature of 16 MiB or more. No transaction can carry one
/// today, but a parser that is laxer than the network is a chain split in waiting.
const REFUSED_LAX_LENGTH_BYTES: usize = 4;

/// The length of an integer, as a lax parser reads it.
enum LaxLength {
    /// Written on four bytes or more: the network refuses the signature.
    TooLong,
    /// The length, and where the integer's bytes start.
    Read { value: usize, data_start: usize },
    /// No parser reads it: libsecp256k1 refuses the signature on its own.
    Unreadable,
}

/// The length at `position`, the byte after an integer tag.
fn read_lax_length(der: &[u8], position: usize) -> LaxLength {
    let Some(&length_byte) = der.get(position) else {
        return LaxLength::Unreadable;
    };
    let mut cursor = position + 1;
    if length_byte & DER_LONG_FORM_BIT == 0 {
        return LaxLength::Read {
            value: usize::from(length_byte),
            data_start: cursor,
        };
    }
    let mut length_bytes = usize::from(length_byte & !DER_LONG_FORM_BIT);
    if length_bytes > der.len().saturating_sub(cursor) {
        return LaxLength::Unreadable;
    }
    while length_bytes > 0 && der.get(cursor) == Some(&0) {
        cursor += 1;
        length_bytes -= 1;
    }
    if length_bytes >= REFUSED_LAX_LENGTH_BYTES {
        return LaxLength::TooLong;
    }
    let mut value = 0_usize;
    for _ in 0..length_bytes {
        let Some(&byte) = der.get(cursor) else {
            return LaxLength::Unreadable;
        };
        value = (value << 8) | usize::from(byte);
        cursor += 1;
    }
    LaxLength::Read {
        value,
        data_start: cursor,
    }
}

/// True when `der` holds a length the network refuses and libsecp256k1 would read. The signature
/// is walked as the parsers walk it: the header of the sequence, whose length only moves the
/// cursor, then R and S.
fn has_too_long_a_length(der: &[u8]) -> bool {
    let (Some(&DER_SEQUENCE_TAG), Some(&sequence_length)) = (der.first(), der.get(1)) else {
        return false;
    };
    let mut position = 2;
    if sequence_length & DER_LONG_FORM_BIT != 0 {
        let skipped_bytes = usize::from(sequence_length & !DER_LONG_FORM_BIT);
        if skipped_bytes > der.len().saturating_sub(position) {
            return false;
        }
        position += skipped_bytes;
    }
    for _integer in ["R", "S"] {
        if der.get(position) != Some(&DER_INTEGER_TAG) {
            return false;
        }
        match read_lax_length(der, position + 1) {
            LaxLength::TooLong => return true,
            LaxLength::Unreadable => return false,
            LaxLength::Read { value, data_start } => {
                if value > der.len().saturating_sub(data_start) {
                    return false;
                }
                position = data_start + value;
            }
        }
    }
    false
}

/// Verifies signatures with libsecp256k1, as the consensus of the network requires.
///
/// It holds the public keys read last, which come back often: make one, and share it between threads.
#[derive(Debug, Clone)]
pub struct SignatureVerifier {
    recent_keys: Arc<RecentKeys>,
}

impl Default for SignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureVerifier {
    /// A verifier that has read no key yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            recent_keys: Arc::new(RecentKeys::new()),
        }
    }

    /// Whether these bytes are a public key, as an ECDSA signature is checked with one: 33 bytes, 65 of the older form, and
    /// a point of the curve. Nobody can spend a coin that was sent to other bytes.
    #[must_use]
    pub fn is_public_key(&self, encoded: &[u8]) -> bool {
        self.read_public_key(encoded).is_ok()
    }

    /// The same for a key of taproot, whose 32 bytes are the first coordinate of the point (BIP340).
    #[must_use]
    pub fn is_x_only_public_key(&self, encoded: &[u8; X_ONLY_PUBLIC_KEY_BYTES]) -> bool {
        XOnlyPublicKey::from_byte_array(*encoded).is_ok()
    }

    /// Verifies an ECDSA signature over a signature hash: the key is read first, then the
    /// signature by a lax DER parser, then S is brought to its lower half.
    ///
    /// So one signature can be written in several ways, and anybody can write it again without the secret key: never take
    /// its bytes for the number of a payment. The rules of relay ask for one way alone.
    ///
    /// # Errors
    ///
    /// [`SignatureError::MalformedPublicKey`], [`SignatureError::MalformedEcdsaSignature`]
    /// or [`SignatureError::Mismatch`].
    pub fn verify_ecdsa(
        &self,
        signature_hash: &[u8; SIGNATURE_HASH_BYTES],
        der_signature: &[u8],
        public_key: &[u8],
    ) -> Result<(), SignatureError> {
        let public_key = self.read_public_key(public_key)?;
        if has_too_long_a_length(der_signature) {
            return Err(SignatureError::MalformedEcdsaSignature);
        }
        let mut signature = EcdsaSignature::from_der_lax(der_signature)
            .map_err(|_| SignatureError::MalformedEcdsaSignature)?;
        signature.normalize_s();
        let message = Message::from_digest(*signature_hash);
        signature
            .verify(message, &public_key)
            .map_err(|_| SignatureError::Mismatch)
    }

    /// The key that `encoded` writes, in any of its forms. Only a compressed one takes long to read.
    fn read_public_key(&self, encoded: &[u8]) -> Result<PublicKey, SignatureError> {
        // The library's errors carry no detail beyond the kind, which the variant keeps.
        let read = |bytes: &[u8]| {
            PublicKey::from_slice(bytes).map_err(|_| SignatureError::MalformedPublicKey)
        };
        match encoded.try_into() {
            Ok(compressed) => self.recent_keys.key_of(compressed, read),
            Err(_) => read(encoded),
        }
    }

    /// Verifies a BIP340 signature over a 32-byte signature hash.
    ///
    /// # Errors
    ///
    /// [`SignatureError::MalformedXOnlyPublicKey`] or [`SignatureError::Mismatch`].
    pub fn verify_schnorr(
        &self,
        signature_hash: &[u8; SIGNATURE_HASH_BYTES],
        signature: &[u8; SCHNORR_SIGNATURE_BYTES],
        x_only_public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
    ) -> Result<(), SignatureError> {
        let public_key = XOnlyPublicKey::from_byte_array(*x_only_public_key)
            .map_err(|_| SignatureError::MalformedXOnlyPublicKey)?;
        // An invalid R or s is a mismatch, found by the verification itself, as in BIP340.
        SchnorrSignature::from_byte_array(*signature)
            .verify(signature_hash, &public_key)
            .map_err(|_| SignatureError::Mismatch)
    }

    /// Checks that `output_key` is `internal_key + tweak * G` (BIP341).
    ///
    /// The tweaked point is computed, and its bytes compared with those of the output key. The
    /// output key itself is never parsed: that would cost a square root for nothing, since a key
    /// that is no x coordinate never matches.
    ///
    /// # Errors
    ///
    /// [`SignatureError::MalformedXOnlyPublicKey`] for an internal key that is no point
    /// of the curve; [`SignatureError::TweakMismatch`] otherwise, a tweak at or beyond the
    /// group order included.
    pub fn verify_taproot_tweak(
        &self,
        internal_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        output_key: TweakedKey<'_>,
        tweak: [u8; TAP_TWEAK_BYTES],
    ) -> Result<(), SignatureError> {
        let internal_key = XOnlyPublicKey::from_byte_array(*internal_key)
            .map_err(|_| SignatureError::MalformedXOnlyPublicKey)?;
        let tweak = Scalar::from_be_bytes(tweak).map_err(|_| SignatureError::TweakMismatch)?;
        let (tweaked_key, parity) = internal_key
            .add_tweak(&tweak)
            .map_err(|_| SignatureError::TweakMismatch)?;
        let has_expected_x = tweaked_key.to_byte_array() == *output_key.x_only_key;
        let has_expected_parity = (parity == Parity::Odd) == output_key.has_odd_y;
        if !has_expected_x || !has_expected_parity {
            return Err(SignatureError::TweakMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::ecdsa::Signature as EcdsaSignature;
    use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};

    /// The order of the group of secp256k1, big-endian (SEC 2, section 2.4.1).
    const CURVE_ORDER: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    const SECRET_KEY_BYTES: [u8; 32] = [0x11; 32];
    const SIGNATURE_HASH: [u8; 32] = [0x42; 32];
    const OTHER_SIGNATURE_HASH: [u8; 32] = [0x43; 32];

    struct EcdsaFixture {
        compact: [u8; 64],
        der: Vec<u8>,
        compressed_key: [u8; 33],
        uncompressed_key: [u8; 65],
    }

    fn ecdsa_fixture() -> EcdsaFixture {
        let signing = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&SECRET_KEY_BYTES).unwrap();
        let public_key = PublicKey::from_secret_key(&signing, &secret_key);
        let signature = signing.sign_ecdsa(&Message::from_digest(SIGNATURE_HASH), &secret_key);
        EcdsaFixture {
            compact: signature.serialize_compact(),
            der: signature.serialize_der().to_vec(),
            compressed_key: public_key.serialize(),
            uncompressed_key: public_key.serialize_uncompressed(),
        }
    }

    fn schnorr_fixture() -> ([u8; 64], [u8; 32]) {
        let signing = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&SECRET_KEY_BYTES).unwrap();
        let keypair = Keypair::from_secret_key(&signing, &secret_key);
        let signature =
            signing.sign_schnorr_no_aux_rand(&Message::from_digest(SIGNATURE_HASH), &keypair);
        let (x_only_key, _parity) = keypair.x_only_public_key();
        (signature.serialize(), x_only_key.serialize())
    }

    /// `CURVE_ORDER - scalar`, big-endian, for a scalar below the order.
    fn negate_scalar(scalar: &[u8]) -> [u8; 32] {
        let mut negated = [0_u8; 32];
        let mut borrow = 0_u16;
        for position in (0..32).rev() {
            let minuend = u16::from(CURVE_ORDER[position]);
            let subtrahend = u16::from(scalar[position]) + borrow;
            if minuend >= subtrahend {
                negated[position] = u8::try_from(minuend - subtrahend).unwrap();
                borrow = 0;
            } else {
                negated[position] = u8::try_from(minuend + 256 - subtrahend).unwrap();
                borrow = 1;
            }
        }
        negated
    }

    /// The same signature with S replaced by `n - S`: the malleated, high-S form.
    fn high_s_der(compact: &[u8; 64]) -> Vec<u8> {
        let mut malleated = *compact;
        let high_s = negate_scalar(&compact[32..]);
        malleated[32..].copy_from_slice(&high_s);
        EcdsaSignature::from_compact(&malleated)
            .unwrap()
            .serialize_der()
            .to_vec()
    }

    /// The same DER signature with one needless zero byte in front of R: not minimal, so
    /// not strict DER, but read by the lax parser.
    fn padded_r_der(der: &[u8]) -> Vec<u8> {
        let r_length = der[3];
        let mut padded = vec![0x30, der[1] + 1, 0x02, r_length + 1, 0x00];
        padded.extend_from_slice(&der[4..]);
        padded
    }

    #[test]
    fn passing_ecdsa_signature_made_with_the_key_verifies() {
        let fixture = ecdsa_fixture();

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &fixture.der,
            &fixture.compressed_key,
        );

        assert_eq!(verdict, Ok(()));
    }

    #[test]
    fn passing_schnorr_signature_made_with_the_key_verifies() {
        let (signature, x_only_key) = schnorr_fixture();

        let verdict =
            SignatureVerifier::new().verify_schnorr(&SIGNATURE_HASH, &signature, &x_only_key);

        assert_eq!(verdict, Ok(()));
    }

    #[test]
    fn breaking_ecdsa_signature_over_another_hash_is_a_mismatch() {
        let fixture = ecdsa_fixture();

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &OTHER_SIGNATURE_HASH,
            &fixture.der,
            &fixture.compressed_key,
        );

        assert_eq!(verdict, Err(SignatureError::Mismatch));
    }

    /// A coin sent to bytes that are no key is lost: half of the numbers of 32 bytes are the coordinate of no point.
    #[test]
    fn breaking_bytes_that_are_no_key_are_told_from_a_key() {
        let verifier = SignatureVerifier::new();
        let compressed = ecdsa_fixture().compressed_key;
        assert!(verifier.is_public_key(&compressed));
        let (_, x_only_key) = schnorr_fixture();
        assert!(verifier.is_x_only_public_key(&x_only_key));

        // Of the numbers that follow this coordinate, some are those of a point, and the next one is not always.
        let mut is_no_point = 0;
        for last in 0..=u8::MAX {
            let mut other = compressed;
            other[32] = last;
            let coordinate = other.last_chunk().unwrap();
            let is_key = verifier.is_public_key(&other);
            assert_eq!(is_key, verifier.is_x_only_public_key(coordinate));
            is_no_point += u32::from(!is_key);
        }
        assert!((80..180).contains(&is_no_point), "{is_no_point}");
        let mut of_no_form = compressed;
        of_no_form[0] = 5;
        for bytes in [&[][..], &compressed[..32], &of_no_form, &[0xff; 33]] {
            assert!(!verifier.is_public_key(bytes), "{bytes:02x?}");
        }
        assert!(!verifier.is_x_only_public_key(&[0xff; X_ONLY_PUBLIC_KEY_BYTES]));
    }

    #[test]
    fn breaking_schnorr_signature_with_one_flipped_bit_is_a_mismatch() {
        let (mut signature, x_only_key) = schnorr_fixture();
        signature[63] ^= 0x01;

        let verdict =
            SignatureVerifier::new().verify_schnorr(&SIGNATURE_HASH, &signature, &x_only_key);

        assert_eq!(verdict, Err(SignatureError::Mismatch));
    }

    #[test]
    fn breaking_bytes_that_are_not_der_are_a_malformed_signature() {
        let fixture = ecdsa_fixture();

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &[0x01, 0x02, 0x03],
            &fixture.compressed_key,
        );

        assert_eq!(verdict, Err(SignatureError::MalformedEcdsaSignature));
    }

    #[test]
    fn breaking_key_of_the_wrong_length_is_malformed_before_the_signature_is_read() {
        let verdict = SignatureVerifier::new().verify_ecdsa(&SIGNATURE_HASH, &[0x01], &[0x02; 32]);

        assert_eq!(verdict, Err(SignatureError::MalformedPublicKey));
    }

    #[test]
    fn breaking_x_coordinate_beyond_the_field_is_a_malformed_key() {
        let (signature, _x_only_key) = schnorr_fixture();

        let verdict =
            SignatureVerifier::new().verify_schnorr(&SIGNATURE_HASH, &signature, &[0xFF; 32]);

        assert_eq!(verdict, Err(SignatureError::MalformedXOnlyPublicKey));
    }

    #[test]
    fn neutral_high_s_signature_verifies_as_consensus_requires() {
        let fixture = ecdsa_fixture();
        let high_s = high_s_der(&fixture.compact);
        let strict_library = Secp256k1::verification_only();
        let strict_verdict = strict_library.verify_ecdsa(
            &Message::from_digest(SIGNATURE_HASH),
            &EcdsaSignature::from_der(&high_s).unwrap(),
            &PublicKey::from_slice(&fixture.compressed_key).unwrap(),
        );

        let consensus_verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &high_s,
            &fixture.compressed_key,
        );

        assert!(
            strict_verdict.is_err(),
            "libsecp256k1 alone refuses a high S"
        );
        assert_eq!(consensus_verdict, Ok(()));
    }

    #[test]
    fn neutral_needless_padding_of_r_is_read_by_the_lax_parser() {
        let fixture = ecdsa_fixture();
        let padded = padded_r_der(&fixture.der);

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &padded,
            &fixture.compressed_key,
        );

        assert!(
            EcdsaSignature::from_der(&padded).is_err(),
            "strict DER refuses it"
        );
        assert_eq!(verdict, Ok(()));
    }

    /// A lax DER signature whose R length is written on `length_bytes` bytes after the
    /// `0x80 | length_bytes` byte, its value `r_length`; R is padded with leading zeros.
    fn lax_der_with_long_r_length(
        fixture: &EcdsaFixture,
        length_bytes: usize,
        r_length: usize,
    ) -> Vec<u8> {
        let (r_value, s_value) = fixture.compact.split_at(32);
        let mut signature = vec![0x30, 0x80, 0x02, 0x80 | u8::try_from(length_bytes).unwrap()];
        let length_be = r_length.to_be_bytes();
        signature.extend_from_slice(&length_be[length_be.len() - length_bytes..]);
        signature.resize(signature.len() + r_length - r_value.len(), 0x00);
        signature.extend_from_slice(r_value);
        signature.extend_from_slice(&[0x02, 0x20]);
        signature.extend_from_slice(s_value);
        signature
    }

    /// libsecp256k1 alone would read it: see [`REFUSED_LAX_LENGTH_BYTES`].
    #[test]
    fn breaking_lax_der_length_written_on_four_bytes_is_malformed() {
        let fixture = ecdsa_fixture();
        let signature = lax_der_with_long_r_length(&fixture, 4, 1 << 24);

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &signature,
            &fixture.compressed_key,
        );

        assert_eq!(verdict, Err(SignatureError::MalformedEcdsaSignature));
    }

    /// The leading zero bytes of the length are skipped first: written on four bytes, three of
    /// them zero, it is one byte long.
    #[test]
    fn neutral_lax_der_length_with_leading_zero_bytes_still_reads() {
        let fixture = ecdsa_fixture();
        let signature = lax_der_with_long_r_length(&fixture, 4, 32);

        let verdict = SignatureVerifier::new().verify_ecdsa(
            &SIGNATURE_HASH,
            &signature,
            &fixture.compressed_key,
        );

        assert_eq!(verdict, Ok(()));
    }

    #[test]
    fn inverse_normalising_a_malleated_signature_gives_back_the_original() {
        let fixture = ecdsa_fixture();
        let mut malleated = EcdsaSignature::from_der(&high_s_der(&fixture.compact)).unwrap();

        malleated.normalize_s();

        assert_eq!(malleated.serialize_der().to_vec(), fixture.der);
    }

    #[test]
    fn derived_compressed_and_uncompressed_encodings_of_one_key_agree() {
        let fixture = ecdsa_fixture();
        let verifier = SignatureVerifier::new();

        let with_compressed =
            verifier.verify_ecdsa(&SIGNATURE_HASH, &fixture.der, &fixture.compressed_key);
        let with_uncompressed =
            verifier.verify_ecdsa(&SIGNATURE_HASH, &fixture.der, &fixture.uncompressed_key);

        assert_eq!(with_compressed, Ok(()));
        assert_eq!(with_uncompressed, with_compressed);
    }

    /// The length read after an integer tag, and where the integer starts; the word for the two other
    /// answers.
    fn length_read(der: &[u8]) -> Result<(usize, usize), &'static str> {
        match read_lax_length(der, 0) {
            LaxLength::Read { value, data_start } => Ok((value, data_start)),
            LaxLength::TooLong => Err("too long"),
            LaxLength::Unreadable => Err("unreadable"),
        }
    }

    #[test]
    fn passing_a_length_is_read_in_each_of_its_forms() {
        let cases: [(&[u8], (usize, usize)); 9] = [
            (&[0x00], (0, 1)),
            (&[0x7f], (0x7f, 1)),
            (&[0x81, 0x05], (5, 2)),
            (&[0x82, 0x01, 0x02], (0x0102, 3)),
            (&[0x83, 0x01, 0x00, 0x00], (0x0001_0000, 4)),
            // The long form of no byte at all is a length of zero, whatever follows.
            (&[0x80], (0, 1)),
            (&[0x80, 0x00], (0, 1)),
            // Leading zeros are skipped, all of them.
            (&[0x82, 0x00, 0x05], (5, 3)),
            (&[0x85, 0x00, 0x00, 0x01, 0x00, 0x00], (0x0001_0000, 6)),
        ];
        for (der, expected) in cases {
            assert_eq!(length_read(der), Ok(expected), "{der:02x?}");
        }
    }

    #[test]
    fn breaking_a_length_cut_short_or_too_long_is_told() {
        let cases: [(&[u8], &str); 5] = [
            (&[], "unreadable"),
            (&[0x81], "unreadable"),
            (&[0x82, 0x05], "unreadable"),
            (&[0x84, 0x01, 0x00, 0x00, 0x00], "too long"),
            (&[0x85, 0x00, 0x01, 0x00, 0x00, 0x00], "too long"),
        ];
        for (der, expected) in cases {
            assert_eq!(length_read(der), Err(expected), "{der:02x?}");
        }
    }

    /// The signature is walked to the length refused, wherever it is: after a sequence of the short
    /// form or of the long one, in R, or in S once R is passed over.
    #[test]
    fn breaking_a_length_the_network_refuses_is_found_in_r_and_in_s() {
        const TOO_LONG: [u8; 6] = [DER_INTEGER_TAG, 0x84, 0x01, 0x00, 0x00, 0x00];
        const ONE_BYTE: [u8; 3] = [DER_INTEGER_TAG, 0x01, 0x05];
        let in_r = [&[DER_SEQUENCE_TAG, 6][..], &TOO_LONG].concat();
        let in_r_after_a_long_form = [&[DER_SEQUENCE_TAG, 0x81, 6][..], &TOO_LONG].concat();
        let in_s = [&[DER_SEQUENCE_TAG, 9][..], &ONE_BYTE, &TOO_LONG].concat();

        for der in [&in_r, &in_r_after_a_long_form, &in_s] {
            assert!(has_too_long_a_length(der), "{der:02x?}");
        }
    }

    /// A signature cut anywhere is left to the lax parser, which refuses it for what it is.
    #[test]
    fn neutral_a_signature_without_such_a_length_is_left_to_the_parser() {
        let whole = ecdsa_fixture().der;
        assert!(!has_too_long_a_length(&whole));
        for cut in 0..whole.len() {
            assert!(!has_too_long_a_length(&whole[..cut]), "cut at {cut}");
        }
        let another_tag = [DER_SEQUENCE_TAG, 6, 0x03, 0x84, 0x01, 0x00, 0x00, 0x00];
        assert!(!has_too_long_a_length(&another_tag));
    }
}
