// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The encodings of signatures and public keys, what the flags ask of them, and the removal of a
//! signature from the script it signs.

use curve::ecdsa::Signature;

use crate::checker::SignatureVersion;
use crate::error::ScriptError;
use crate::flags::{VerificationFlag, VerificationFlags};
use crate::reader::{Instructions, push_encoding};
use crate::sighash::{SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_SINGLE};

/// The sizes of a strict DER signature with its hash type byte (BIP66).
const MIN_DER_SIGNATURE_BYTES: usize = 9;
const MAX_DER_SIGNATURE_BYTES: usize = 73;
/// DER tags of a sequence and of an integer.
const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_INTEGER_TAG: u8 = 0x02;
/// The header byte, the length byte and the hash type byte around the two integers.
const DER_FRAME_BYTES: usize = 3;
/// Each integer adds its tag and its length byte; the frame adds three.
const DER_OVERHEAD_BYTES: usize = 7;
/// Where the length of R sits, and R itself.
const DER_R_LENGTH_POSITION: usize = 3;
const DER_R_POSITION: usize = 4;
const NEGATIVE_BIT: u8 = 0x80;

/// Sizes of a compressed and of an uncompressed public key.
pub(crate) const COMPRESSED_KEY_BYTES: usize = 33;
pub(crate) const UNCOMPRESSED_KEY_BYTES: usize = 65;
/// The first byte of a key says how it is written: x and the parity of y, or x and y. A hybrid
/// key has both, and says the parity too.
const COMPRESSED_EVEN_HEADER: u8 = 0x02;
const COMPRESSED_ODD_HEADER: u8 = 0x03;
const UNCOMPRESSED_HEADER: u8 = 0x04;
const HYBRID_EVEN_HEADER: u8 = 0x06;
const HYBRID_ODD_HEADER: u8 = 0x07;

/// True for a strict DER signature followed by its hash type byte (BIP66).
pub(crate) fn is_strict_der_signature(signature: &[u8]) -> bool {
    let size = signature.len();
    if !(MIN_DER_SIGNATURE_BYTES..=MAX_DER_SIGNATURE_BYTES).contains(&size) {
        return false;
    }
    let byte_at = |position: usize| signature.get(position).copied().unwrap_or_default();
    if byte_at(0) != DER_SEQUENCE_TAG || usize::from(byte_at(1)) != size - DER_FRAME_BYTES {
        return false;
    }
    let r_length = usize::from(byte_at(DER_R_LENGTH_POSITION));
    let s_tag_position = DER_R_POSITION + r_length;
    if s_tag_position + 1 >= size {
        return false;
    }
    let s_length = usize::from(byte_at(s_tag_position + 1));
    if r_length + s_length + DER_OVERHEAD_BYTES != size {
        return false;
    }
    is_strict_der_integer(signature, 2, r_length)
        && is_strict_der_integer(signature, s_tag_position, s_length)
}

/// An integer at `tag_position`: the integer tag, a non-zero length, no sign bit, and no
/// leading zero byte unless the next byte has its high bit set.
fn is_strict_der_integer(signature: &[u8], tag_position: usize, length: usize) -> bool {
    let byte_at = |position: usize| signature.get(position).copied().unwrap_or_default();
    let first_value_byte = byte_at(tag_position + 2);
    let has_needless_zero =
        length > 1 && first_value_byte == 0x00 && byte_at(tag_position + 3) & NEGATIVE_BIT == 0;
    byte_at(tag_position) == DER_INTEGER_TAG
        && length != 0
        && first_value_byte & NEGATIVE_BIT == 0
        && !has_needless_zero
}

/// True when the size of a key is the one its first byte announces. The check of a signature
/// against any other key fails before the transaction is hashed.
pub(crate) fn has_valid_key_size(public_key: &[u8]) -> bool {
    let expected_size = match public_key.first() {
        Some(&(COMPRESSED_EVEN_HEADER | COMPRESSED_ODD_HEADER)) => COMPRESSED_KEY_BYTES,
        Some(&(UNCOMPRESSED_HEADER | HYBRID_EVEN_HEADER | HYBRID_ODD_HEADER)) => {
            UNCOMPRESSED_KEY_BYTES
        }
        _ => return false,
    };
    public_key.len() == expected_size
}

/// What the flags ask of the encoding of a signature. An empty one always passes: it is the
/// short way to fail a check. Any other must be strict DER under DERSIG, `LOW_S` or STRICTENC,
/// have a low S under `LOW_S`, and a defined hash type under STRICTENC, in that order.
pub(crate) fn check_signature_encoding(
    signature: &[u8],
    flags: VerificationFlags,
) -> Result<(), ScriptError> {
    if signature.is_empty() {
        return Ok(());
    }
    let needs_strict_der = flags.contains(VerificationFlag::DerSignatures)
        || flags.contains(VerificationFlag::LowS)
        || flags.contains(VerificationFlag::StrictEncoding);
    if needs_strict_der && !is_strict_der_signature(signature) {
        return Err(ScriptError::SignatureDer);
    }
    if flags.contains(VerificationFlag::LowS) && has_high_s(signature) {
        return Err(ScriptError::SignatureHighS);
    }
    if flags.contains(VerificationFlag::StrictEncoding) && !has_defined_hash_type(signature) {
        return Err(ScriptError::SignatureHashType);
    }
    Ok(())
}

/// True when S is above half the group order: bringing it to the lower half changes it. The
/// signature is already known to be strict DER; one that did not read would count as high.
fn has_high_s(signature_with_hash_type: &[u8]) -> bool {
    let Some((_, der)) = signature_with_hash_type.split_last() else {
        return false;
    };
    let Ok(parsed) = Signature::from_der_lax(der) else {
        return true;
    };
    let mut normalized = parsed;
    normalized.normalize_s();
    normalized != parsed
}

/// True when the hash type, without `SIGHASH_ANYONECANPAY`, is ALL,
/// NONE or SINGLE.
fn has_defined_hash_type(signature_with_hash_type: &[u8]) -> bool {
    let Some(&hash_type) = signature_with_hash_type.last() else {
        return false;
    };
    let base_type = hash_type & !SIGHASH_ANYONECANPAY;
    (SIGHASH_ALL..=SIGHASH_SINGLE).contains(&base_type)
}

/// What the flags ask of the encoding of a key: compressed or uncompressed under STRICTENC, compressed in
/// witness version 0 under `WITNESS_PUBKEYTYPE`.
pub(crate) fn check_public_key_encoding(
    public_key: &[u8],
    flags: VerificationFlags,
    version: SignatureVersion,
) -> Result<(), ScriptError> {
    if flags.contains(VerificationFlag::StrictEncoding)
        && !is_compressed_or_uncompressed(public_key)
    {
        return Err(ScriptError::PublicKeyType);
    }
    let is_witness_v0 = version == SignatureVersion::WitnessV0;
    if flags.contains(VerificationFlag::WitnessPublicKeyType)
        && is_witness_v0
        && !is_compressed(public_key)
    {
        return Err(ScriptError::WitnessPublicKeyType);
    }
    Ok(())
}

fn is_compressed(public_key: &[u8]) -> bool {
    let has_compressed_header = matches!(
        public_key.first(),
        Some(&(COMPRESSED_EVEN_HEADER | COMPRESSED_ODD_HEADER))
    );
    has_compressed_header && public_key.len() == COMPRESSED_KEY_BYTES
}

fn is_compressed_or_uncompressed(public_key: &[u8]) -> bool {
    let is_uncompressed = public_key.first() == Some(&UNCOMPRESSED_HEADER)
        && public_key.len() == UNCOMPRESSED_KEY_BYTES;
    is_uncompressed || is_compressed(public_key)
}

/// `script_code` without `signature`: each push of it that starts where an instruction starts is
/// removed. `None` when there is none.
///
/// A legacy signature cannot sign itself, so it is taken out of what it signs. The push of an
/// empty signature is `OP_0`: every `OP_0` goes.
pub(crate) fn find_and_delete(script_code: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    without_pattern(script_code, &push_encoding(signature))
}

/// `script_code` without `pattern`, which holds one byte at least: each occurrence that starts where an instruction starts is removed,
/// wherever it ends. `None` when there is none.
fn without_pattern(script_code: &[u8], pattern: &[u8]) -> Option<Vec<u8>> {
    let mut kept = Vec::new();
    let mut found_count = 0;
    let mut kept_from = 0;
    let mut instructions = Instructions::new(script_code);
    loop {
        let position = instructions.position();
        let after_matches = skip_matches(script_code, position, pattern, &mut found_count);
        // `skip_matches` never moves back: a different position means a match.
        if after_matches != position {
            let kept_part = script_code.get(kept_from..position).unwrap_or_default();
            kept.extend_from_slice(kept_part);
            kept_from = after_matches;
            instructions = Instructions::starting_at(script_code, after_matches);
        }
        let Some(Ok(_)) = instructions.next() else {
            break;
        };
    }
    if found_count == 0 {
        return None;
    }
    let tail = script_code.get(kept_from..).unwrap_or_default();
    kept.extend_from_slice(tail);
    Some(kept)
}

/// The position after the consecutive occurrences of `pattern` that start at
/// `position`, each one counted in `found_count`.
fn skip_matches(
    script_code: &[u8],
    mut position: usize,
    pattern: &[u8],
    found_count: &mut usize,
) -> usize {
    while let Some(candidate) = script_code.get(position..position.saturating_add(pattern.len())) {
        if candidate != pattern {
            break;
        }
        position += pattern.len();
        *found_count += 1;
    }
    position
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(list: &[VerificationFlag]) -> VerificationFlags {
        VerificationFlags::new(list).unwrap()
    }

    #[test]
    fn passing_find_and_delete_removes_each_push_of_the_signature() {
        let script_code = [0x02, 0xaa, 0xbb, 0x76, 0x02, 0xaa, 0xbb, 0x02, 0xaa, 0xbb];
        assert_eq!(
            find_and_delete(&script_code, &[0xaa, 0xbb]),
            Some(vec![0x76])
        );
    }

    #[test]
    fn breaking_a_match_inside_a_push_is_not_a_boundary_and_stays() {
        let script_code = [0x03, 0x01, 0xaa, 0x76];
        assert_eq!(find_and_delete(&script_code, &[0xaa]), None);
    }

    #[test]
    fn neutral_an_empty_signature_removes_every_op_0() {
        let script_code = [0x00, 0x75, 0x00, 0x51];
        assert_eq!(find_and_delete(&script_code, &[]), Some(vec![0x75, 0x51]));
    }

    #[test]
    fn inverse_a_cut_push_after_a_match_is_kept_as_the_tail() {
        // The match goes, reading stops at the cut push, and the cut push stays.
        let script_code = [0x01, 0xaa, 0x4c];
        assert_eq!(find_and_delete(&script_code, &[0xaa]), Some(vec![0x4c]));
    }

    /// The scripts, what is deleted from each, and what is left, that nodes check themselves against. Nothing to delete is never asked here.
    const KNOWN_DELETIONS: [(&str, &str, Option<&str>); 15] = [
        ("515253", "52", Some("5153")),
        ("535153535453", "53", Some("5154")),
        ("0302ff03", "0302ff03", Some("")),
        ("0302ff030302ff03", "0302ff03", Some("")),
        // Whole operations only.
        ("0302ff030302ff03", "02", None),
        ("0302ff030302ff03", "ff", None),
        // The byte that pushes three goes, and leaves two pushes of two.
        ("0302ff030302ff03", "03", Some("02ff0302ff03")),
        // Over several operations, from the start of one.
        ("02feed5169", "feed51", None),
        ("02feed5169", "02feed51", Some("69")),
        ("516902feed5169", "feed51", None),
        ("516902feed5169", "02feed51", Some("516969")),
        // In one pass: what the deletion brings together stays.
        ("00005151", "0051", Some("0051")),
        ("000051005151", "0051", Some("0051")),
        // The last push is cut.
        ("0003feed", "03feed", Some("00")),
        ("0003feed", "00", Some("03feed")),
    ];

    fn bytes_of(digits: &str) -> Vec<u8> {
        let pairs = digits.as_bytes().chunks(2);
        pairs
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn derived_every_known_deletion_leaves_its_known_script() {
        for (script_code, pattern, left) in KNOWN_DELETIONS {
            let deleted = without_pattern(&bytes_of(script_code), &bytes_of(pattern));
            assert_eq!(deleted, left.map(bytes_of), "{pattern} in {script_code}");
        }
    }

    #[test]
    fn derived_the_encoding_rules_apply_in_their_order() {
        let not_der = [0x01, 0x01];
        assert_eq!(check_signature_encoding(&not_der, flags(&[])), Ok(()));
        let strict = flags(&[VerificationFlag::StrictEncoding]);
        assert_eq!(
            check_signature_encoding(&not_der, strict),
            Err(ScriptError::SignatureDer)
        );
        assert_eq!(check_signature_encoding(&[], strict), Ok(()));
        let der_with_undefined_type = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x04];
        let result = check_signature_encoding(&der_with_undefined_type, strict);
        assert_eq!(result, Err(ScriptError::SignatureHashType));
        let uncompressed = [UNCOMPRESSED_HEADER; UNCOMPRESSED_KEY_BYTES];
        let witness_rule = flags(&[VerificationFlag::WitnessPublicKeyType]);
        let base = check_public_key_encoding(&uncompressed, witness_rule, SignatureVersion::Legacy);
        assert_eq!(base, Ok(()));
        let witness =
            check_public_key_encoding(&uncompressed, witness_rule, SignatureVersion::WitnessV0);
        assert_eq!(witness, Err(ScriptError::WitnessPublicKeyType));
    }

    /// A minimal strict DER signature: R = 1, S = 1, hash type `SIGHASH_ALL`.
    const SMALLEST_STRICT_DER: [u8; 9] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];

    #[test]
    fn passing_smallest_strict_der_signature_is_accepted() {
        assert!(is_strict_der_signature(&SMALLEST_STRICT_DER));
    }

    #[test]
    fn breaking_negative_r_is_not_strict_der() {
        let mut signature = SMALLEST_STRICT_DER;
        signature[4] = 0x81;

        assert!(!is_strict_der_signature(&signature));
    }

    #[test]
    fn breaking_wrong_total_length_is_not_strict_der() {
        let mut signature = SMALLEST_STRICT_DER;
        signature[1] = 0x07;

        assert!(!is_strict_der_signature(&signature));
    }

    #[test]
    fn neutral_hash_type_byte_does_not_change_the_der_verdict() {
        let mut signature = SMALLEST_STRICT_DER;
        signature[8] = 0xff;

        assert!(is_strict_der_signature(&signature));
    }

    #[test]
    fn inverse_padding_r_with_a_needless_zero_breaks_strict_der() {
        let padded = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01];

        assert!(!is_strict_der_signature(&padded));
    }

    #[test]
    fn derived_key_sizes_follow_the_header_byte() {
        assert!(has_valid_key_size(&[0x02; 33]));
        assert!(has_valid_key_size(&[0x06; 65]));
        assert!(!has_valid_key_size(&[0x04; 33]));
        assert!(!has_valid_key_size(&[0x05; 65]));
        assert!(!has_valid_key_size(&[]));
    }

    /// BIP66 refuses a needless zero before another byte: an integer of one byte, zero, has none.
    #[test]
    fn passing_an_integer_of_one_zero_byte_is_strict_der() {
        let zero_r = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x01];
        let zero_s = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x01];
        let needless_zero = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01];

        assert!(is_strict_der_signature(&zero_r));
        assert!(is_strict_der_signature(&zero_s));
        assert!(!is_strict_der_signature(&needless_zero));
    }
}
