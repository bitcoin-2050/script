// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Script numbers: little-endian, the sign in the high bit of the last byte. An operand has four
//! bytes at most, five for the lock times; a result may be longer, as long as no opcode reads it
//! as a number again.

use crate::error::ScriptError;

/// The longest operand of a numeric opcode.
pub(crate) const OPERAND_MAX_BYTES: usize = 4;
/// The longest operand of `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY`: five bytes
/// reach 2^39 - 1, beyond the 32 bits of a lock time (BIP65).
pub(crate) const LOCK_TIME_OPERAND_MAX_BYTES: usize = 5;

const SIGN_BIT: u8 = 0x80;
const MAGNITUDE_BITS: u8 = 0x7f;
const BITS_PER_BYTE: usize = 8;

/// Whether an operand must use its shortest encoding (the MINIMALDATA flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Minimality {
    Required,
    NotRequired,
}

/// The value of `bytes` read as a script number of at most `max_bytes`.
///
/// # Errors
///
/// [`ScriptError::ScriptNumber`] for a number too long, or not minimally encoded when
/// `minimality` requires it (negative zero included).
pub(crate) fn decode_number(
    bytes: &[u8],
    minimality: Minimality,
    max_bytes: usize,
) -> Result<i64, ScriptError> {
    if bytes.len() > max_bytes {
        return Err(ScriptError::ScriptNumber);
    }
    if minimality == Minimality::Required && !is_minimally_encoded(bytes) {
        return Err(ScriptError::ScriptNumber);
    }
    let Some((&last_byte, _)) = bytes.split_last() else {
        return Ok(0);
    };
    let mut magnitude: i64 = 0;
    for (index, byte) in bytes.iter().enumerate() {
        let value_bits = if index + 1 == bytes.len() {
            byte & MAGNITUDE_BITS
        } else {
            *byte
        };
        magnitude |= i64::from(value_bits) << (BITS_PER_BYTE * index);
    }
    // At most five bytes: the magnitude is below 2^39 and its negation cannot overflow.
    if last_byte & SIGN_BIT != 0 {
        return Ok(-magnitude);
    }
    Ok(magnitude)
}

/// The encoding has no needless last byte: its last byte carries magnitude bits, or is
/// needed to hold the sign apart from the byte before it.
fn is_minimally_encoded(bytes: &[u8]) -> bool {
    let Some((&last_byte, rest)) = bytes.split_last() else {
        return true;
    };
    if last_byte & MAGNITUDE_BITS != 0 {
        return true;
    }
    rest.last()
        .is_some_and(|byte_before| byte_before & SIGN_BIT != 0)
}

/// The shortest encoding of `value`.
pub(crate) fn encode_number(value: i64) -> Vec<u8> {
    let mut encoded = Vec::new();
    let mut magnitude = value.unsigned_abs();
    while magnitude > 0 {
        encoded.push(magnitude.to_le_bytes()[0]);
        magnitude >>= BITS_PER_BYTE;
    }
    let is_negative = value < 0;
    let Some(last_byte) = encoded.last_mut() else {
        return encoded;
    };
    if *last_byte & SIGN_BIT != 0 {
        let sign_byte = if is_negative { SIGN_BIT } else { 0 };
        encoded.push(sign_byte);
    } else if is_negative {
        *last_byte |= SIGN_BIT;
    }
    encoded
}

/// The truth of an element: false for any encoding of zero, negative zero included.
pub(crate) fn cast_to_bool(element: &[u8]) -> bool {
    let Some((&last_byte, rest)) = element.split_last() else {
        return false;
    };
    let has_non_zero_before_last = rest.iter().any(|byte| *byte != 0);
    has_non_zero_before_last || (last_byte != 0 && last_byte != SIGN_BIT)
}

/// What an opcode pushes for a boolean: `[1]` for true, nothing at all for false.
pub(crate) fn boolean_element(value: bool) -> Vec<u8> {
    if value { vec![1] } else { Vec::new() }
}

/// The value brought within 32 bits, for the opcodes that use a number as a count or a depth.
pub(crate) fn clamp_to_int(value: i64) -> i64 {
    value.clamp(i64::from(i32::MIN), i64::from(i32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_boundary_values_round_trip() {
        for value in [
            0,
            1,
            -1,
            127,
            128,
            -128,
            255,
            -255,
            256,
            0x7fff_ffff,
            -0x7fff_ffff,
        ] {
            let encoded = encode_number(value);
            assert_eq!(
                decode_number(&encoded, Minimality::Required, 4),
                Ok(value),
                "{value}"
            );
        }
    }

    #[test]
    fn breaking_a_five_byte_operand_is_refused_unless_allowed() {
        let five_bytes = encode_number(0x80_0000_0000 - 1);
        assert_eq!(five_bytes.len(), 5);
        let refused = decode_number(&five_bytes, Minimality::NotRequired, OPERAND_MAX_BYTES);
        assert_eq!(refused, Err(ScriptError::ScriptNumber));
        let allowed = decode_number(
            &five_bytes,
            Minimality::NotRequired,
            LOCK_TIME_OPERAND_MAX_BYTES,
        );
        assert_eq!(allowed, Ok(0x80_0000_0000 - 1));
    }

    #[test]
    fn breaking_needless_bytes_and_negative_zero_are_refused_when_minimality_is_required() {
        for encoding in [
            &[0x00][..],
            &[0x80],
            &[0x01, 0x00],
            &[0x01, 0x80],
            &[0xff, 0x00, 0x00],
        ] {
            let result = decode_number(encoding, Minimality::Required, 4);
            assert_eq!(result, Err(ScriptError::ScriptNumber), "{encoding:?}");
        }
        assert_eq!(
            decode_number(&[0xff, 0x00], Minimality::Required, 4),
            Ok(255)
        );
    }

    #[test]
    fn neutral_without_minimality_needless_bytes_read_as_the_same_value() {
        assert_eq!(
            decode_number(&[0x01, 0x00, 0x00], Minimality::NotRequired, 4),
            Ok(1)
        );
        assert_eq!(
            decode_number(&[0x01, 0x80], Minimality::NotRequired, 4),
            Ok(-1)
        );
        assert_eq!(decode_number(&[0x80], Minimality::NotRequired, 4), Ok(0));
    }

    #[test]
    fn inverse_encoding_then_decoding_any_five_byte_value_gives_it_back() {
        let mut value: i64 = 1;
        while value < 0x80_0000_0000 {
            for candidate in [value - 1, value, -value, 1 - value] {
                let encoded = encode_number(candidate);
                let decoded = decode_number(&encoded, Minimality::Required, 5);
                assert_eq!(decoded, Ok(candidate), "{candidate}");
            }
            value *= 3;
        }
    }

    #[test]
    fn derived_every_encoding_of_zero_is_false() {
        assert!(!cast_to_bool(&[]));
        assert!(!cast_to_bool(&[0x00, 0x00]));
        assert!(!cast_to_bool(&[0x00, 0x80]));
        assert!(cast_to_bool(&[0x80, 0x00]));
        assert!(cast_to_bool(&[0x00, 0x01]));
        assert_eq!(boolean_element(true), encode_number(1));
        assert_eq!(boolean_element(false), encode_number(0));
        assert_eq!(clamp_to_int(i64::from(i32::MAX) + 1), i64::from(i32::MAX));
    }
}
