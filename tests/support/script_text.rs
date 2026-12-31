// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scripts written as text, as the test vectors write them: a decimal number is pushed as a script
//! number (`OP_0`, `OP_1NEGATE` and `OP_1` to `OP_16` for the small ones), `0x` inserts raw bytes,
//! quotes push the text between them, and any other word is the name of an opcode, with or without
//! its `OP_` prefix.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

/// The opcodes known by name: those from `OP_NOP` on, and `OP_RESERVED`. The pushes and the small
/// numbers are written as data or numbers.
const OPCODE_NAMES: [(&str, u8); 91] = [
    ("OP_RESERVED", 0x50),
    ("OP_NOP", 0x61),
    ("OP_VER", 0x62),
    ("OP_IF", 0x63),
    ("OP_NOTIF", 0x64),
    ("OP_VERIF", 0x65),
    ("OP_VERNOTIF", 0x66),
    ("OP_ELSE", 0x67),
    ("OP_ENDIF", 0x68),
    ("OP_VERIFY", 0x69),
    ("OP_RETURN", 0x6a),
    ("OP_TOALTSTACK", 0x6b),
    ("OP_FROMALTSTACK", 0x6c),
    ("OP_2DROP", 0x6d),
    ("OP_2DUP", 0x6e),
    ("OP_3DUP", 0x6f),
    ("OP_2OVER", 0x70),
    ("OP_2ROT", 0x71),
    ("OP_2SWAP", 0x72),
    ("OP_IFDUP", 0x73),
    ("OP_DEPTH", 0x74),
    ("OP_DROP", 0x75),
    ("OP_DUP", 0x76),
    ("OP_NIP", 0x77),
    ("OP_OVER", 0x78),
    ("OP_PICK", 0x79),
    ("OP_ROLL", 0x7a),
    ("OP_ROT", 0x7b),
    ("OP_SWAP", 0x7c),
    ("OP_TUCK", 0x7d),
    ("OP_CAT", 0x7e),
    ("OP_SUBSTR", 0x7f),
    ("OP_LEFT", 0x80),
    ("OP_RIGHT", 0x81),
    ("OP_SIZE", 0x82),
    ("OP_INVERT", 0x83),
    ("OP_AND", 0x84),
    ("OP_OR", 0x85),
    ("OP_XOR", 0x86),
    ("OP_EQUAL", 0x87),
    ("OP_EQUALVERIFY", 0x88),
    ("OP_RESERVED1", 0x89),
    ("OP_RESERVED2", 0x8a),
    ("OP_1ADD", 0x8b),
    ("OP_1SUB", 0x8c),
    ("OP_2MUL", 0x8d),
    ("OP_2DIV", 0x8e),
    ("OP_NEGATE", 0x8f),
    ("OP_ABS", 0x90),
    ("OP_NOT", 0x91),
    ("OP_0NOTEQUAL", 0x92),
    ("OP_ADD", 0x93),
    ("OP_SUB", 0x94),
    ("OP_MUL", 0x95),
    ("OP_DIV", 0x96),
    ("OP_MOD", 0x97),
    ("OP_LSHIFT", 0x98),
    ("OP_RSHIFT", 0x99),
    ("OP_BOOLAND", 0x9a),
    ("OP_BOOLOR", 0x9b),
    ("OP_NUMEQUAL", 0x9c),
    ("OP_NUMEQUALVERIFY", 0x9d),
    ("OP_NUMNOTEQUAL", 0x9e),
    ("OP_LESSTHAN", 0x9f),
    ("OP_GREATERTHAN", 0xa0),
    ("OP_LESSTHANOREQUAL", 0xa1),
    ("OP_GREATERTHANOREQUAL", 0xa2),
    ("OP_MIN", 0xa3),
    ("OP_MAX", 0xa4),
    ("OP_WITHIN", 0xa5),
    ("OP_RIPEMD160", 0xa6),
    ("OP_SHA1", 0xa7),
    ("OP_SHA256", 0xa8),
    ("OP_HASH160", 0xa9),
    ("OP_HASH256", 0xaa),
    ("OP_CODESEPARATOR", 0xab),
    ("OP_CHECKSIG", 0xac),
    ("OP_CHECKSIGVERIFY", 0xad),
    ("OP_CHECKMULTISIG", 0xae),
    ("OP_CHECKMULTISIGVERIFY", 0xaf),
    ("OP_NOP1", 0xb0),
    ("OP_CHECKLOCKTIMEVERIFY", 0xb1),
    ("OP_CHECKSEQUENCEVERIFY", 0xb2),
    ("OP_NOP4", 0xb3),
    ("OP_NOP5", 0xb4),
    ("OP_NOP6", 0xb5),
    ("OP_NOP7", 0xb6),
    ("OP_NOP8", 0xb7),
    ("OP_NOP9", 0xb8),
    ("OP_NOP10", 0xb9),
    ("OP_CHECKSIGADD", 0xba),
];

const OP_0: u8 = 0x00;
const OP_1NEGATE: u8 = 0x4f;
/// `OP_1` is `OP_RESERVED + 1`: a small number `n` is the opcode `OP_RESERVED + n`.
const OP_RESERVED: u8 = 0x50;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
/// The largest decimal number the text may hold.
const LARGEST_DECIMAL_MAGNITUDE: i64 = 0xffff_ffff;

/// The bytes of a script written as text. Panics on an unknown word: the vectors are fixed data.
pub(crate) fn parse_script(text: &str) -> Vec<u8> {
    let mut script = Vec::new();
    for word in text.split([' ', '\t', '\n']) {
        append_word(&mut script, word);
    }
    script
}

fn append_word(script: &mut Vec<u8>, word: &str) {
    if word.is_empty() {
        return;
    }
    if is_decimal_number(word) {
        let number: i64 = word.parse().unwrap();
        assert!(
            number.abs() <= LARGEST_DECIMAL_MAGNITUDE,
            "number out of range: {word}"
        );
        push_number(script, number);
        return;
    }
    if let Some(raw_bytes) = raw_hex_bytes(word) {
        script.extend(raw_bytes);
        return;
    }
    if word.len() >= 2 && word.starts_with('\'') && word.ends_with('\'') {
        let quoted = &word.as_bytes()[1..word.len() - 1];
        push_data(script, quoted);
        return;
    }
    script.push(opcode_named(word));
}

fn is_decimal_number(word: &str) -> bool {
    let digits = word.strip_prefix('-').unwrap_or(word);
    let has_digits_after_sign = !digits.is_empty();
    has_digits_after_sign && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// `0x` followed by an even number of hexadecimal digits.
fn raw_hex_bytes(word: &str) -> Option<Vec<u8>> {
    let digits = word.strip_prefix("0x")?;
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    decode_hex(digits)
}

/// The lowercase hexadecimal text of `bytes`.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// The bytes of a hexadecimal text, or `None` if any character is not a hex digit.
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let pair_text = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(pair_text, 16).ok()?);
    }
    Some(bytes)
}

fn opcode_named(word: &str) -> u8 {
    let full_name = if word.starts_with("OP_") {
        word.to_owned()
    } else {
        format!("OP_{word}")
    };
    let found = OPCODE_NAMES.iter().find(|(name, _)| *name == full_name);
    let Some((_, opcode)) = found else {
        panic!("unknown opcode `{word}`");
    };
    *opcode
}

/// Pushes `number` with its shortest opcode.
pub(crate) fn push_number(script: &mut Vec<u8>, number: i64) {
    if number == -1 {
        script.push(OP_1NEGATE);
        return;
    }
    if number == 0 {
        script.push(OP_0);
        return;
    }
    if (1..=16).contains(&number) {
        let small_number = u8::try_from(number).unwrap();
        script.push(OP_RESERVED + small_number);
        return;
    }
    push_data(script, &script_number_bytes(number));
}

/// The minimal little-endian encoding of a script number, the sign in its last bit.
pub(crate) fn script_number_bytes(number: i64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut magnitude = number.unsigned_abs();
    while magnitude > 0 {
        bytes.push(u8::try_from(magnitude & 0xff).unwrap());
        magnitude >>= 8;
    }
    let Some(&most_significant) = bytes.last() else {
        return bytes;
    };
    if most_significant & 0x80 != 0 {
        bytes.push(if number < 0 { 0x80 } else { 0x00 });
    } else if number < 0 {
        *bytes.last_mut().unwrap() |= 0x80;
    }
    bytes
}

/// Pushes `data` with the shortest push opcode for its length: `OP_0` for no data.
pub(crate) fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let length = data.len();
    if length < usize::from(OP_PUSHDATA1) {
        script.push(u8::try_from(length).unwrap());
    } else if let Ok(length_byte) = u8::try_from(length) {
        script.extend([OP_PUSHDATA1, length_byte]);
    } else if let Ok(length_u16) = u16::try_from(length) {
        script.push(OP_PUSHDATA2);
        script.extend(length_u16.to_le_bytes());
    } else {
        script.push(OP_PUSHDATA4);
        script.extend(u32::try_from(length).unwrap().to_le_bytes());
    }
    script.extend_from_slice(data);
}

/// The script `data` pushed alone.
pub(crate) fn pushed(data: &[u8]) -> Vec<u8> {
    let mut script = Vec::new();
    push_data(&mut script, data);
    script
}
