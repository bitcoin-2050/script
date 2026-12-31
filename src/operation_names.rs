// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The names of the operations, those that everybody writes.

use crate::opcode::{OP_0, OP_1, OP_1NEGATE, OP_16, OP_PUSHDATA1, OP_PUSHDATA4, OP_RESERVED};

/// The first operation of [`NAMES`].
const OP_NOP: u8 = 0x61;
/// The names from `OP_NOP` to `OP_CHECKSIGADD`, in the order of their opcodes, none left out.
const NAMES: [&str; 90] = [
    "OP_NOP",
    "OP_VER",
    "OP_IF",
    "OP_NOTIF",
    "OP_VERIF",
    "OP_VERNOTIF",
    "OP_ELSE",
    "OP_ENDIF",
    "OP_VERIFY",
    "OP_RETURN",
    "OP_TOALTSTACK",
    "OP_FROMALTSTACK",
    "OP_2DROP",
    "OP_2DUP",
    "OP_3DUP",
    "OP_2OVER",
    "OP_2ROT",
    "OP_2SWAP",
    "OP_IFDUP",
    "OP_DEPTH",
    "OP_DROP",
    "OP_DUP",
    "OP_NIP",
    "OP_OVER",
    "OP_PICK",
    "OP_ROLL",
    "OP_ROT",
    "OP_SWAP",
    "OP_TUCK",
    "OP_CAT",
    "OP_SUBSTR",
    "OP_LEFT",
    "OP_RIGHT",
    "OP_SIZE",
    "OP_INVERT",
    "OP_AND",
    "OP_OR",
    "OP_XOR",
    "OP_EQUAL",
    "OP_EQUALVERIFY",
    "OP_RESERVED1",
    "OP_RESERVED2",
    "OP_1ADD",
    "OP_1SUB",
    "OP_2MUL",
    "OP_2DIV",
    "OP_NEGATE",
    "OP_ABS",
    "OP_NOT",
    "OP_0NOTEQUAL",
    "OP_ADD",
    "OP_SUB",
    "OP_MUL",
    "OP_DIV",
    "OP_MOD",
    "OP_LSHIFT",
    "OP_RSHIFT",
    "OP_BOOLAND",
    "OP_BOOLOR",
    "OP_NUMEQUAL",
    "OP_NUMEQUALVERIFY",
    "OP_NUMNOTEQUAL",
    "OP_LESSTHAN",
    "OP_GREATERTHAN",
    "OP_LESSTHANOREQUAL",
    "OP_GREATERTHANOREQUAL",
    "OP_MIN",
    "OP_MAX",
    "OP_WITHIN",
    "OP_RIPEMD160",
    "OP_SHA1",
    "OP_SHA256",
    "OP_HASH160",
    "OP_HASH256",
    "OP_CODESEPARATOR",
    "OP_CHECKSIG",
    "OP_CHECKSIGVERIFY",
    "OP_CHECKMULTISIG",
    "OP_CHECKMULTISIGVERIFY",
    "OP_NOP1",
    "OP_CHECKLOCKTIMEVERIFY",
    "OP_CHECKSEQUENCEVERIFY",
    "OP_NOP4",
    "OP_NOP5",
    "OP_NOP6",
    "OP_NOP7",
    "OP_NOP8",
    "OP_NOP9",
    "OP_NOP10",
    "OP_CHECKSIGADD",
];
/// The names from `OP_1NEGATE` to `OP_16`, in the same way.
const SMALL_NUMBER_NAMES: [&str; 18] = [
    "OP_1NEGATE",
    "OP_RESERVED",
    "OP_1",
    "OP_2",
    "OP_3",
    "OP_4",
    "OP_5",
    "OP_6",
    "OP_7",
    "OP_8",
    "OP_9",
    "OP_10",
    "OP_11",
    "OP_12",
    "OP_13",
    "OP_14",
    "OP_15",
    "OP_16",
];
const PUSHDATA_NAMES: [&str; 3] = ["OP_PUSHDATA1", "OP_PUSHDATA2", "OP_PUSHDATA4"];
/// The other name of two operations.
const OTHER_NAMES: [(&str, u8); 2] = [("OP_FALSE", OP_0), ("OP_TRUE", OP_1)];
const PREFIX: &str = "OP_";

/// The name of an operation: `OP_CHECKSIG` for `0xac`. `None` for what has no name: the pushes of 1 to 75 bytes, and the opcodes
/// that nothing uses.
///
/// ```
/// assert_eq!(bitcoin2050_script::operation_name(0xac), Some("OP_CHECKSIG"));
/// assert_eq!(bitcoin2050_script::operation_name(0x20), None);
/// ```
#[must_use]
pub fn operation_name(opcode: u8) -> Option<&'static str> {
    let (names, first): (&[&str], u8) = match opcode {
        OP_0 => (&["OP_0"], OP_0),
        OP_PUSHDATA1..=OP_PUSHDATA4 => (&PUSHDATA_NAMES, OP_PUSHDATA1),
        OP_1NEGATE | OP_RESERVED | OP_1..=OP_16 => (&SMALL_NUMBER_NAMES, OP_1NEGATE),
        _ => (&NAMES, OP_NOP),
    };
    let place = opcode.checked_sub(first)?;
    names.get(usize::from(place)).copied()
}

/// The operation of this name, `OP_CHECKSIG` or `CHECKSIG`, in capital letters.
///
/// ```
/// assert_eq!(bitcoin2050_script::operation_named("CHECKSIG"), Some(0xac));
/// ```
#[must_use]
pub fn operation_named(name: &str) -> Option<u8> {
    let name = name.strip_prefix(PREFIX).unwrap_or(name);
    let is_it = |full_name: &str| full_name.strip_prefix(PREFIX) == Some(name);
    let other_name = OTHER_NAMES.iter().find(|(full_name, _)| is_it(full_name));
    other_name
        .map(|(_, opcode)| *opcode)
        .or_else(|| (0..=u8::MAX).find(|opcode| operation_name(*opcode).is_some_and(is_it)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{
        OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGADD, OP_CODESEPARATOR, OP_DUP, OP_ENDIF,
        OP_EQUAL, OP_GREATERTHANOREQUAL, OP_HASH160, OP_IF, OP_NUMEQUAL, OP_PUSHDATA2,
    };

    /// One name out of place would shift all those after it.
    #[test]
    fn passing_the_names_are_at_their_opcodes() {
        let named = [
            (OP_0, "OP_0"),
            (OP_PUSHDATA1, "OP_PUSHDATA1"),
            (OP_PUSHDATA2, "OP_PUSHDATA2"),
            (OP_PUSHDATA4, "OP_PUSHDATA4"),
            (OP_1NEGATE, "OP_1NEGATE"),
            (OP_RESERVED, "OP_RESERVED"),
            (OP_1, "OP_1"),
            (OP_16, "OP_16"),
            (OP_NOP, "OP_NOP"),
            (OP_IF, "OP_IF"),
            (OP_ENDIF, "OP_ENDIF"),
            (OP_DUP, "OP_DUP"),
            (OP_EQUAL, "OP_EQUAL"),
            (OP_NUMEQUAL, "OP_NUMEQUAL"),
            (OP_GREATERTHANOREQUAL, "OP_GREATERTHANOREQUAL"),
            (OP_HASH160, "OP_HASH160"),
            (OP_CODESEPARATOR, "OP_CODESEPARATOR"),
            (OP_CHECKSIG, "OP_CHECKSIG"),
            (OP_CHECKMULTISIGVERIFY, "OP_CHECKMULTISIGVERIFY"),
            (0xb1, "OP_CHECKLOCKTIMEVERIFY"),
            (OP_CHECKSIGADD, "OP_CHECKSIGADD"),
        ];
        for (opcode, name) in named {
            assert_eq!(operation_name(opcode), Some(name), "{opcode:#x}");
        }
    }

    #[test]
    fn breaking_what_has_no_name_gives_none() {
        for opcode in (1..=75).chain(0xbb..=u8::MAX) {
            assert_eq!(operation_name(opcode), None, "{opcode:#x}");
        }
        for name in ["", "OP_", "OP_OP_DUP", "dup", "OP_DUP ", "OP_UNKNOWN"] {
            assert_eq!(operation_named(name), None, "{name:?}");
        }
    }

    #[test]
    fn inverse_every_name_leads_back_to_its_opcode() {
        let mut named = 0;
        for opcode in 0..=u8::MAX {
            let Some(name) = operation_name(opcode) else {
                continue;
            };
            assert_eq!(operation_named(name), Some(opcode), "{name}");
            assert_eq!(
                operation_named(&name[PREFIX.len()..]),
                Some(opcode),
                "{name}"
            );
            named += 1;
        }
        assert_eq!(
            named,
            1 + PUSHDATA_NAMES.len() + SMALL_NUMBER_NAMES.len() + NAMES.len()
        );
    }

    #[test]
    fn neutral_true_and_false_are_one_and_zero() {
        assert_eq!(operation_named("OP_TRUE"), operation_named("OP_1"));
        assert_eq!(operation_named("FALSE"), operation_named("OP_0"));
    }
}
