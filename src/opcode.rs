// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Opcodes: their values, and what each one does, decoded once into an [`Operation`] so that the
//! interpreter handles every case.

/// An empty push, `OP_FALSE`.
pub(crate) const OP_0: u8 = 0x00;
/// The next byte gives the length of the push.
pub(crate) const OP_PUSHDATA1: u8 = 0x4c;
/// The next two bytes, little-endian, give the length of the push.
pub(crate) const OP_PUSHDATA2: u8 = 0x4d;
/// The next four bytes, little-endian, give the length of the push.
pub(crate) const OP_PUSHDATA4: u8 = 0x4e;
pub(crate) const OP_1NEGATE: u8 = 0x4f;
pub(crate) const OP_RESERVED: u8 = 0x50;
pub(crate) const OP_1: u8 = 0x51;
pub(crate) const OP_16: u8 = 0x60;
pub(crate) const OP_IF: u8 = 0x63;
pub(crate) const OP_ENDIF: u8 = 0x68;
pub(crate) const OP_DUP: u8 = 0x76;
pub(crate) const OP_EQUAL: u8 = 0x87;
pub(crate) const OP_EQUALVERIFY: u8 = 0x88;
pub(crate) const OP_NUMEQUAL: u8 = 0x9c;
pub(crate) const OP_GREATERTHANOREQUAL: u8 = 0xa2;
pub(crate) const OP_HASH160: u8 = 0xa9;
pub(crate) const OP_CODESEPARATOR: u8 = 0xab;
pub(crate) const OP_CHECKSIG: u8 = 0xac;
pub(crate) const OP_CHECKSIGVERIFY: u8 = 0xad;
pub(crate) const OP_CHECKMULTISIG: u8 = 0xae;
pub(crate) const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
/// BIP342: `OP_CHECKSIGADD`, defined in tapscript only.
pub(crate) const OP_CHECKSIGADD: u8 = 0xba;

/// The opcodes BIP342 makes `OP_SUCCESSx` in tapscript, where a script that holds one is valid
/// before anything else is checked: 80, 98, 126 to 129, 131 to 134, 137 and 138, 141 and 142,
/// 149 to 153, 187 to 254.
const OP_SUCCESS_RANGES: [(u8, u8); 8] = [
    (0x50, 0x50),
    (0x62, 0x62),
    (0x7e, 0x81),
    (0x83, 0x86),
    (0x89, 0x8a),
    (0x8d, 0x8e),
    (0x95, 0x99),
    (0xbb, 0xfe),
];

/// True for an `OP_SUCCESSx` of tapscript (BIP342).
pub(crate) fn is_op_success(opcode: u8) -> bool {
    for (first, last) in OP_SUCCESS_RANGES {
        if (first..=last).contains(&opcode) {
            return true;
        }
    }
    false
}

/// What happens to the result of a comparison or a signature check: pushed as a boolean,
/// or required true and dropped (the opcodes that end in `VERIFY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The boolean is pushed.
    Push,
    /// The boolean must be true, and is dropped.
    Verify,
}

/// The stack operations (`OP_TOALTSTACK` to `OP_TUCK`, and `OP_SIZE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StackOperation {
    ToAltStack,
    FromAltStack,
    DropTwo,
    DuplicateTwo,
    DuplicateThree,
    OverTwo,
    RotateTwo,
    SwapTwo,
    DuplicateIfTrue,
    Depth,
    Drop,
    Duplicate,
    Nip,
    Over,
    Pick,
    Roll,
    Rotate,
    Swap,
    Tuck,
    Size,
}

/// The numeric operations on one operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnaryOperation {
    AddOne,
    SubtractOne,
    Negate,
    Absolute,
    Not,
    NotEqualZero,
}

/// The numeric operations on two operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinaryOperation {
    Add,
    Subtract,
    BoolAnd,
    BoolOr,
    NumEqual,
    NumEqualVerify,
    NumNotEqual,
    LessThan,
    GreaterThan,
    LessThanOrEqual,
    GreaterThanOrEqual,
    Minimum,
    Maximum,
}

/// The hash opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashFunction {
    Ripemd160,
    Sha1,
    Sha256,
    Hash160,
    Hash256,
}

/// What an opcode does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    /// `OP_0` to `OP_PUSHDATA4`: the data read with the opcode is pushed.
    PushData,
    /// `OP_1NEGATE`, `OP_1` to `OP_16`: the number is pushed.
    PushNumber(i64),
    Nop,
    /// `OP_NOP1`, `OP_NOP4` to `OP_NOP10`: reserved for soft forks.
    UpgradableNop,
    CheckLockTimeVerify,
    CheckSequenceVerify,
    BeginIf,
    BeginNotIf,
    Else,
    EndIf,
    Verify,
    Return,
    Stack(StackOperation),
    Equal(Outcome),
    Unary(UnaryOperation),
    Binary(BinaryOperation),
    Within,
    Hash(HashFunction),
    CodeSeparator,
    CheckSignature(Outcome),
    /// `OP_CHECKSIGADD` (BIP342), in tapscript only.
    CheckSignatureAdd,
    CheckMultiSignature(Outcome),
    /// Disabled since 2010 (CVE-2010-5137): fails even in an unexecuted branch.
    Disabled,
    /// `OP_VERIF`, `OP_VERNOTIF`: they sit between `OP_IF` and `OP_ENDIF`, a range read even in
    /// an unexecuted branch, and do nothing valid there.
    InvalidEvenUnexecuted,
    /// Every other opcode (`OP_RESERVED`, `OP_VER`, `OP_RESERVED1`, `OP_RESERVED2`,
    /// `OP_CHECKSIGADD` outside tapscript, `0xbb` and above): fails when executed.
    Invalid,
}

impl Operation {
    /// The operation of `opcode`, before tapscript.
    pub(crate) fn decode(opcode: u8) -> Operation {
        match opcode {
            OP_0..=OP_PUSHDATA4 => Operation::PushData,
            OP_1NEGATE..=OP_16 => decode_small_number(opcode),
            0x61..=0x6a => decode_flow_control(opcode),
            0x6b..=0x82 => decode_stack_operation(opcode),
            0x83..=0x8a => decode_bitwise_logic(opcode),
            0x8b..=0xa5 => decode_arithmetic(opcode),
            0xa6..=0xaf => decode_cryptography(opcode),
            0xb0..=0xb9 => decode_expansion(opcode),
            _ => Operation::Invalid,
        }
    }

    /// The operation of `opcode` in tapscript: as before tapscript, but for
    /// `OP_CHECKSIGADD`, which BIP342 defines. The `OP_SUCCESSx` never reach the
    /// interpreter: the script was valid as soon as one was found.
    pub(crate) fn decode_in_tapscript(opcode: u8) -> Operation {
        if opcode == OP_CHECKSIGADD {
            return Operation::CheckSignatureAdd;
        }
        Operation::decode(opcode)
    }

    /// True for the operations that act in an unexecuted branch too.
    pub(crate) fn runs_when_unexecuted(self) -> bool {
        matches!(
            self,
            Operation::BeginIf
                | Operation::BeginNotIf
                | Operation::Else
                | Operation::EndIf
                | Operation::InvalidEvenUnexecuted
        )
    }
}

/// The number `OP_1` to `OP_16` push, `None` for any other opcode.
pub(crate) fn small_number(opcode: u8) -> Option<u8> {
    if !(OP_1..=OP_16).contains(&opcode) {
        return None;
    }
    opcode.checked_sub(OP_RESERVED)
}

fn decode_small_number(opcode: u8) -> Operation {
    if opcode == OP_RESERVED {
        return Operation::Invalid;
    }
    // The numbers follow each other around `OP_RESERVED`, which stands where zero would.
    let number = i64::from(opcode) - i64::from(OP_RESERVED);
    Operation::PushNumber(number)
}

fn decode_flow_control(opcode: u8) -> Operation {
    match opcode {
        0x61 => Operation::Nop,
        OP_IF => Operation::BeginIf,
        0x64 => Operation::BeginNotIf,
        0x65 | 0x66 => Operation::InvalidEvenUnexecuted,
        0x67 => Operation::Else,
        OP_ENDIF => Operation::EndIf,
        0x69 => Operation::Verify,
        0x6a => Operation::Return,
        _ => Operation::Invalid,
    }
}

fn decode_stack_operation(opcode: u8) -> Operation {
    let operation = match opcode {
        0x6b => StackOperation::ToAltStack,
        0x6c => StackOperation::FromAltStack,
        0x6d => StackOperation::DropTwo,
        0x6e => StackOperation::DuplicateTwo,
        0x6f => StackOperation::DuplicateThree,
        0x70 => StackOperation::OverTwo,
        0x71 => StackOperation::RotateTwo,
        0x72 => StackOperation::SwapTwo,
        0x73 => StackOperation::DuplicateIfTrue,
        0x74 => StackOperation::Depth,
        0x75 => StackOperation::Drop,
        OP_DUP => StackOperation::Duplicate,
        0x77 => StackOperation::Nip,
        0x78 => StackOperation::Over,
        0x79 => StackOperation::Pick,
        0x7a => StackOperation::Roll,
        0x7b => StackOperation::Rotate,
        0x7c => StackOperation::Swap,
        0x7d => StackOperation::Tuck,
        0x82 => StackOperation::Size,
        // `OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`.
        _ => return Operation::Disabled,
    };
    Operation::Stack(operation)
}

fn decode_bitwise_logic(opcode: u8) -> Operation {
    match opcode {
        OP_EQUAL => Operation::Equal(Outcome::Push),
        OP_EQUALVERIFY => Operation::Equal(Outcome::Verify),
        0x89 | 0x8a => Operation::Invalid,
        // `OP_INVERT`, `OP_AND`, `OP_OR`, `OP_XOR`.
        _ => Operation::Disabled,
    }
}

fn decode_arithmetic(opcode: u8) -> Operation {
    let unary = match opcode {
        0x8b => Some(UnaryOperation::AddOne),
        0x8c => Some(UnaryOperation::SubtractOne),
        0x8f => Some(UnaryOperation::Negate),
        0x90 => Some(UnaryOperation::Absolute),
        0x91 => Some(UnaryOperation::Not),
        0x92 => Some(UnaryOperation::NotEqualZero),
        _ => None,
    };
    if let Some(operation) = unary {
        return Operation::Unary(operation);
    }
    if opcode == 0xa5 {
        return Operation::Within;
    }
    decode_binary_arithmetic(opcode)
}

fn decode_binary_arithmetic(opcode: u8) -> Operation {
    let operation = match opcode {
        0x93 => BinaryOperation::Add,
        0x94 => BinaryOperation::Subtract,
        0x9a => BinaryOperation::BoolAnd,
        0x9b => BinaryOperation::BoolOr,
        OP_NUMEQUAL => BinaryOperation::NumEqual,
        0x9d => BinaryOperation::NumEqualVerify,
        0x9e => BinaryOperation::NumNotEqual,
        0x9f => BinaryOperation::LessThan,
        0xa0 => BinaryOperation::GreaterThan,
        0xa1 => BinaryOperation::LessThanOrEqual,
        OP_GREATERTHANOREQUAL => BinaryOperation::GreaterThanOrEqual,
        0xa3 => BinaryOperation::Minimum,
        0xa4 => BinaryOperation::Maximum,
        // `OP_2MUL`, `OP_2DIV`, `OP_MUL`, `OP_DIV`, `OP_MOD`, `OP_LSHIFT`, `OP_RSHIFT`.
        _ => return Operation::Disabled,
    };
    Operation::Binary(operation)
}

fn decode_cryptography(opcode: u8) -> Operation {
    match opcode {
        0xa6 => Operation::Hash(HashFunction::Ripemd160),
        0xa7 => Operation::Hash(HashFunction::Sha1),
        0xa8 => Operation::Hash(HashFunction::Sha256),
        OP_HASH160 => Operation::Hash(HashFunction::Hash160),
        0xaa => Operation::Hash(HashFunction::Hash256),
        OP_CODESEPARATOR => Operation::CodeSeparator,
        OP_CHECKSIG => Operation::CheckSignature(Outcome::Push),
        OP_CHECKSIGVERIFY => Operation::CheckSignature(Outcome::Verify),
        OP_CHECKMULTISIG => Operation::CheckMultiSignature(Outcome::Push),
        _ => Operation::CheckMultiSignature(Outcome::Verify),
    }
}

fn decode_expansion(opcode: u8) -> Operation {
    match opcode {
        0xb1 => Operation::CheckLockTimeVerify,
        0xb2 => Operation::CheckSequenceVerify,
        _ => Operation::UpgradableNop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_every_small_number_opcode_pushes_its_number() {
        assert_eq!(Operation::decode(OP_1NEGATE), Operation::PushNumber(-1));
        assert_eq!(Operation::decode(OP_1), Operation::PushNumber(1));
        assert_eq!(Operation::decode(OP_16), Operation::PushNumber(16));
    }

    #[test]
    fn inverse_a_small_number_opcode_gives_back_the_number_it_pushes() {
        for opcode in 0..=u8::MAX {
            let mut pushed = None;
            if let Operation::PushNumber(number) = Operation::decode(opcode) {
                pushed = u8::try_from(number).ok().filter(|value| *value > 0);
            }
            assert_eq!(small_number(opcode), pushed, "{opcode:#x}");
        }
    }

    #[test]
    fn breaking_fifteen_opcodes_are_disabled() {
        let disabled_count = (0..=u8::MAX)
            .filter(|opcode| Operation::decode(*opcode) == Operation::Disabled)
            .count();
        assert_eq!(disabled_count, 15);
    }

    #[test]
    fn neutral_every_push_opcode_decodes_to_a_push() {
        for opcode in OP_0..=OP_PUSHDATA4 {
            assert_eq!(Operation::decode(opcode), Operation::PushData);
        }
    }

    #[test]
    fn inverse_only_the_conditional_range_runs_unexecuted() {
        for opcode in 0..=u8::MAX {
            let runs = Operation::decode(opcode).runs_when_unexecuted();
            assert_eq!(runs, (OP_IF..=OP_ENDIF).contains(&opcode), "{opcode:#x}");
        }
    }

    #[test]
    fn inverse_checksigadd_is_an_operation_in_tapscript_only() {
        assert_eq!(Operation::decode(OP_CHECKSIGADD), Operation::Invalid);
        let in_tapscript = Operation::decode_in_tapscript(OP_CHECKSIGADD);
        assert_eq!(in_tapscript, Operation::CheckSignatureAdd);
        for opcode in (0..=u8::MAX).filter(|opcode| *opcode != OP_CHECKSIGADD) {
            let decoded = Operation::decode(opcode);
            assert_eq!(
                Operation::decode_in_tapscript(opcode),
                decoded,
                "{opcode:#x}"
            );
        }
    }

    #[test]
    fn derived_every_disabled_opcode_is_an_op_success_and_there_are_87() {
        let success_count = (0..=u8::MAX)
            .filter(|opcode| is_op_success(*opcode))
            .count();
        assert_eq!(success_count, 87);
        for opcode in 0..=u8::MAX {
            if Operation::decode(opcode) == Operation::Disabled {
                assert!(is_op_success(opcode), "{opcode:#x}");
            }
        }
        for opcode in [OP_CHECKSIGADD, 0x65, 0x66, 0xff] {
            assert!(!is_op_success(opcode), "{opcode:#x}");
        }
    }

    #[test]
    fn derived_opcodes_above_checksigadd_are_invalid() {
        for opcode in 0xba..=u8::MAX {
            assert_eq!(Operation::decode(opcode), Operation::Invalid, "{opcode:#x}");
        }
    }
}
