// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a script fails. The first rule broken decides, and nodes check the rules in the same order:
//! two of them give the same reason for the same script.

use std::fmt;

use crate::taproot::CommitmentError;

/// Why a script fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptError {
    /// The script ran but left false (or nothing) on top of the stack.
    EvalFalse,
    /// `OP_RETURN` was executed.
    OpReturn,
    /// A number operand is longer than allowed, or not minimally encoded under
    /// MINIMALDATA.
    ScriptNumber,
    /// The script is longer than 10,000 bytes.
    ScriptSize,
    /// A pushed element is longer than 520 bytes.
    PushSize,
    /// More than 201 counted operations.
    OpCount,
    /// More than 1,000 elements on the stack and the alternate stack together.
    StackSize,
    /// `OP_CHECKMULTISIG` with a negative signature count or more signatures than keys.
    SignatureCount,
    /// `OP_CHECKMULTISIG` with a negative key count or more than 20 keys.
    PublicKeyCount,
    /// `OP_VERIFY` on false.
    Verify,
    /// `OP_EQUALVERIFY` on different elements.
    EqualVerify,
    /// `OP_CHECKMULTISIGVERIFY` on a failed check.
    CheckMultiSigVerify,
    /// `OP_CHECKSIGVERIFY` on a failed check.
    CheckSigVerify,
    /// `OP_NUMEQUALVERIFY` on different numbers.
    NumEqualVerify,
    /// An unknown or reserved opcode was executed, or a push is cut by the end of the
    /// script.
    BadOpcode,
    /// A disabled opcode appears, even in an unexecuted branch.
    DisabledOpcode,
    /// An operation needs more elements than the stack holds.
    InvalidStackOperation,
    /// `OP_FROMALTSTACK` on an empty alternate stack.
    InvalidAltStackOperation,
    /// An `OP_ELSE` or `OP_ENDIF` without `OP_IF`, or an `OP_IF` never closed.
    UnbalancedConditional,
    /// A negative lock time operand (BIP65, BIP112).
    NegativeLockTime,
    /// The transaction does not satisfy the lock time or the relative lock.
    UnsatisfiedLockTime,
    /// An undefined hash type under STRICTENC.
    SignatureHashType,
    /// A signature that is not strict DER under DERSIG, `LOW_S` or STRICTENC (BIP66).
    SignatureDer,
    /// A push not in its shortest form under MINIMALDATA.
    MinimalData,
    /// A scriptSig with an operation other than a push, under SIGPUSHONLY or for P2SH.
    SignaturePushOnly,
    /// A signature with S above half the group order, under `LOW_S`.
    SignatureHighS,
    /// A non-empty `OP_CHECKMULTISIG` dummy element under NULLDUMMY (BIP147).
    SignatureNullDummy,
    /// A public key neither compressed nor uncompressed, under STRICTENC.
    PublicKeyType,
    /// More than one element left at the end, under CLEANSTACK or in a witness script.
    CleanStack,
    /// An `OP_IF` condition other than empty or `[1]` in witness version 0, under
    /// MINIMALIF.
    MinimalIf,
    /// A failed signature check with a non-empty signature, under NULLFAIL.
    SignatureNullFail,
    /// An upgradable NOP executed under `DISCOURAGE_UPGRADABLE_NOPS`.
    DiscourageUpgradableNops,
    /// An unknown witness version or program under
    /// `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`.
    DiscourageUpgradableWitnessProgram,
    /// A witness version 0 program of neither 20 nor 32 bytes.
    WitnessProgramWrongLength,
    /// A P2WSH spend with an empty witness.
    WitnessProgramWitnessEmpty,
    /// A witness script that does not hash to the program, or a P2WPKH witness of other
    /// than two elements.
    WitnessProgramMismatch,
    /// A non-empty scriptSig on a bare witness program.
    WitnessMalleated,
    /// A P2SH-wrapped witness program whose scriptSig is not exactly its push.
    WitnessMalleatedP2sh,
    /// A witness on an input whose script is no witness program.
    WitnessUnexpected,
    /// An uncompressed public key in witness version 0, under `WITNESS_PUBKEYTYPE`.
    WitnessPublicKeyType,
    /// `OP_CODESEPARATOR` in a legacy script, under `CONST_SCRIPTCODE`.
    OpCodeSeparator,
    /// A signature found in its legacy script code, under `CONST_SCRIPTCODE`.
    SignatureFindAndDelete,
    /// A BIP340 signature of other than 64 or 65 bytes (an empty one, outside tapscript).
    SchnorrSignatureSize,
    /// A BIP340 signature whose hash type byte is `0x00`, undefined, or `SIGHASH_SINGLE`
    /// without an output at the input's position.
    SchnorrSignatureHashType,
    /// A BIP340 signature that does not verify.
    SchnorrSignature,
    /// A control block of other than 33 plus a multiple of 32 bytes, up to 4,129.
    TaprootWrongControlSize,
    /// More signature checks than the tapscript's validation weight budget pays for.
    TapscriptValidationWeight,
    /// `OP_CHECKMULTISIG` or `OP_CHECKMULTISIGVERIFY` executed in tapscript.
    TapscriptCheckMultiSig,
    /// An `OP_IF` condition other than empty or `[1]` in tapscript (a consensus rule).
    TapscriptMinimalIf,
    /// An empty public key given to a tapscript signature opcode.
    TapscriptEmptyPublicKey,
    /// A leaf version no soft fork defined, under `DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`.
    DiscourageUpgradableTaprootVersion,
    /// An `OP_SUCCESSx` in a tapscript, under `DISCOURAGE_OP_SUCCESS`.
    DiscourageOpSuccess,
    /// A tapscript public key of a type to come, under
    /// `DISCOURAGE_UPGRADABLE_PUBKEYTYPE`.
    DiscourageUpgradablePublicKeyType,
}

impl ScriptError {
    /// Every error.
    pub const ALL: [ScriptError; 53] = [
        ScriptError::EvalFalse,
        ScriptError::OpReturn,
        ScriptError::ScriptNumber,
        ScriptError::ScriptSize,
        ScriptError::PushSize,
        ScriptError::OpCount,
        ScriptError::StackSize,
        ScriptError::SignatureCount,
        ScriptError::PublicKeyCount,
        ScriptError::Verify,
        ScriptError::EqualVerify,
        ScriptError::CheckMultiSigVerify,
        ScriptError::CheckSigVerify,
        ScriptError::NumEqualVerify,
        ScriptError::BadOpcode,
        ScriptError::DisabledOpcode,
        ScriptError::InvalidStackOperation,
        ScriptError::InvalidAltStackOperation,
        ScriptError::UnbalancedConditional,
        ScriptError::NegativeLockTime,
        ScriptError::UnsatisfiedLockTime,
        ScriptError::SignatureHashType,
        ScriptError::SignatureDer,
        ScriptError::MinimalData,
        ScriptError::SignaturePushOnly,
        ScriptError::SignatureHighS,
        ScriptError::SignatureNullDummy,
        ScriptError::PublicKeyType,
        ScriptError::CleanStack,
        ScriptError::MinimalIf,
        ScriptError::SignatureNullFail,
        ScriptError::DiscourageUpgradableNops,
        ScriptError::DiscourageUpgradableWitnessProgram,
        ScriptError::WitnessProgramWrongLength,
        ScriptError::WitnessProgramWitnessEmpty,
        ScriptError::WitnessProgramMismatch,
        ScriptError::WitnessMalleated,
        ScriptError::WitnessMalleatedP2sh,
        ScriptError::WitnessUnexpected,
        ScriptError::WitnessPublicKeyType,
        ScriptError::OpCodeSeparator,
        ScriptError::SignatureFindAndDelete,
        ScriptError::SchnorrSignatureSize,
        ScriptError::SchnorrSignatureHashType,
        ScriptError::SchnorrSignature,
        ScriptError::TaprootWrongControlSize,
        ScriptError::TapscriptValidationWeight,
        ScriptError::TapscriptCheckMultiSig,
        ScriptError::TapscriptMinimalIf,
        ScriptError::TapscriptEmptyPublicKey,
        ScriptError::DiscourageUpgradableTaprootVersion,
        ScriptError::DiscourageOpSuccess,
        ScriptError::DiscourageUpgradablePublicKeyType,
    ];

    /// The name of the error, as the test vectors of the network write it: a stable code.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            ScriptError::EvalFalse => "EVAL_FALSE",
            ScriptError::OpReturn => "OP_RETURN",
            ScriptError::ScriptNumber => "SCRIPTNUM",
            ScriptError::ScriptSize => "SCRIPT_SIZE",
            ScriptError::PushSize => "PUSH_SIZE",
            ScriptError::OpCount => "OP_COUNT",
            ScriptError::StackSize => "STACK_SIZE",
            ScriptError::SignatureCount => "SIG_COUNT",
            ScriptError::PublicKeyCount => "PUBKEY_COUNT",
            ScriptError::Verify => "VERIFY",
            ScriptError::EqualVerify => "EQUALVERIFY",
            ScriptError::CheckMultiSigVerify => "CHECKMULTISIGVERIFY",
            ScriptError::CheckSigVerify => "CHECKSIGVERIFY",
            ScriptError::NumEqualVerify => "NUMEQUALVERIFY",
            ScriptError::BadOpcode => "BAD_OPCODE",
            ScriptError::DisabledOpcode => "DISABLED_OPCODE",
            ScriptError::InvalidStackOperation => "INVALID_STACK_OPERATION",
            ScriptError::InvalidAltStackOperation => "INVALID_ALTSTACK_OPERATION",
            ScriptError::UnbalancedConditional => "UNBALANCED_CONDITIONAL",
            ScriptError::NegativeLockTime => "NEGATIVE_LOCKTIME",
            ScriptError::UnsatisfiedLockTime => "UNSATISFIED_LOCKTIME",
            ScriptError::SignatureHashType => "SIG_HASHTYPE",
            ScriptError::SignatureDer => "SIG_DER",
            ScriptError::MinimalData => "MINIMALDATA",
            ScriptError::SignaturePushOnly => "SIG_PUSHONLY",
            ScriptError::SignatureHighS => "SIG_HIGH_S",
            ScriptError::SignatureNullDummy => "SIG_NULLDUMMY",
            ScriptError::PublicKeyType => "PUBKEYTYPE",
            ScriptError::CleanStack => "CLEANSTACK",
            ScriptError::MinimalIf => "MINIMALIF",
            ScriptError::SignatureNullFail => "NULLFAIL",
            ScriptError::DiscourageUpgradableNops => "DISCOURAGE_UPGRADABLE_NOPS",
            ScriptError::DiscourageUpgradableWitnessProgram => {
                "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
            }
            ScriptError::WitnessProgramWrongLength => "WITNESS_PROGRAM_WRONG_LENGTH",
            ScriptError::WitnessProgramWitnessEmpty => "WITNESS_PROGRAM_WITNESS_EMPTY",
            ScriptError::WitnessProgramMismatch => "WITNESS_PROGRAM_MISMATCH",
            ScriptError::WitnessMalleated => "WITNESS_MALLEATED",
            ScriptError::WitnessMalleatedP2sh => "WITNESS_MALLEATED_P2SH",
            ScriptError::WitnessUnexpected => "WITNESS_UNEXPECTED",
            ScriptError::WitnessPublicKeyType => "WITNESS_PUBKEYTYPE",
            ScriptError::OpCodeSeparator => "OP_CODESEPARATOR",
            ScriptError::SignatureFindAndDelete => "SIG_FINDANDDELETE",
            ScriptError::SchnorrSignatureSize => "SCHNORR_SIG_SIZE",
            ScriptError::SchnorrSignatureHashType => "SCHNORR_SIG_HASHTYPE",
            ScriptError::SchnorrSignature => "SCHNORR_SIG",
            ScriptError::TaprootWrongControlSize => "TAPROOT_WRONG_CONTROL_SIZE",
            ScriptError::TapscriptValidationWeight => "TAPSCRIPT_VALIDATION_WEIGHT",
            ScriptError::TapscriptCheckMultiSig => "TAPSCRIPT_CHECKMULTISIG",
            ScriptError::TapscriptMinimalIf => "TAPSCRIPT_MINIMALIF",
            ScriptError::TapscriptEmptyPublicKey => "TAPSCRIPT_EMPTY_PUBKEY",
            ScriptError::DiscourageUpgradableTaprootVersion => {
                "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
            }
            ScriptError::DiscourageOpSuccess => "DISCOURAGE_OP_SUCCESS",
            ScriptError::DiscourageUpgradablePublicKeyType => "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
        }
    }
}

impl ScriptError {
    /// What went wrong, in a sentence for the person whose transaction is refused.
    ///
    /// Several mistakes can end in the same error: it says the usual one.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per error, each its sentence: splitting the match would scatter them"
    )]
    pub const fn explanation(self) -> &'static str {
        match self {
            ScriptError::EvalFalse | ScriptError::SignatureNullFail => {
                "its script answers no: most often, the signature is wrong, or of another transaction or amount"
            }
            ScriptError::SchnorrSignature
            | ScriptError::CheckSigVerify
            | ScriptError::CheckMultiSigVerify => {
                "a wrong signature: it was made for another transaction, another amount or by another key"
            }
            ScriptError::EqualVerify | ScriptError::NumEqualVerify | ScriptError::Verify => {
                "a condition of the script is not met: a key that is not that of the address, for instance"
            }
            ScriptError::InvalidStackOperation | ScriptError::InvalidAltStackOperation => {
                "something is missing: a signature, a key, or another item that the script asks for"
            }
            ScriptError::WitnessProgramWitnessEmpty => {
                "the input is not signed: its witness is empty"
            }
            ScriptError::WitnessProgramMismatch => {
                "the witness is not the one of this address: another script, another key, or no signature"
            }
            ScriptError::UnsatisfiedLockTime => {
                "the coin is locked, and the transaction does not say that it waited long enough"
            }
            ScriptError::OpReturn => "the script reaches an `OP_RETURN`, which always says no",
            ScriptError::ScriptNumber => "a number of the script is too long, or badly written",
            ScriptError::ScriptSize => "a script of more than 10,000 bytes",
            ScriptError::PushSize => "an item of more than 520 bytes",
            ScriptError::OpCount => "a script of more than 201 operations",
            ScriptError::StackSize => "more than 1,000 items on the stack",
            ScriptError::SignatureCount => {
                "a multisig that asks for more signatures than it has keys"
            }
            ScriptError::PublicKeyCount => "a multisig of more than 20 keys",
            ScriptError::BadOpcode => "an operation that does not exist, or a script cut short",
            ScriptError::DisabledOpcode => "an operation that was taken out of Bitcoin in 2010",
            ScriptError::UnbalancedConditional => {
                "an `OP_IF` without its `OP_ENDIF`, or the other way round"
            }
            ScriptError::NegativeLockTime => "a negative lock time",
            ScriptError::SignatureHashType => {
                "a signature whose last byte, the hash type, does not exist"
            }
            ScriptError::SignatureDer => "a signature that is not written in strict DER",
            ScriptError::MinimalData => "an item not written in its shortest form",
            ScriptError::SignaturePushOnly => "an input script that does more than push items",
            ScriptError::SignatureHighS => "a signature with a high S: use n - S",
            ScriptError::SignatureNullDummy => "the extra item of a multisig is not empty",
            ScriptError::PublicKeyType => {
                "a public key that is neither compressed nor uncompressed"
            }
            ScriptError::CleanStack => "items are left once the script has run",
            ScriptError::MinimalIf | ScriptError::TapscriptMinimalIf => {
                "the condition of an `OP_IF` is neither empty nor 1"
            }
            ScriptError::DiscourageUpgradableNops => "an `OP_NOP` kept for a rule to come",
            ScriptError::DiscourageUpgradableWitnessProgram => "a version of segwit still to come",
            ScriptError::WitnessProgramWrongLength => "a segwit address of neither 20 nor 32 bytes",
            ScriptError::WitnessMalleated => "an input script, where a segwit input has none",
            ScriptError::WitnessMalleatedP2sh => {
                "the input script of a segwit address in `3` must hold its program and nothing else"
            }
            ScriptError::WitnessUnexpected => "a witness on an input that is not segwit",
            ScriptError::WitnessPublicKeyType => "a segwit input signs with a compressed key only",
            ScriptError::OpCodeSeparator => "an `OP_CODESEPARATOR` outside segwit",
            ScriptError::SignatureFindAndDelete => {
                "a signature written in the script that it signs"
            }
            ScriptError::SchnorrSignatureSize => "a taproot signature has 64 or 65 bytes",
            ScriptError::SchnorrSignatureHashType => {
                "a taproot signature whose last byte, the hash type, is not allowed here"
            }
            ScriptError::TaprootWrongControlSize => {
                "the control block of a taproot script has a wrong length"
            }
            ScriptError::TapscriptValidationWeight => {
                "too many signatures for the size of the input: make its witness longer"
            }
            ScriptError::TapscriptCheckMultiSig => {
                "`OP_CHECKMULTISIG` does not exist in taproot: use `OP_CHECKSIGADD`"
            }
            ScriptError::TapscriptEmptyPublicKey => "an empty public key",
            ScriptError::DiscourageUpgradableTaprootVersion => {
                "a version of tapscript still to come"
            }
            ScriptError::DiscourageOpSuccess => "an operation kept for a rule to come",
            ScriptError::DiscourageUpgradablePublicKeyType => "a kind of public key still to come",
        }
    }
}

impl fmt::Display for ScriptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "script error {}", self.name())
    }
}

impl std::error::Error for ScriptError {}

impl From<CommitmentError> for ScriptError {
    fn from(error: CommitmentError) -> ScriptError {
        match error {
            CommitmentError::ControlBlockSize { .. } => ScriptError::TaprootWrongControlSize,
            CommitmentError::Mismatch => ScriptError::WitnessProgramMismatch,
        }
    }
}

/// Why an input is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// Its scripts fail: the input is invalid, and so is its transaction.
    Script(ScriptError),
    /// It does not exist: an error of the caller, not a verdict.
    InputIndexOutOfRange {
        /// The index asked for.
        input_index: usize,
        /// Inputs of the transaction.
        input_count: usize,
    },
    /// The outputs it spends are not one for each input: an error of the caller, not a verdict.
    SpentOutputCount {
        /// Inputs of the transaction.
        input_count: usize,
        /// Outputs given.
        spent_output_count: usize,
    },
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::Script(error) => write!(formatter, "invalid input: {error}"),
            InputError::InputIndexOutOfRange {
                input_index,
                input_count,
            } => write!(
                formatter,
                "input {input_index} asked of a transaction of {input_count} inputs"
            ),
            InputError::SpentOutputCount {
                input_count,
                spent_output_count,
            } => write!(
                formatter,
                "the spent outputs are not one for each input: {spent_output_count} given, for {input_count} inputs"
            ),
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            InputError::Script(error) => Some(error),
            InputError::InputIndexOutOfRange { .. } | InputError::SpentOutputCount { .. } => None,
        }
    }
}

impl From<ScriptError> for InputError {
    fn from(error: ScriptError) -> Self {
        InputError::Script(error)
    }
}
