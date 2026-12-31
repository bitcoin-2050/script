// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verification flags: every rule a script can be run under, those of consensus and those of
//! policy, told apart.

use std::fmt;

use crate::rules::{ScriptFlags, ScriptRule};

/// One verification flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationFlag {
    /// BIP16: the redeem script of a P2SH output runs. Consensus.
    P2sh,
    /// Signatures and public keys use their standard encodings. Policy.
    StrictEncoding,
    /// BIP66: signatures are strict DER. Consensus.
    DerSignatures,
    /// Signatures have S in the lower half of the group order. Policy.
    LowS,
    /// BIP147: the `OP_CHECKMULTISIG` dummy is empty. Consensus.
    NullDummy,
    /// The scriptSig holds only pushes. Policy.
    SignaturePushOnly,
    /// Pushes and numbers use their shortest form. Policy.
    MinimalData,
    /// The upgradable NOPs fail. Policy.
    DiscourageUpgradableNops,
    /// Exactly one element is left at the end. Policy.
    CleanStack,
    /// BIP65, `OP_CHECKLOCKTIMEVERIFY`. Consensus.
    CheckLockTimeVerify,
    /// BIP112, `OP_CHECKSEQUENCEVERIFY`. Consensus.
    CheckSequenceVerify,
    /// BIP141 and BIP143: witness programs are verified. Consensus.
    Witness,
    /// Unknown witness versions fail. Policy.
    DiscourageUpgradableWitnessProgram,
    /// `OP_IF` conditions are empty or `[1]` in witness version 0. Policy.
    MinimalIf,
    /// A failed signature check has an empty signature. Policy.
    NullFail,
    /// Witness version 0 keys are compressed. Policy.
    WitnessPublicKeyType,
    /// No `OP_CODESEPARATOR` and no signature found in a legacy script code. Policy.
    ConstScriptCode,
    /// BIP341 and BIP342: taproot spends are verified. Consensus.
    Taproot,
    /// Unknown taproot leaf versions fail. Policy.
    DiscourageUpgradableTaprootVersion,
    /// `OP_SUCCESSx` opcodes fail in tapscript. Policy.
    DiscourageOpSuccess,
    /// Unknown tapscript key types fail. Policy.
    DiscourageUpgradablePublicKeyType,
}

impl VerificationFlag {
    /// Every flag.
    pub const ALL: [VerificationFlag; 21] = [
        VerificationFlag::P2sh,
        VerificationFlag::StrictEncoding,
        VerificationFlag::DerSignatures,
        VerificationFlag::LowS,
        VerificationFlag::NullDummy,
        VerificationFlag::SignaturePushOnly,
        VerificationFlag::MinimalData,
        VerificationFlag::DiscourageUpgradableNops,
        VerificationFlag::CleanStack,
        VerificationFlag::CheckLockTimeVerify,
        VerificationFlag::CheckSequenceVerify,
        VerificationFlag::Witness,
        VerificationFlag::DiscourageUpgradableWitnessProgram,
        VerificationFlag::MinimalIf,
        VerificationFlag::NullFail,
        VerificationFlag::WitnessPublicKeyType,
        VerificationFlag::ConstScriptCode,
        VerificationFlag::Taproot,
        VerificationFlag::DiscourageUpgradableTaprootVersion,
        VerificationFlag::DiscourageOpSuccess,
        VerificationFlag::DiscourageUpgradablePublicKeyType,
    ];

    /// The name of the flag, as nodes print it and as the test vectors of the network write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            VerificationFlag::P2sh => "P2SH",
            VerificationFlag::StrictEncoding => "STRICTENC",
            VerificationFlag::DerSignatures => "DERSIG",
            VerificationFlag::LowS => "LOW_S",
            VerificationFlag::NullDummy => "NULLDUMMY",
            VerificationFlag::SignaturePushOnly => "SIGPUSHONLY",
            VerificationFlag::MinimalData => "MINIMALDATA",
            VerificationFlag::DiscourageUpgradableNops => "DISCOURAGE_UPGRADABLE_NOPS",
            VerificationFlag::CleanStack => "CLEANSTACK",
            VerificationFlag::CheckLockTimeVerify => "CHECKLOCKTIMEVERIFY",
            VerificationFlag::CheckSequenceVerify => "CHECKSEQUENCEVERIFY",
            VerificationFlag::Witness => "WITNESS",
            VerificationFlag::DiscourageUpgradableWitnessProgram => {
                "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
            }
            VerificationFlag::MinimalIf => "MINIMALIF",
            VerificationFlag::NullFail => "NULLFAIL",
            VerificationFlag::WitnessPublicKeyType => "WITNESS_PUBKEYTYPE",
            VerificationFlag::ConstScriptCode => "CONST_SCRIPTCODE",
            VerificationFlag::Taproot => "TAPROOT",
            VerificationFlag::DiscourageUpgradableTaprootVersion => {
                "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
            }
            VerificationFlag::DiscourageOpSuccess => "DISCOURAGE_OP_SUCCESS",
            VerificationFlag::DiscourageUpgradablePublicKeyType => {
                "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"
            }
        }
    }

    /// True for the rules a block must follow; false for those nodes only ask of the transactions
    /// they relay.
    #[must_use]
    pub const fn is_consensus(self) -> bool {
        match self {
            VerificationFlag::P2sh
            | VerificationFlag::DerSignatures
            | VerificationFlag::NullDummy
            | VerificationFlag::CheckLockTimeVerify
            | VerificationFlag::CheckSequenceVerify
            | VerificationFlag::Witness
            | VerificationFlag::Taproot => true,
            VerificationFlag::StrictEncoding
            | VerificationFlag::LowS
            | VerificationFlag::SignaturePushOnly
            | VerificationFlag::MinimalData
            | VerificationFlag::DiscourageUpgradableNops
            | VerificationFlag::CleanStack
            | VerificationFlag::DiscourageUpgradableWitnessProgram
            | VerificationFlag::MinimalIf
            | VerificationFlag::NullFail
            | VerificationFlag::WitnessPublicKeyType
            | VerificationFlag::ConstScriptCode
            | VerificationFlag::DiscourageUpgradableTaprootVersion
            | VerificationFlag::DiscourageOpSuccess
            | VerificationFlag::DiscourageUpgradablePublicKeyType => false,
        }
    }

    /// The flag of a rule of consensus.
    const fn of_rule(rule: ScriptRule) -> VerificationFlag {
        match rule {
            ScriptRule::PayToScriptHash => VerificationFlag::P2sh,
            ScriptRule::StrictDer => VerificationFlag::DerSignatures,
            ScriptRule::CheckLockTimeVerify => VerificationFlag::CheckLockTimeVerify,
            ScriptRule::CheckSequenceVerify => VerificationFlag::CheckSequenceVerify,
            ScriptRule::Witness => VerificationFlag::Witness,
            ScriptRule::NullDummy => VerificationFlag::NullDummy,
            ScriptRule::Taproot => VerificationFlag::Taproot,
        }
    }

    /// The flag's bit in [`VerificationFlags`].
    const fn bit(self) -> u32 {
        let position = match self {
            VerificationFlag::P2sh => 0,
            VerificationFlag::StrictEncoding => 1,
            VerificationFlag::DerSignatures => 2,
            VerificationFlag::LowS => 3,
            VerificationFlag::NullDummy => 4,
            VerificationFlag::SignaturePushOnly => 5,
            VerificationFlag::MinimalData => 6,
            VerificationFlag::DiscourageUpgradableNops => 7,
            VerificationFlag::CleanStack => 8,
            VerificationFlag::CheckLockTimeVerify => 9,
            VerificationFlag::CheckSequenceVerify => 10,
            VerificationFlag::Witness => 11,
            VerificationFlag::DiscourageUpgradableWitnessProgram => 12,
            VerificationFlag::MinimalIf => 13,
            VerificationFlag::NullFail => 14,
            VerificationFlag::WitnessPublicKeyType => 15,
            VerificationFlag::ConstScriptCode => 16,
            VerificationFlag::Taproot => 17,
            VerificationFlag::DiscourageUpgradableTaprootVersion => 18,
            VerificationFlag::DiscourageOpSuccess => 19,
            VerificationFlag::DiscourageUpgradablePublicKeyType => 20,
        };
        1 << position
    }
}

/// Why a set of flags cannot be verified together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagCombinationError {
    /// CLEANSTACK needs WITNESS and P2SH: one of them is missing.
    CleanStackWithoutWitness,
    /// WITNESS needs P2SH, or P2SH-wrapped witness programs could not be checked.
    WitnessWithoutP2sh,
}

impl fmt::Display for FlagCombinationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            FlagCombinationError::CleanStackWithoutWitness => {
                "the CLEANSTACK flag needs the WITNESS and P2SH flags"
            }
            FlagCombinationError::WitnessWithoutP2sh => "the WITNESS flag needs the P2SH flag",
        };
        formatter.write_str(reason)
    }
}

impl std::error::Error for FlagCombinationError {}

/// A valid set of verification flags: the rules of consensus a script runs under, and those of
/// policy on top.
///
/// The flags of a block come from its [`ScriptFlags`], which hold no policy: nothing a node
/// prefers can ever decide a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerificationFlags {
    bits: u32,
}

impl VerificationFlags {
    /// No flag at all: the script runs, and nothing more is asked of it.
    pub const NONE: VerificationFlags = VerificationFlags { bits: 0 };

    /// What nodes ask of a transaction before they relay it: every flag but
    /// [`VerificationFlag::SignaturePushOnly`], a rule P2SH has by itself.
    pub const STANDARD: VerificationFlags = VerificationFlags {
        bits: ((1 << VerificationFlag::ALL.len()) - 1) & !VerificationFlag::SignaturePushOnly.bit(),
    };

    /// The set of `flags`.
    ///
    /// # Errors
    ///
    /// [`FlagCombinationError`] for flags that need another one.
    pub fn new(flags: &[VerificationFlag]) -> Result<Self, FlagCombinationError> {
        let mut bits = 0;
        for flag in flags {
            bits |= flag.bit();
        }
        Self::checked(bits)
    }

    fn checked(bits: u32) -> Result<Self, FlagCombinationError> {
        let flags = VerificationFlags { bits };
        let has_witness = flags.contains(VerificationFlag::Witness);
        let has_p2sh = flags.contains(VerificationFlag::P2sh);
        if flags.contains(VerificationFlag::CleanStack) && !(has_witness && has_p2sh) {
            return Err(FlagCombinationError::CleanStackWithoutWitness);
        }
        if has_witness && !has_p2sh {
            return Err(FlagCombinationError::WitnessWithoutP2sh);
        }
        Ok(flags)
    }

    /// True if `flag` is in the set.
    #[must_use]
    pub const fn contains(self, flag: VerificationFlag) -> bool {
        self.bits & flag.bit() != 0
    }

    /// The set with `flag` added.
    ///
    /// # Errors
    ///
    /// [`FlagCombinationError`] for flags that need another one.
    pub fn with(self, flag: VerificationFlag) -> Result<Self, FlagCombinationError> {
        Self::checked(self.bits | flag.bit())
    }

    /// The set with `flag` removed.
    ///
    /// # Errors
    ///
    /// [`FlagCombinationError`] for flags that need another one.
    pub fn without(self, flag: VerificationFlag) -> Result<Self, FlagCombinationError> {
        Self::checked(self.bits & !flag.bit())
    }
}

impl From<ScriptFlags> for VerificationFlags {
    /// The rules of a block, and no policy.
    fn from(rules: ScriptFlags) -> VerificationFlags {
        let mut bits = 0;
        for rule in ScriptRule::ALL {
            if rules.enforces(rule) {
                bits |= VerificationFlag::of_rule(rule).bit();
            }
        }
        // `ScriptFlags` never hold WITNESS without P2SH, and no rule is CLEANSTACK.
        VerificationFlags { bits }
    }
}
