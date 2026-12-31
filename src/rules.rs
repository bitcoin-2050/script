// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The script rules a block enforces, from its network, its height and its hash.
//!
//! - P2SH, WITNESS and TAPROOT apply from the genesis block on, except in the few blocks that
//!   broke one of them before it was a rule: those are named by their hash.
//! - DERSIG (BIP66), CHECKLOCKTIMEVERIFY (BIP65) and CHECKSEQUENCEVERIFY (BIP112) apply from the
//!   height where they were activated, and NULLDUMMY (BIP147) from that of segwit.

use std::fmt;

use bitcoin2050_consensus::{BlockHeight, Network, NetworkParameters};
use bitcoin2050_primitives::BlockHash;

/// One script rule of consensus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptRule {
    /// P2SH (BIP16): the redeem script of a P2SH output runs.
    PayToScriptHash,
    /// DERSIG (BIP66): every ECDSA signature checked is strict DER.
    StrictDer,
    /// CHECKLOCKTIMEVERIFY (BIP65).
    CheckLockTimeVerify,
    /// CHECKSEQUENCEVERIFY (BIP112).
    CheckSequenceVerify,
    /// WITNESS (BIP141 and BIP143): witness programs are verified.
    Witness,
    /// NULLDUMMY (BIP147): the extra element `OP_CHECKMULTISIG` consumes is empty.
    NullDummy,
    /// TAPROOT (BIP341 and BIP342): 32-byte programs of witness version 1 are verified.
    Taproot,
}

impl ScriptRule {
    /// Every script rule of consensus.
    pub const ALL: [ScriptRule; 7] = [
        ScriptRule::PayToScriptHash,
        ScriptRule::StrictDer,
        ScriptRule::CheckLockTimeVerify,
        ScriptRule::CheckSequenceVerify,
        ScriptRule::Witness,
        ScriptRule::NullDummy,
        ScriptRule::Taproot,
    ];

    /// The bit of this rule in [`ScriptFlags`].
    const fn bit(self) -> u8 {
        match self {
            ScriptRule::PayToScriptHash => 1 << 0,
            ScriptRule::StrictDer => 1 << 1,
            ScriptRule::CheckLockTimeVerify => 1 << 2,
            ScriptRule::CheckSequenceVerify => 1 << 3,
            ScriptRule::Witness => 1 << 4,
            ScriptRule::NullDummy => 1 << 5,
            ScriptRule::Taproot => 1 << 6,
        }
    }
}

/// Why a set of rules cannot be enforced together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptFlagsError {
    /// WITNESS without P2SH: a witness program inside a P2SH output could not be checked.
    WitnessWithoutPayToScriptHash,
}

impl fmt::Display for ScriptFlagsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScriptFlagsError::WitnessWithoutPayToScriptHash => {
                formatter.write_str("the WITNESS rule needs the P2SH rule")
            }
        }
    }
}

impl std::error::Error for ScriptFlagsError {}

/// The script rules of consensus a block enforces.
///
/// For the rules nodes add on the transactions they relay, see
/// [`VerificationFlags`](crate::VerificationFlags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScriptFlags {
    rule_bits: u8,
}

/// The rules every block enforces unless it is an exception.
const ALWAYS_ENFORCED_RULES: [ScriptRule; 3] = [
    ScriptRule::PayToScriptHash,
    ScriptRule::Witness,
    ScriptRule::Taproot,
];

/// A block whose rules replace P2SH, WITNESS and TAPROOT.
struct Exception {
    /// The block's hash, as it is displayed.
    block_hash_display_hex: &'static str,
    replacing_rules: &'static [ScriptRule],
}

/// The first block spent an output against the rules of P2SH before BIP16 was enforced, the
/// second one against the rules of taproot before BIP341 was.
const MAINNET_EXCEPTIONS: [Exception; 2] = [
    Exception {
        block_hash_display_hex: "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22",
        replacing_rules: &[],
    },
    Exception {
        block_hash_display_hex: "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad",
        replacing_rules: &[ScriptRule::PayToScriptHash, ScriptRule::Witness],
    },
];

/// This block broke the rules of P2SH too.
const TESTNET3_EXCEPTIONS: [Exception; 1] = [Exception {
    block_hash_display_hex: "00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105",
    replacing_rules: &[],
}];

/// The exceptions of `network`: those started after 2016, or by anybody since, have none.
fn exceptions_of(network: Network) -> &'static [Exception] {
    match network {
        Network::Mainnet => &MAINNET_EXCEPTIONS,
        Network::Testnet3 => &TESTNET3_EXCEPTIONS,
        Network::Testnet4 | Network::Signet | Network::Regtest | Network::Own(_) => &[],
    }
}

impl ScriptFlags {
    /// No rule at all.
    pub const NONE: ScriptFlags = ScriptFlags { rule_bits: 0 };

    /// Every rule: those of every block since taproot.
    pub const POST_TAPROOT: ScriptFlags = ScriptFlags {
        rule_bits: ScriptRule::PayToScriptHash.bit()
            | ScriptRule::StrictDer.bit()
            | ScriptRule::CheckLockTimeVerify.bit()
            | ScriptRule::CheckSequenceVerify.bit()
            | ScriptRule::Witness.bit()
            | ScriptRule::NullDummy.bit()
            | ScriptRule::Taproot.bit(),
    };

    /// Exactly `rules`.
    ///
    /// # Errors
    ///
    /// [`ScriptFlagsError::WitnessWithoutPayToScriptHash`].
    pub fn from_rules(rules: &[ScriptRule]) -> Result<ScriptFlags, ScriptFlagsError> {
        let flags = ScriptFlags::NONE.with_rules(rules);
        let is_witness_alone =
            flags.enforces(ScriptRule::Witness) && !flags.enforces(ScriptRule::PayToScriptHash);
        if is_witness_alone {
            return Err(ScriptFlagsError::WitnessWithoutPayToScriptHash);
        }
        Ok(flags)
    }

    /// The rules the block `block_hash` enforces at `height` of `network`.
    #[must_use]
    pub fn for_block(network: Network, height: BlockHeight, block_hash: &BlockHash) -> ScriptFlags {
        let parameters = NetworkParameters::for_network(network);
        let activations = [
            (parameters.bip66_height(), ScriptRule::StrictDer),
            (parameters.bip65_height(), ScriptRule::CheckLockTimeVerify),
            (parameters.csv_height(), ScriptRule::CheckSequenceVerify),
            (parameters.segwit_height(), ScriptRule::NullDummy),
        ];
        let mut flags = ScriptFlags::NONE.with_rules(rules_without_height(network, block_hash));
        for (activation_height, rule) in activations {
            if height >= activation_height {
                flags = flags.with_rules(&[rule]);
            }
        }
        flags
    }

    /// True when `rule` is enforced.
    #[must_use]
    pub const fn enforces(self, rule: ScriptRule) -> bool {
        self.rule_bits & rule.bit() != 0
    }

    fn with_rules(self, rules: &[ScriptRule]) -> ScriptFlags {
        let mut rule_bits = self.rule_bits;
        for rule in rules {
            rule_bits |= rule.bit();
        }
        ScriptFlags { rule_bits }
    }
}

/// P2SH, WITNESS and TAPROOT, or what replaces them in an exception.
fn rules_without_height(network: Network, block_hash: &BlockHash) -> &'static [ScriptRule] {
    let display_hex = block_hash.as_hash().to_display_hex();
    for exception in exceptions_of(network) {
        if exception.block_hash_display_hex == display_hex {
            return exception.replacing_rules;
        }
    }
    &ALWAYS_ENFORCED_RULES
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn any_block_hash() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([0x42; 32]))
    }

    fn block_hash_of(display_hex: &str) -> BlockHash {
        let mut bytes = [0; 32];
        for (position, byte) in bytes.iter_mut().rev().enumerate() {
            let digits = &display_hex[2 * position..2 * position + 2];
            *byte = u8::from_str_radix(digits, 16).unwrap();
        }
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    #[test]
    fn passing_every_rule_is_enforced_after_taproot() {
        for network in [Network::Mainnet, Network::Testnet3, Network::Signet] {
            let height = BlockHeight::new(900_000);
            let flags = ScriptFlags::for_block(network, height, &any_block_hash());
            assert_eq!(flags, ScriptFlags::POST_TAPROOT, "{network:?}");
        }
    }

    #[test]
    fn breaking_witness_without_p2sh_is_refused() {
        assert_eq!(
            ScriptFlags::from_rules(&[ScriptRule::Witness]),
            Err(ScriptFlagsError::WitnessWithoutPayToScriptHash)
        );
    }

    #[test]
    fn neutral_rules_given_twice_are_enforced_once() {
        let once = ScriptFlags::from_rules(&[ScriptRule::StrictDer]);
        let twice = ScriptFlags::from_rules(&[ScriptRule::StrictDer, ScriptRule::StrictDer]);
        assert_eq!(once, twice);
    }

    /// An exception is one block: the same height with another hash has every rule, and the
    /// block of one network is nothing on another.
    #[test]
    fn neutral_an_exception_is_known_by_its_hash_on_its_own_network_only() {
        let height = BlockHeight::new(900_000);
        for (network, exceptions) in [
            (Network::Mainnet, &MAINNET_EXCEPTIONS[..]),
            (Network::Testnet3, &TESTNET3_EXCEPTIONS[..]),
        ] {
            for exception in exceptions {
                let block_hash = block_hash_of(exception.block_hash_display_hex);
                let flags = ScriptFlags::for_block(network, height, &block_hash);
                assert!(!flags.enforces(ScriptRule::Taproot));
                assert!(flags.enforces(ScriptRule::StrictDer));
                let elsewhere = ScriptFlags::for_block(Network::Testnet4, height, &block_hash);
                assert_eq!(elsewhere, ScriptFlags::POST_TAPROOT);
            }
        }
    }

    #[test]
    fn inverse_a_rule_starts_exactly_at_its_height() {
        let block_hash = any_block_hash();
        for (network, height, rule) in [
            (Network::Mainnet, 363_725, ScriptRule::StrictDer),
            (Network::Mainnet, 388_381, ScriptRule::CheckLockTimeVerify),
            (Network::Mainnet, 419_328, ScriptRule::CheckSequenceVerify),
            (Network::Mainnet, 481_824, ScriptRule::NullDummy),
            (Network::Testnet3, 330_776, ScriptRule::StrictDer),
            (Network::Testnet3, 581_885, ScriptRule::CheckLockTimeVerify),
            (Network::Testnet3, 770_112, ScriptRule::CheckSequenceVerify),
            (Network::Testnet3, 834_624, ScriptRule::NullDummy),
            (Network::Testnet4, 1, ScriptRule::NullDummy),
            (Network::Signet, 1, ScriptRule::NullDummy),
        ] {
            let flags_at = |block_height| {
                ScriptFlags::for_block(network, BlockHeight::new(block_height), &block_hash)
            };
            assert!(!flags_at(height - 1).enforces(rule), "{network:?} {rule:?}");
            assert!(flags_at(height).enforces(rule), "{network:?} {rule:?}");
        }
    }

    #[test]
    fn derived_each_rule_has_its_own_bit() {
        let mut seen_bits = 0_u8;
        for rule in ScriptRule::ALL {
            assert_eq!(seen_bits & rule.bit(), 0, "{rule:?}");
            seen_bits |= rule.bit();
        }
        assert_eq!(seen_bits, ScriptFlags::POST_TAPROOT.rule_bits);
    }
}
