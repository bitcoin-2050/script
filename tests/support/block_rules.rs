// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of a block among any flags, to ask the direct way what the interpreter was asked.

use bitcoin2050_script::{ScriptFlags, ScriptRule, VerificationFlag, VerificationFlags};

/// Each rule of consensus, by its two names.
const FLAG_OF_EACH_RULE: [(VerificationFlag, ScriptRule); 7] = [
    (VerificationFlag::P2sh, ScriptRule::PayToScriptHash),
    (VerificationFlag::DerSignatures, ScriptRule::StrictDer),
    (
        VerificationFlag::CheckLockTimeVerify,
        ScriptRule::CheckLockTimeVerify,
    ),
    (
        VerificationFlag::CheckSequenceVerify,
        ScriptRule::CheckSequenceVerify,
    ),
    (VerificationFlag::Witness, ScriptRule::Witness),
    (VerificationFlag::NullDummy, ScriptRule::NullDummy),
    (VerificationFlag::Taproot, ScriptRule::Taproot),
];

/// The rules of consensus among `flags`. Turned back into flags, they are `flags` itself when it
/// holds no policy.
pub(crate) fn block_rules_in(flags: VerificationFlags) -> ScriptFlags {
    let mut rules = Vec::new();
    for (flag, rule) in FLAG_OF_EACH_RULE {
        if flags.contains(flag) {
            rules.push(rule);
        }
    }
    // Valid flags hold P2SH whenever they hold WITNESS.
    ScriptFlags::from_rules(&rules).unwrap_or(ScriptFlags::NONE)
}
