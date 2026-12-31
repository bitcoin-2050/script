// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The other judge: the C++ library that nodes run. It takes the rules of a block only, and answers
//! valid or invalid without saying why.

use bitcoin2050_script::{ScriptFlags, ScriptRule, SpentOutput};
use bitcoinkernel::{
    KernelError, PrecomputedTransactionData, ScriptPubkey, ScriptVerificationFlags,
    ScriptVerifyError, Transaction as ReferenceTransaction, TxOut, VERIFY_CHECKLOCKTIMEVERIFY,
    VERIFY_CHECKSEQUENCEVERIFY, VERIFY_DERSIG, VERIFY_NONE, VERIFY_NULLDUMMY, VERIFY_P2SH,
    VERIFY_TAPROOT, VERIFY_WITNESS, verify,
};

/// Each rule by both names.
const FLAG_OF_EACH_RULE: [(ScriptRule, ScriptVerificationFlags); 7] = [
    (ScriptRule::PayToScriptHash, VERIFY_P2SH),
    (ScriptRule::StrictDer, VERIFY_DERSIG),
    (ScriptRule::NullDummy, VERIFY_NULLDUMMY),
    (ScriptRule::CheckLockTimeVerify, VERIFY_CHECKLOCKTIMEVERIFY),
    (ScriptRule::CheckSequenceVerify, VERIFY_CHECKSEQUENCEVERIFY),
    (ScriptRule::Witness, VERIFY_WITNESS),
    (ScriptRule::Taproot, VERIFY_TAPROOT),
];

fn reference_flags(rules: ScriptFlags) -> ScriptVerificationFlags {
    let mut flags = VERIFY_NONE;
    for (rule, flag) in FLAG_OF_EACH_RULE {
        if rules.enforces(rule) {
            flags |= flag;
        }
    }
    flags
}

/// A transaction as the reference holds it, with the hashes its inputs share made once.
pub struct PreparedTransaction {
    transaction: ReferenceTransaction,
    spent_outputs: Vec<(ScriptPubkey, i64)>,
    precomputed: PrecomputedTransactionData,
}

impl PreparedTransaction {
    /// The transaction `bytes` hold, with the outputs it spends; `None` when the reference does
    /// not read it.
    #[must_use]
    pub fn new(bytes: &[u8], spent_outputs: &[SpentOutput]) -> Option<Self> {
        let transaction = ReferenceTransaction::new(bytes).ok()?;
        let mut outputs = Vec::with_capacity(spent_outputs.len());
        let mut reference_outputs = Vec::with_capacity(spent_outputs.len());
        for spent_output in spent_outputs {
            let script_pubkey = ScriptPubkey::new(&spent_output.script_pubkey).ok()?;
            let amount_sats = i64::try_from(spent_output.amount_sats).ok()?;
            reference_outputs.push(TxOut::new(&script_pubkey, amount_sats));
            outputs.push((script_pubkey, amount_sats));
        }
        let precomputed = PrecomputedTransactionData::new(&transaction, &reference_outputs).ok()?;
        Some(Self {
            transaction,
            spent_outputs: outputs,
            precomputed,
        })
    }

    /// Whether input `input_index` is valid under `rules`; `None` when the reference cannot say.
    #[must_use]
    pub fn is_valid(&self, input_index: usize, rules: ScriptFlags) -> Option<bool> {
        let (script_pubkey, amount_sats) = self.spent_outputs.get(input_index)?;
        let verdict = verify(
            script_pubkey,
            Some(*amount_sats),
            &self.transaction,
            input_index,
            Some(reference_flags(rules)),
            &self.precomputed,
        );
        match verdict {
            Ok(()) => Some(true),
            Err(KernelError::ScriptVerify(ScriptVerifyError::Invalid)) => Some(false),
            Err(_) => None,
        }
    }
}
