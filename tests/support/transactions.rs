// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transactions the scripts are judged in: a pair where the first pays a script and the second
//! spends it, and the outputs a transaction vector spends, in input order.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

#[path = "block_rules.rs"]
mod block_rules;

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use bitcoin2050_script::{
    InputError, SignatureVerifier, SpentOutput, TransactionDigests, VerificationFlags,
    verify_input, verify_input_with_flags,
};

use block_rules::block_rules_in;

use super::script_text::decode_hex;
use super::vectors::SpentCoin;

/// The sequence of an input that disables the lock time.
pub(crate) const FINAL_SEQUENCE: u32 = 0xffff_ffff;
/// The output index of an input that spends nothing.
const NULL_OUTPUT_INDEX: u32 = 0xffff_ffff;
/// Two empty pushes.
const CREDITING_SCRIPT_SIG: [u8; 2] = [0x00, 0x00];

/// The pair a script test runs in: a transaction paying `amount_sats` to
/// `script_pubkey`, and the one spending it with `script_sig` and `witness`.
#[derive(Debug, Clone)]
pub(crate) struct CreditAndSpend {
    pub(crate) credit: Transaction,
    pub(crate) spend: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
}

pub(crate) fn credit_and_spend(
    script_pubkey: &[u8],
    amount_sats: u64,
    script_sig: &[u8],
    witness: &[Vec<u8>],
) -> CreditAndSpend {
    let amount = SerializedAmount(i64::try_from(amount_sats).unwrap());
    let credit = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: NULL_OUTPUT_INDEX,
            },
            script_sig: CREDITING_SCRIPT_SIG.to_vec(),
            sequence: FINAL_SEQUENCE,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: amount,
            script_pubkey: script_pubkey.to_vec().into(),
        }],
        lock_time: 0,
    };
    let spend = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: credit.txid(),
                output_index: 0,
            },
            script_sig: script_sig.to_vec(),
            sequence: FINAL_SEQUENCE,
            witness: Witness::from_items(witness.to_vec()),
        }],
        outputs: vec![TransactionOutput {
            value: amount,
            script_pubkey: Vec::new().into(),
        }],
        lock_time: 0,
    };
    let spent_outputs = vec![SpentOutput {
        amount_sats,
        script_pubkey: script_pubkey.to_vec(),
    }];
    CreditAndSpend {
        credit,
        spend,
        spent_outputs,
    }
}

impl CreditAndSpend {
    /// The verdict on the only input of the spend, under `flags`.
    pub(crate) fn verify(&self, flags: VerificationFlags) -> Result<(), InputError> {
        let verifier = SignatureVerifier::new();
        let digests = TransactionDigests::new(&self.spend, &self.spent_outputs).unwrap();
        verdict_on(&verifier, &digests, 0, flags)
    }
}

/// The verdict of the scripts of an input. When `flags` are the rules a block may have, the direct
/// way must give the very same one: every test that judges an input compares the two.
pub(crate) fn verdict_on(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    input_index: usize,
    flags: VerificationFlags,
) -> Result<(), InputError> {
    let verdict = verify_input_with_flags(verifier, digests, input_index, flags);
    let rules = block_rules_in(flags);
    if VerificationFlags::from(rules) == flags {
        let direct_verdict = verify_input(verifier, digests, input_index, rules);
        assert_eq!(
            direct_verdict, verdict,
            "input {input_index} under {rules:?}"
        );
    }
    verdict
}

/// A transaction from its hexadecimal encoding.
pub(crate) fn decode_transaction(transaction_hex: &str) -> Transaction {
    let bytes = decode_hex(transaction_hex).unwrap();
    Transaction::decode_exact(&bytes).unwrap()
}

/// The txid of an outpoint of a vector, written as it is displayed: bytes reversed.
fn txid_from_display_hex(display_hex: &str) -> Txid {
    let mut bytes: [u8; 32] = decode_hex(display_hex).unwrap().try_into().unwrap();
    bytes.reverse();
    Txid::from_hash(Hash256::from_bytes(bytes))
}

/// The output each input of `transaction` spends, found among `coins` by outpoint.
pub(crate) fn spent_outputs_in_input_order(
    transaction: &Transaction,
    coins: &[SpentCoin],
) -> Vec<SpentOutput> {
    let mut spent_outputs = Vec::new();
    for input in &transaction.inputs {
        let coin = coins.iter().find(|coin| {
            txid_from_display_hex(&coin.txid_display_hex) == input.previous_output.txid
                && coin.output_index == input.previous_output.output_index
        });
        let coin = coin.unwrap_or_else(|| panic!("no coin for {:?}", input.previous_output));
        spent_outputs.push(SpentOutput {
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.clone(),
        });
    }
    spent_outputs
}

/// The verdict on every input of `transaction`, up to the first one refused.
pub(crate) fn verify_every_input(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    flags: VerificationFlags,
) -> Result<(), InputError> {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
    for input_index in 0..transaction.inputs.len() {
        verdict_on(&verifier, &digests, input_index, flags)?;
    }
    Ok(())
}
