// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `script_assets_test.json` (`tests/data/README.md`): a transaction without its witnesses, the
//! outputs its inputs spend, the input to verify, its flags, and the scriptSig and witness that
//! make it pass (`success`) or fail (`failure`).

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use bitcoin2050_primitives::{ByteReader, Transaction, Witness};
use bitcoin2050_script::{
    ScriptFlags, ScriptRule, SpentOutput, VerificationFlag, VerificationFlags,
};
use serde_json::Value;

use super::script_text::decode_hex;
use super::vectors::parse_flag_list;

pub(crate) const SCRIPT_ASSETS_JSON: &str = include_str!("../data/script_assets_test.json");

/// The scriptSig and the witness one side of a case puts on the tested input.
#[derive(Debug, Clone)]
pub(crate) struct InputScripts {
    pub(crate) script_sig: Vec<u8>,
    pub(crate) witness: Vec<Vec<u8>>,
}

/// One case of the file.
#[derive(Debug, Clone)]
pub(crate) struct AssetCase {
    /// The name of the case.
    pub(crate) comment: String,
    pub(crate) transaction: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
    pub(crate) input_index: usize,
    pub(crate) flags: VerificationFlags,
    /// Valid under any flags, not only those of the case.
    pub(crate) is_final: bool,
    pub(crate) success: Option<InputScripts>,
    pub(crate) failure: Option<InputScripts>,
}

impl AssetCase {
    /// The transaction with `scripts` on the tested input.
    pub(crate) fn transaction_with(&self, scripts: &InputScripts) -> Transaction {
        let mut transaction = self.transaction.clone();
        let input = &mut transaction.inputs[self.input_index];
        input.script_sig.clone_from(&scripts.script_sig);
        input.witness = Witness::from_items(&scripts.witness);
        transaction
    }
}

/// Every case of the file, in its order.
pub(crate) fn asset_cases() -> Vec<AssetCase> {
    let entries: Vec<Value> = serde_json::from_str(SCRIPT_ASSETS_JSON).unwrap();
    entries.iter().map(asset_case).collect()
}

fn asset_case(entry: &Value) -> AssetCase {
    let transaction_bytes = decode_hex(entry["tx"].as_str().unwrap()).unwrap();
    let transaction = Transaction::decode_exact(&transaction_bytes).unwrap();
    let mut spent_outputs = Vec::new();
    for prevout in entry["prevouts"].as_array().unwrap() {
        spent_outputs.push(spent_output(prevout.as_str().unwrap()));
    }
    let flag_list = parse_flag_list(entry["flags"].as_str().unwrap());
    AssetCase {
        comment: entry["comment"].as_str().unwrap().to_owned(),
        transaction,
        spent_outputs,
        input_index: usize::try_from(entry["index"].as_u64().unwrap()).unwrap(),
        flags: VerificationFlags::new(&flag_list).unwrap(),
        is_final: entry
            .get("final")
            .is_some_and(|is_final| is_final.as_bool() == Some(true)),
        success: entry.get("success").map(input_scripts),
        failure: entry.get("failure").map(input_scripts),
    }
}

/// An output as a transaction writes it: the amount, then the script behind its length.
fn spent_output(hex: &str) -> SpentOutput {
    let bytes = decode_hex(hex).unwrap();
    let mut reader = ByteReader::new(&bytes);
    let amount_sats = reader.read_u64_le().unwrap();
    let script_pubkey = reader.read_length_prefixed_bytes().unwrap().to_vec();
    SpentOutput {
        amount_sats,
        script_pubkey,
    }
}

fn input_scripts(side: &Value) -> InputScripts {
    let mut witness = Vec::new();
    for element in side["witness"].as_array().unwrap() {
        witness.push(decode_hex(element.as_str().unwrap()).unwrap());
    }
    InputScripts {
        script_sig: decode_hex(side["scriptSig"].as_str().unwrap()).unwrap(),
        witness,
    }
}

/// Every set of rules a block could have: those where WITNESS has P2SH and TAPROOT has WITNESS, 64
/// in all.
pub(crate) fn all_block_rules() -> Vec<ScriptFlags> {
    let mut sets = Vec::new();
    for mask in 0_u32..(1 << ScriptRule::ALL.len()) {
        let mut rules = Vec::new();
        for (bit, rule) in ScriptRule::ALL.into_iter().enumerate() {
            if mask & (1 << bit) != 0 {
                rules.push(rule);
            }
        }
        let is_taproot_without_witness =
            rules.contains(&ScriptRule::Taproot) && !rules.contains(&ScriptRule::Witness);
        if is_taproot_without_witness {
            continue;
        }
        sets.extend(ScriptFlags::from_rules(&rules));
    }
    sets
}

/// The same as flags.
pub(crate) fn all_consensus_flag_sets() -> Vec<VerificationFlags> {
    all_block_rules()
        .into_iter()
        .map(VerificationFlags::from)
        .collect()
}

/// True when every flag of `subset` is in `superset`.
pub(crate) fn is_subset(subset: VerificationFlags, superset: VerificationFlags) -> bool {
    VerificationFlag::ALL
        .into_iter()
        .all(|flag| !subset.contains(flag) || superset.contains(flag))
}
