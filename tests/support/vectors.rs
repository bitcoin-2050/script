// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The test vectors every node checks itself against (`tests/data/README.md`):
//! `script_tests.json`, `sighash.json`, `tx_valid.json` and `tx_invalid.json`, read into cases.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use bitcoin2050_script::{ScriptError, VerificationFlag, VerificationFlags};
use serde_json::Value;

use super::script_text::{decode_hex, parse_script};

pub(crate) const SCRIPT_TESTS_JSON: &str = include_str!("../data/script_tests.json");
pub(crate) const SIGHASH_JSON: &str = include_str!("../data/sighash.json");
pub(crate) const TX_VALID_JSON: &str = include_str!("../data/tx_valid.json");
pub(crate) const TX_INVALID_JSON: &str = include_str!("../data/tx_invalid.json");

/// What marks a case that is only a template: a tapscript leaf to build, read by
/// `taproot_script_tests.rs`.
const TAPSCRIPT_MARKER: &str = "#SCRIPT#";
const SATOSHIS_PER_BITCOIN: f64 = 100_000_000.0;

/// One case of `script_tests.json`.
#[derive(Debug, Clone)]
pub(crate) struct ScriptTestCase {
    /// The case itself, for the messages of failures.
    pub(crate) text: String,
    pub(crate) witness: Vec<Vec<u8>>,
    pub(crate) amount_sats: u64,
    pub(crate) script_sig: Vec<u8>,
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) flag_names: String,
    pub(crate) expected_error_name: String,
}

/// Every case of `script_tests.json` that is written out: neither a comment nor a template.
pub(crate) fn script_test_cases() -> Vec<ScriptTestCase> {
    let entries: Vec<Value> = serde_json::from_str(SCRIPT_TESTS_JSON).unwrap();
    let mut cases = Vec::new();
    for entry in entries {
        let fields = entry.as_array().unwrap();
        let has_witness = fields.first().is_some_and(Value::is_array);
        let required_fields = if has_witness { 5 } else { 4 };
        let text = entry.to_string();
        if fields.len() < required_fields || text.contains(TAPSCRIPT_MARKER) {
            continue;
        }
        cases.push(script_test_case(text, fields, has_witness));
    }
    cases
}

fn script_test_case(text: String, fields: &[Value], has_witness: bool) -> ScriptTestCase {
    let (witness, amount_sats) = if has_witness {
        witness_and_amount(fields[0].as_array().unwrap())
    } else {
        (Vec::new(), 0)
    };
    let position = usize::from(has_witness);
    ScriptTestCase {
        text,
        witness,
        amount_sats,
        script_sig: parse_script(fields[position].as_str().unwrap()),
        script_pubkey: parse_script(fields[position + 1].as_str().unwrap()),
        flag_names: fields[position + 2].as_str().unwrap().to_owned(),
        expected_error_name: fields[position + 3].as_str().unwrap().to_owned(),
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the vectors' amounts are 0 and 1e-08 bitcoin: rounded to satoshis, they fit"
)]
/// The witness elements, in hexadecimal, and the amount in bitcoins that ends the array.
fn witness_and_amount(witness_fields: &[Value]) -> (Vec<Vec<u8>>, u64) {
    let (amount_field, element_fields) = witness_fields.split_last().unwrap();
    let mut witness = Vec::new();
    for element in element_fields {
        witness.push(decode_hex(element.as_str().unwrap()).unwrap());
    }
    let amount_bitcoins = amount_field.as_f64().unwrap();
    let amount_sats = (amount_bitcoins * SATOSHIS_PER_BITCOIN).round();
    (witness, amount_sats as u64)
}

/// The flag the vectors call `name`.
pub(crate) fn flag_named(name: &str) -> VerificationFlag {
    let found = VerificationFlag::ALL
        .into_iter()
        .find(|flag| flag.name() == name);
    found.unwrap_or_else(|| panic!("unknown flag `{name}`"))
}

/// The flags of a list separated by commas; none for an empty one or `NONE`.
pub(crate) fn parse_flag_list(names: &str) -> Vec<VerificationFlag> {
    if names.is_empty() || names == "NONE" {
        return Vec::new();
    }
    names.split(',').map(flag_named).collect()
}

/// The flags of a script test. CLEANSTACK brings P2SH and WITNESS with it, which the vectors leave
/// out.
pub(crate) fn script_test_flags(names: &str) -> VerificationFlags {
    let mut flags = parse_flag_list(names);
    if flags.contains(&VerificationFlag::CleanStack) {
        flags.extend([VerificationFlag::P2sh, VerificationFlag::Witness]);
    }
    VerificationFlags::new(&flags).unwrap()
}

/// The error the vectors call `name`.
pub(crate) fn error_named(name: &str) -> ScriptError {
    let found = ScriptError::ALL
        .into_iter()
        .find(|error| error.name() == name);
    found.unwrap_or_else(|| panic!("unknown error `{name}`"))
}

/// One case of `tx_valid.json` or `tx_invalid.json`.
#[derive(Debug, Clone)]
pub(crate) struct TransactionTestCase {
    pub(crate) text: String,
    /// Each spent output: its outpoint, its script, and its amount, zero when the vector gives none.
    pub(crate) spent: Vec<SpentCoin>,
    pub(crate) transaction_hex: String,
    /// The third field: excluded flags for `tx_valid`, the flags for `tx_invalid`, or
    /// `BADTX`.
    pub(crate) flag_field: String,
}

/// An output spent by a transaction vector.
#[derive(Debug, Clone)]
pub(crate) struct SpentCoin {
    pub(crate) txid_display_hex: String,
    pub(crate) output_index: u32,
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) amount_sats: u64,
}

/// Every case of a transaction vector file.
pub(crate) fn transaction_test_cases(json: &str) -> Vec<TransactionTestCase> {
    let entries: Vec<Value> = serde_json::from_str(json).unwrap();
    let mut cases = Vec::new();
    for entry in entries {
        let fields = entry.as_array().unwrap();
        if !fields.first().is_some_and(Value::is_array) {
            continue;
        }
        let mut spent = Vec::new();
        for coin in fields[0].as_array().unwrap() {
            spent.push(spent_coin(coin.as_array().unwrap()));
        }
        cases.push(TransactionTestCase {
            text: entry.to_string(),
            spent,
            transaction_hex: fields[1].as_str().unwrap().to_owned(),
            flag_field: fields[2].as_str().unwrap().to_owned(),
        });
    }
    cases
}

fn spent_coin(fields: &[Value]) -> SpentCoin {
    let output_index_signed = fields[1].as_i64().unwrap();
    // The index is written signed: -1 is 0xffffffff.
    let output_index =
        u32::from_le_bytes(i32::try_from(output_index_signed).unwrap().to_le_bytes());
    let amount_sats = fields.get(3).map_or(0, |amount| amount.as_u64().unwrap());
    SpentCoin {
        txid_display_hex: fields[0].as_str().unwrap().to_owned(),
        output_index,
        script_pubkey: parse_script(fields[2].as_str().unwrap()),
        amount_sats,
    }
}

/// One case of `sighash.json`.
#[derive(Debug, Clone)]
pub(crate) struct SighashTestCase {
    pub(crate) transaction_hex: String,
    pub(crate) script_code: Vec<u8>,
    pub(crate) input_index: usize,
    pub(crate) hash_type: i32,
    /// The expected hash as it is displayed, bytes reversed.
    pub(crate) digest_display_hex: String,
}

/// Every case of `sighash.json` (the first entry is the format's comment).
pub(crate) fn sighash_test_cases() -> Vec<SighashTestCase> {
    let entries: Vec<Value> = serde_json::from_str(SIGHASH_JSON).unwrap();
    let mut cases = Vec::new();
    for entry in entries {
        let fields = entry.as_array().unwrap();
        if fields.len() != 5 {
            continue;
        }
        cases.push(SighashTestCase {
            transaction_hex: fields[0].as_str().unwrap().to_owned(),
            script_code: decode_hex(fields[1].as_str().unwrap()).unwrap(),
            input_index: usize::try_from(fields[2].as_u64().unwrap()).unwrap(),
            hash_type: i32::try_from(fields[3].as_i64().unwrap()).unwrap(),
            digest_display_hex: fields[4].as_str().unwrap().to_owned(),
        });
    }
    cases
}
