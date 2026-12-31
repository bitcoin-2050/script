// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The five tapscript cases of `script_tests.json`, which are templates: the leaf is built from
//! `#SCRIPT#`, the control block from `#CONTROLBLOCK#`, the output from `#TAPROOTOUTPUT#`, with a
//! single leaf and the internal key of secret 1.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use secp256k1::{Keypair, Secp256k1, SecretKey};
use serde_json::Value;

use super::script_text::{decode_hex, parse_script};
use super::taproot_spends::{Leaf, TaprootOutput};
use super::transactions::{CreditAndSpend, credit_and_spend};
use super::vectors::SCRIPT_TESTS_JSON;

const SCRIPT_MARKER: &str = "#SCRIPT#";
const CONTROL_BLOCK_MARKER: &str = "#CONTROLBLOCK#";
const TAPROOT_OUTPUT_MARKER: &str = "0x51 0x20 #TAPROOTOUTPUT#";
const SATOSHIS_PER_BITCOIN: f64 = 100_000_000.0;

/// One tapscript case of `script_tests.json`.
pub(crate) struct TaprootScriptTest {
    pub(crate) text: String,
    pub(crate) pair: CreditAndSpend,
    pub(crate) flag_names: String,
    pub(crate) expected_error_name: String,
}

/// The internal key of the templates: the secret key 1.
fn key0() -> Keypair {
    let mut secret = [0; 32];
    secret[31] = 1;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&secret).unwrap())
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the vectors' amounts are 1e-08 bitcoin: rounded to satoshis, they fit"
)]
fn taproot_script_test(entry: &Value) -> TaprootScriptTest {
    let fields = entry.as_array().unwrap();
    let (amount_field, witness_fields) = fields[0].as_array().unwrap().split_last().unwrap();
    let mut stack = Vec::new();
    let mut leaf = None;
    for element in witness_fields {
        let text = element.as_str().unwrap();
        if let Some(script_text) = text.strip_prefix(SCRIPT_MARKER) {
            leaf = Some(Leaf::tapscript(&parse_script(script_text)));
        } else if text != CONTROL_BLOCK_MARKER {
            stack.push(decode_hex(text).unwrap());
        }
    }
    let leaf = leaf.unwrap();
    let output = TaprootOutput::new(&key0(), Some(&leaf));
    stack.push(leaf.script.clone());
    stack.push(output.control_block(&leaf));
    assert_eq!(fields[2].as_str().unwrap(), TAPROOT_OUTPUT_MARKER);
    let amount_sats = (amount_field.as_f64().unwrap() * SATOSHIS_PER_BITCOIN).round() as u64;
    let script_sig = parse_script(fields[1].as_str().unwrap());
    TaprootScriptTest {
        text: entry.to_string(),
        pair: credit_and_spend(&output.script_pubkey(), amount_sats, &script_sig, &stack),
        flag_names: fields[3].as_str().unwrap().to_owned(),
        expected_error_name: fields[4].as_str().unwrap().to_owned(),
    }
}

pub(crate) fn taproot_script_tests() -> Vec<TaprootScriptTest> {
    let entries: Vec<Value> = serde_json::from_str(SCRIPT_TESTS_JSON).unwrap();
    let mut cases = Vec::new();
    for entry in &entries {
        if entry.to_string().contains(SCRIPT_MARKER) {
            cases.push(taproot_script_test(entry));
        }
    }
    cases
}
