// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signed spends of the common forms, from keys drawn from a seed. The hashes signed here are those
//! of rust-bitcoin, never those of this crate: a spend that verifies shows that both agree on the
//! message.
//!
//! And their verdict: the direct way is always compared with the interpreter.

#![allow(
    dead_code,
    reason = "each user of the spends uses a different part of the support"
)]

use bitcoin::hashes::{Hash, hash160, sha256};
use bitcoin::key::TapTweak;
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{Amount, ScriptBuf, TxOut};
use bitcoin2050_primitives::{Transaction, Witness};
use bitcoin2050_script::{
    CommonFormVerdict, Coverage, InputError, ScriptError, ScriptFlags, SignatureVerifier,
    SpentOutput, TransactionDigests, VerificationFlags, verify_common_form,
    verify_input_with_flags,
};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

use super::form_signing::{
    compressed_key, ecdsa_signature, keypair, random_secret_key, schnorr_signature, x_only_key,
};
use super::generator::SeededGenerator;
use super::random_transactions::{as_rust_bitcoin, random_transaction};

/// The value every generated spend spends.
pub(crate) const SPENT_AMOUNT_SATS: u64 = 50_000;
/// `SIGHASH_ALL`.
pub(crate) const SIGHASH_ALL: u8 = 0x01;
/// The tapscript leaf version (BIP342).
pub(crate) const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;

/// A one-input transaction and the output it spends.
#[derive(Debug, Clone)]
pub(crate) struct Spend {
    pub(crate) transaction: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
}

impl Spend {
    /// The direct verdict on input `input_index` under `rules`. An input it verifies must be valid
    /// for the interpreter, and one it refuses must be refused with the same error.
    pub(crate) fn verdict_on(
        &self,
        input_index: usize,
        rules: ScriptFlags,
    ) -> Result<CommonFormVerdict, InputError> {
        let verifier = SignatureVerifier::new();
        let digests = TransactionDigests::new(&self.transaction, &self.spent_outputs).unwrap();
        let verdict = verify_common_form(&verifier, &digests, input_index, rules);
        let is_left_to_the_interpreter =
            verdict.is_ok_and(|verdict| verdict.coverage == Coverage::NotCovered);
        if !is_left_to_the_interpreter {
            let flags = VerificationFlags::from(rules);
            let interpreted = verify_input_with_flags(&verifier, &digests, input_index, flags);
            assert_eq!(verdict.map(|_| ()), interpreted);
        }
        verdict
    }

    /// The same on the only input, under the rules of every block since taproot.
    pub(crate) fn verdict(&self) -> Result<CommonFormVerdict, InputError> {
        self.verdict_on(0, ScriptFlags::POST_TAPROOT)
    }
}

/// The refusal of an input whose scripts fail with `error`.
pub(crate) fn refused(error: ScriptError) -> Result<CommonFormVerdict, InputError> {
    Err(InputError::Script(error))
}

/// A transaction with one input and two outputs, not signed yet.
pub(crate) fn unsigned_spend(generator: &mut SeededGenerator, script_pubkey: Vec<u8>) -> Spend {
    Spend {
        transaction: random_transaction(generator, 1, 2),
        spent_outputs: vec![SpentOutput {
            amount_sats: SPENT_AMOUNT_SATS,
            script_pubkey,
        }],
    }
}

fn tx_outs(spend: &Spend) -> Vec<TxOut> {
    spend
        .spent_outputs
        .iter()
        .map(|spent_output| TxOut {
            value: Amount::from_sat(spent_output.amount_sats),
            script_pubkey: ScriptBuf::from_bytes(spent_output.script_pubkey.clone()),
        })
        .collect()
}

/// A direct push of `data` (at most 75 bytes here).
pub(crate) fn push(data: &[u8]) -> Vec<u8> {
    let mut script = vec![u8::try_from(data.len()).unwrap()];
    script.extend_from_slice(data);
    script
}

pub(crate) fn key_hash_script(public_key: &[u8]) -> Vec<u8> {
    let key_hash = hash160::Hash::hash(public_key).to_byte_array();
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&key_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// P2PKH, signed `SIGHASH_ALL`.
pub(crate) fn pay_to_key_hash(generator: &mut SeededGenerator) -> Spend {
    let secret_key = random_secret_key(generator);
    let public_key = compressed_key(&secret_key);
    let script_pubkey = key_hash_script(&public_key);
    let mut spend = unsigned_spend(generator, script_pubkey.clone());
    let reference = as_rust_bitcoin(&spend.transaction);
    let digest = SighashCache::new(&reference)
        .legacy_signature_hash(
            0,
            &ScriptBuf::from_bytes(script_pubkey),
            u32::from(SIGHASH_ALL),
        )
        .unwrap()
        .to_byte_array();
    let signature = ecdsa_signature(&secret_key, digest, SIGHASH_ALL);
    let mut script_sig = push(&signature);
    script_sig.extend(push(&public_key));
    spend.transaction.inputs[0].script_sig = script_sig;
    spend
}

/// P2WPKH, signed `SIGHASH_ALL`.
pub(crate) fn witness_key_hash(generator: &mut SeededGenerator) -> Spend {
    let secret_key = random_secret_key(generator);
    let public_key = compressed_key(&secret_key);
    let mut script_pubkey = vec![0x00, 0x14];
    script_pubkey.extend_from_slice(&hash160::Hash::hash(&public_key).to_byte_array());
    let mut spend = unsigned_spend(generator, script_pubkey.clone());
    let reference = as_rust_bitcoin(&spend.transaction);
    let digest = SighashCache::new(&reference)
        .p2wpkh_signature_hash(
            0,
            &ScriptBuf::from_bytes(script_pubkey),
            Amount::from_sat(SPENT_AMOUNT_SATS),
            EcdsaSighashType::All,
        )
        .unwrap()
        .to_byte_array();
    let signature = ecdsa_signature(&secret_key, digest, SIGHASH_ALL);
    spend.transaction.inputs[0].witness = Witness::from_items(vec![signature, public_key.to_vec()]);
    spend
}

/// An `m`-of-`n` multisig script over `public_keys`.
pub(crate) fn multisig_script(required: usize, public_keys: &[[u8; 33]]) -> Vec<u8> {
    let small_number = |number: usize| 0x50 + u8::try_from(number).unwrap();
    let mut script = vec![small_number(required)];
    for public_key in public_keys {
        script.extend(push(public_key));
    }
    script.push(small_number(public_keys.len()));
    script.push(0xae);
    script
}

/// Three keys and a P2WSH 2-of-3 spend signed by the keys at `signer_positions`, whose
/// signatures are pushed in that order.
pub(crate) fn witness_multisig(
    generator: &mut SeededGenerator,
    signer_positions: [usize; 2],
) -> Spend {
    let secret_keys: Vec<SecretKey> = (0..3).map(|_| random_secret_key(generator)).collect();
    let public_keys: Vec<[u8; 33]> = secret_keys.iter().map(compressed_key).collect();
    let witness_script = multisig_script(2, &public_keys);
    let mut script_pubkey = vec![0x00, 0x20];
    script_pubkey.extend_from_slice(&sha256::Hash::hash(&witness_script).to_byte_array());
    let mut spend = unsigned_spend(generator, script_pubkey);
    let reference = as_rust_bitcoin(&spend.transaction);
    let digest = SighashCache::new(&reference)
        .p2wsh_signature_hash(
            0,
            &ScriptBuf::from_bytes(witness_script.clone()),
            Amount::from_sat(SPENT_AMOUNT_SATS),
            EcdsaSighashType::All,
        )
        .unwrap()
        .to_byte_array();
    let mut stack = vec![Vec::new()];
    for position in signer_positions {
        stack.push(ecdsa_signature(&secret_keys[position], digest, SIGHASH_ALL));
    }
    stack.push(witness_script);
    spend.transaction.inputs[0].witness = Witness::from_items(stack);
    spend
}

/// A P2SH 2-of-2 multisig spend, signed `SIGHASH_ALL`.
pub(crate) fn script_hash_multisig(generator: &mut SeededGenerator) -> Spend {
    let secret_keys: Vec<SecretKey> = (0..2).map(|_| random_secret_key(generator)).collect();
    let public_keys: Vec<[u8; 33]> = secret_keys.iter().map(compressed_key).collect();
    let redeem_script = multisig_script(2, &public_keys);
    let mut script_pubkey = vec![0xa9, 0x14];
    script_pubkey.extend_from_slice(&hash160::Hash::hash(&redeem_script).to_byte_array());
    script_pubkey.push(0x87);
    let mut spend = unsigned_spend(generator, script_pubkey);
    let reference = as_rust_bitcoin(&spend.transaction);
    let digest = SighashCache::new(&reference)
        .legacy_signature_hash(
            0,
            &ScriptBuf::from_bytes(redeem_script.clone()),
            u32::from(SIGHASH_ALL),
        )
        .unwrap()
        .to_byte_array();
    let mut script_sig = vec![0x00];
    for secret_key in &secret_keys {
        script_sig.extend(push(&ecdsa_signature(secret_key, digest, SIGHASH_ALL)));
    }
    script_sig.extend(push(&redeem_script));
    spend.transaction.inputs[0].script_sig = script_sig;
    spend
}

/// A taproot key path spend to an untweaked key, signed `SIGHASH_DEFAULT`.
pub(crate) fn taproot_key_path(generator: &mut SeededGenerator) -> Spend {
    let keypair = keypair(&random_secret_key(generator));
    let mut script_pubkey = vec![0x51, 0x20];
    script_pubkey.extend_from_slice(&x_only_key(&keypair));
    let mut spend = unsigned_spend(generator, script_pubkey);
    let reference = as_rust_bitcoin(&spend.transaction);
    let prevouts = tx_outs(&spend);
    let digest = SighashCache::new(&reference)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
        .unwrap()
        .to_byte_array();
    let signature = schnorr_signature(&keypair, digest, 0);
    spend.transaction.inputs[0].witness = Witness::from_items(vec![signature]);
    spend
}

/// The tapscript leaf `<key> OP_CHECKSIG`, followed by `envelope` when it is not empty.
pub(crate) fn tapscript_leaf(leaf_key: &[u8; 32], envelope: &[u8]) -> Vec<u8> {
    let mut script = push(leaf_key);
    script.push(0xac);
    script.extend_from_slice(envelope);
    script
}

/// A taproot script path spend through a one-leaf tree, signed `SIGHASH_DEFAULT`.
pub(crate) fn taproot_script_path(generator: &mut SeededGenerator, envelope: &[u8]) -> Spend {
    let leaf_keypair = keypair(&random_secret_key(generator));
    let leaf_script = tapscript_leaf(&x_only_key(&leaf_keypair), envelope);
    taproot_leaf_spend(generator, leaf_script, &[Some(leaf_keypair)])
}

/// A taproot spend of the one-leaf tree `leaf_script`, signed `SIGHASH_DEFAULT` by each
/// of `signers` in the order the script checks them (`None` gives an empty signature).
/// The first key checked takes the top element, so the witness lists them reversed.
pub(crate) fn taproot_leaf_spend(
    generator: &mut SeededGenerator,
    leaf_script: Vec<u8>,
    signers: &[Option<Keypair>],
) -> Spend {
    let secp = Secp256k1::new();
    let internal_keypair: Keypair = keypair(&random_secret_key(generator));
    let leaf_hash = TapLeafHash::from_script(
        &ScriptBuf::from_bytes(leaf_script.clone()),
        LeafVersion::TapScript,
    );
    let (internal_key, _): (XOnlyPublicKey, _) = internal_keypair.x_only_public_key();
    let (output_key, parity) = internal_key.tap_tweak(&secp, Some(TapNodeHash::from(leaf_hash)));
    let mut script_pubkey = vec![0x51, 0x20];
    script_pubkey.extend_from_slice(&output_key.serialize());
    let mut spend = unsigned_spend(generator, script_pubkey);
    let reference = as_rust_bitcoin(&spend.transaction);
    let prevouts = tx_outs(&spend);
    let digest = SighashCache::new(&reference)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            leaf_hash,
            TapSighashType::Default,
        )
        .unwrap()
        .to_byte_array();
    let mut stack: Vec<Vec<u8>> = signers
        .iter()
        .rev()
        .map(|signer| {
            signer
                .as_ref()
                .map_or_else(Vec::new, |keypair| schnorr_signature(keypair, digest, 0))
        })
        .collect();
    let mut control_block = vec![TAPSCRIPT_LEAF_VERSION | parity.to_u8()];
    control_block.extend_from_slice(&internal_key.serialize());
    stack.push(leaf_script);
    stack.push(control_block);
    spend.transaction.inputs[0].witness = Witness::from_items(stack);
    spend
}

/// `count` keypairs drawn from the generator.
pub(crate) fn keypairs(generator: &mut SeededGenerator, count: usize) -> Vec<Keypair> {
    (0..count)
        .map(|_| keypair(&random_secret_key(generator)))
        .collect()
}
