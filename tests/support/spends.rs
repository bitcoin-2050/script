// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Short ways to state a test: run a scriptSig, an output script and a witness under named flags,
//! and build the signed spends (P2PK, P2WPKH, P2WSH, P2SH) the rules on encodings need.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use bitcoin2050_script::{InputError, ScriptError, VerificationFlag, VerificationFlags};
use secp256k1::SecretKey;

use super::script_text::{parse_script, push_data, pushed};
use super::signing::{
    compressed_key, hash160_of, legacy_digest, segwit_v0_digest, sha256_of, sign,
};
use super::transactions::{CreditAndSpend, credit_and_spend};

pub(crate) const VALID: Result<(), InputError> = Ok(());
pub(crate) const SIGHASH_ALL: u8 = 0x01;
pub(crate) const SIGHASH_SINGLE: u8 = 0x03;
/// The amount credited to the spends that sign it (BIP143 signs the amount).
pub(crate) const SPENT_AMOUNT_SATS: u64 = 50_000;

#[allow(unused_imports, reason = "each test file uses some of the flags")]
pub(crate) use VerificationFlag::{
    CheckLockTimeVerify, CheckSequenceVerify, CleanStack, ConstScriptCode, DerSignatures,
    DiscourageUpgradableNops, DiscourageUpgradableWitnessProgram, LowS, MinimalData, MinimalIf,
    NullDummy, NullFail, P2sh, SignaturePushOnly, StrictEncoding, Taproot, Witness,
    WitnessPublicKeyType,
};

pub(crate) fn flags(list: &[VerificationFlag]) -> VerificationFlags {
    VerificationFlags::new(list).unwrap()
}

pub(crate) fn fails_with(error: ScriptError) -> Result<(), InputError> {
    Err(InputError::Script(error))
}

pub(crate) fn script(text: &str) -> Vec<u8> {
    parse_script(text)
}

/// The concatenation of script pieces.
pub(crate) fn joined(pieces: &[&[u8]]) -> Vec<u8> {
    pieces.concat()
}

/// Runs a spend of `script_pubkey` with `script_sig` and `witness`, crediting nothing.
pub(crate) fn run(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &[Vec<u8>],
    list: &[VerificationFlag],
) -> Result<(), InputError> {
    credit_and_spend(script_pubkey, 0, script_sig, witness).verify(flags(list))
}

/// Runs a scriptSig and an output script written as text, without a witness.
pub(crate) fn run_text(
    script_sig: &str,
    script_pubkey: &str,
    list: &[VerificationFlag],
) -> Result<(), InputError> {
    run(&script(script_sig), &script(script_pubkey), &[], list)
}

/// `HASH160 <hash> EQUAL`, the P2SH output of `redeem_script`.
pub(crate) fn p2sh_output(redeem_script: &[u8]) -> Vec<u8> {
    joined(&[&[0xa9], &pushed(&hash160_of(redeem_script)), &[0x87]])
}

/// `OP_0 <program>`, a witness version 0 output.
pub(crate) fn witness_v0_output(program: &[u8]) -> Vec<u8> {
    joined(&[&[0x00], &pushed(program)])
}

/// The P2WSH output of `witness_script`.
pub(crate) fn p2wsh_output(witness_script: &[u8]) -> Vec<u8> {
    witness_v0_output(&sha256_of(witness_script))
}

/// `DUP HASH160 <hash160(key)> EQUALVERIFY CHECKSIG`: the P2PKH script, and the script
/// code BIP143 signs for P2WPKH.
pub(crate) fn key_hash_script(public_key: &[u8]) -> Vec<u8> {
    joined(&[
        &[0x76, 0xa9],
        &pushed(&hash160_of(public_key)),
        &[0x88, 0xac],
    ])
}

/// `<key> CHECKSIG`.
pub(crate) fn pay_to_key_script(public_key: &[u8]) -> Vec<u8> {
    joined(&[&pushed(public_key), &[0xac]])
}

/// The pair for a spend of `script_pubkey` of [`SPENT_AMOUNT_SATS`], before its
/// scriptSig and witness are set.
pub(crate) fn unsigned_spend(script_pubkey: &[u8]) -> CreditAndSpend {
    credit_and_spend(script_pubkey, SPENT_AMOUNT_SATS, &[], &[])
}

/// A legacy signature of the pair's only input, over `script_code`.
pub(crate) fn legacy_signature(
    pair: &CreditAndSpend,
    secret_key: &SecretKey,
    script_code: &[u8],
    hash_type: u8,
) -> Vec<u8> {
    let digest = legacy_digest(&pair.spend, &pair.spent_outputs, 0, script_code, hash_type);
    sign(secret_key, digest, hash_type)
}

/// A BIP143 signature of the pair's only input, over `script_code`.
pub(crate) fn segwit_v0_signature(
    pair: &CreditAndSpend,
    secret_key: &SecretKey,
    script_code: &[u8],
    hash_type: u8,
) -> Vec<u8> {
    let digest = segwit_v0_digest(&pair.spend, &pair.spent_outputs, 0, script_code, hash_type);
    sign(secret_key, digest, hash_type)
}

/// Sets the pair's scriptSig and witness, then runs it under `list`.
pub(crate) fn run_pair(
    mut pair: CreditAndSpend,
    script_sig: Vec<u8>,
    witness: Vec<Vec<u8>>,
    list: &[VerificationFlag],
) -> Result<(), InputError> {
    let input = &mut pair.spend.inputs[0];
    input.script_sig = script_sig;
    input.witness = bitcoin2050_primitives::Witness::from_items(witness);
    pair.verify(flags(list))
}

/// A P2PK spend whose signature is `transform` applied to a valid one, under `list`.
pub(crate) fn run_pay_to_key(
    public_key: &[u8],
    secret_key: &SecretKey,
    hash_type: u8,
    transform: impl Fn(&[u8]) -> Vec<u8>,
    list: &[VerificationFlag],
) -> Result<(), InputError> {
    let script_pubkey = pay_to_key_script(public_key);
    let pair = unsigned_spend(&script_pubkey);
    let signature = legacy_signature(&pair, secret_key, &script_pubkey, hash_type);
    let script_sig = pushed(&transform(&signature));
    run_pair(pair, script_sig, Vec::new(), list)
}

/// A P2WPKH spend of `public_key` signed by `secret_key`, under `list`.
pub(crate) fn run_p2wpkh(
    public_key: &[u8],
    secret_key: &SecretKey,
    list: &[VerificationFlag],
) -> Result<(), InputError> {
    let script_pubkey = witness_v0_output(&hash160_of(public_key));
    let pair = unsigned_spend(&script_pubkey);
    let script_code = key_hash_script(public_key);
    let signature = segwit_v0_signature(&pair, secret_key, &script_code, SIGHASH_ALL);
    run_pair(pair, Vec::new(), vec![signature, public_key.to_vec()], list)
}

/// The key of secret byte 1, compressed: the default key of the tests.
pub(crate) fn default_key() -> (SecretKey, Vec<u8>) {
    let secret_key = super::signing::secret_key(1);
    let public_key = compressed_key(&secret_key);
    (secret_key, public_key)
}

/// A script that pushes `count` copies of `OP_1`.
pub(crate) fn ones(count: usize) -> Vec<u8> {
    vec![0x51; count]
}

/// `data` pushed with `OP_PUSHDATA1` even where a shorter push exists.
pub(crate) fn pushed_with_pushdata1(data: &[u8]) -> Vec<u8> {
    let length = u8::try_from(data.len()).unwrap();
    joined(&[&[0x4c, length], data])
}

/// Appends `data`, pushed, to `script`.
pub(crate) fn push_onto(script: &mut Vec<u8>, data: &[u8]) {
    push_data(script, data);
}
