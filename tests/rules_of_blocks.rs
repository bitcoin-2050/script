// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verdict on an input depends on its block. A node that reads the chain from its first block
//! must accept the signatures that were not strict DER before BIP66, the dummies that were not
//! empty before segwit, and whatever the two exceptions of mainnet hold.

#[path = "support/form_signing.rs"]
mod form_signing;
#[path = "support/form_spends.rs"]
mod form_spends;
#[path = "support/generator.rs"]
mod generator;
#[path = "support/random_transactions.rs"]
mod random_transactions;

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_script::{Coverage, ScriptError, ScriptFlags, ScriptRule, Template};
use form_spends::{Spend, refused};
use generator::SeededGenerator;

/// The first block of mainnet under BIP66.
const MAINNET_BIP66_HEIGHT: u32 = 363_725;
/// The first block of mainnet under segwit, and so under NULLDUMMY.
const MAINNET_SEGWIT_HEIGHT: u32 = 481_824;
/// The two exceptions of mainnet: their hashes as they are displayed, and their heights.
const BIP16_EXCEPTION_BLOCK: &str =
    "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22";
const TAPROOT_EXCEPTION_BLOCK: &str =
    "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad";
const BIP16_EXCEPTION_HEIGHT: u32 = 170_060;
const TAPROOT_EXCEPTION_HEIGHT: u32 = 692_261;
/// The one of testnet3, which spent against the rules of P2SH.
const TESTNET3_EXCEPTION_BLOCK: &str =
    "00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105";

fn block_hash_from_display_hex(display_hex: &str) -> BlockHash {
    let mut bytes = [0_u8; 32];
    for (position, byte) in bytes.iter_mut().rev().enumerate() {
        let pair = &display_hex[position * 2..position * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).unwrap();
    }
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

fn ordinary_block_hash() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([0x42; 32]))
}

fn mainnet_flags_at(height: u32) -> ScriptFlags {
    ScriptFlags::for_block(
        Network::Mainnet,
        BlockHeight::new(height),
        &ordinary_block_hash(),
    )
}

fn coverage_under(spend: &Spend, flags: ScriptFlags) -> Coverage {
    spend.verdict_on(0, flags).unwrap().coverage
}

/// A P2PKH spend whose signature has a needless zero byte in front of R: not strict DER,
/// still read by the lax parser, as the signatures of the early chain were.
fn lax_der_spend() -> Spend {
    let mut generator = SeededGenerator::new(0x0750);
    let mut spend = form_spends::pay_to_key_hash(&mut generator);
    let script_sig = &mut spend.transaction.inputs[0].script_sig;
    let signature_length = usize::from(script_sig[0]);
    let mut signature = script_sig[1..=signature_length].to_vec();
    let public_key_push = script_sig[signature_length + 1..].to_vec();
    let r_length = signature[3];
    signature[1] += 1;
    signature[3] = r_length + 1;
    signature.insert(4, 0x00);
    let mut padded = form_spends::push(&signature);
    padded.extend(public_key_push);
    *script_sig = padded;
    spend
}

/// A P2SH 2-of-2 spend whose dummy is the one-byte element `01` instead of empty.
fn non_null_dummy_spend() -> Spend {
    let mut generator = SeededGenerator::new(0x0751);
    let mut spend = form_spends::script_hash_multisig(&mut generator);
    let script_sig = &mut spend.transaction.inputs[0].script_sig;
    assert_eq!(script_sig[0], 0x00, "the dummy is pushed first");
    let mut with_dummy = vec![0x01, 0x01];
    with_dummy.extend_from_slice(&script_sig[1..]);
    *script_sig = with_dummy;
    spend
}

#[test]
fn passing_lax_der_signature_verifies_under_pre_bip66_flags() {
    let spend = lax_der_spend();

    let verdict = coverage_under(&spend, mainnet_flags_at(MAINNET_BIP66_HEIGHT - 1));

    assert_eq!(verdict, Coverage::Verified(Template::EcdsaSingleKey));
}

#[test]
fn breaking_lax_der_signature_is_refused_under_bip66_flags() {
    let spend = lax_der_spend();

    let verdict = spend.verdict_on(0, mainnet_flags_at(MAINNET_BIP66_HEIGHT));

    assert_eq!(verdict, refused(ScriptError::SignatureDer));
}

#[test]
fn neutral_non_null_dummy_is_accepted_before_segwit() {
    let spend = non_null_dummy_spend();

    let verdict = coverage_under(&spend, mainnet_flags_at(MAINNET_SEGWIT_HEIGHT - 1));

    assert_eq!(verdict, Coverage::Verified(Template::EcdsaMultisig));
}

#[test]
fn inverse_non_null_dummy_is_refused_from_segwit_on() {
    let spend = non_null_dummy_spend();

    let verdict = spend.verdict_on(0, mainnet_flags_at(MAINNET_SEGWIT_HEIGHT));

    assert_eq!(verdict, refused(ScriptError::SignatureNullDummy));
}

#[test]
fn derived_each_exception_lacks_the_rules_it_broke() {
    let bip16_exception = block_hash_from_display_hex(BIP16_EXCEPTION_BLOCK);
    let taproot_exception = block_hash_from_display_hex(TAPROOT_EXCEPTION_BLOCK);
    let all_but_taproot = ScriptFlags::from_rules(&[
        ScriptRule::PayToScriptHash,
        ScriptRule::StrictDer,
        ScriptRule::CheckLockTimeVerify,
        ScriptRule::CheckSequenceVerify,
        ScriptRule::Witness,
        ScriptRule::NullDummy,
    ])
    .unwrap();

    let bip16_flags = ScriptFlags::for_block(
        Network::Mainnet,
        BlockHeight::new(BIP16_EXCEPTION_HEIGHT),
        &bip16_exception,
    );
    let taproot_flags = ScriptFlags::for_block(
        Network::Mainnet,
        BlockHeight::new(TAPROOT_EXCEPTION_HEIGHT),
        &taproot_exception,
    );

    assert_eq!(bip16_flags, ScriptFlags::NONE);
    assert_eq!(taproot_flags, all_but_taproot);
}

/// The block is known by its hash, and by nothing else: every other block of that height has P2SH, segwit and taproot.
#[test]
fn derived_the_exception_of_testnet3_has_no_rule_before_the_first_of_its_heights() {
    let height = BlockHeight::new(1);
    let exception = block_hash_from_display_hex(TESTNET3_EXCEPTION_BLOCK);
    let rules_of_the_others = ScriptFlags::from_rules(&[
        ScriptRule::PayToScriptHash,
        ScriptRule::Witness,
        ScriptRule::Taproot,
    ])
    .unwrap();

    let of_the_exception = ScriptFlags::for_block(Network::Testnet3, height, &exception);
    let of_another = ScriptFlags::for_block(Network::Testnet3, height, &ordinary_block_hash());

    assert_eq!(of_the_exception, ScriptFlags::NONE);
    assert_eq!(of_another, rules_of_the_others);
}

/// The exceptions belong to mainnet: the same hashes on testnet4 change nothing.
#[test]
fn neutral_exception_hashes_mean_nothing_on_testnet4() {
    let bip16_exception = block_hash_from_display_hex(BIP16_EXCEPTION_BLOCK);

    let flags = ScriptFlags::for_block(Network::Testnet4, BlockHeight::new(1), &bip16_exception);

    assert_eq!(flags, ScriptFlags::POST_TAPROOT);
}

/// In the exception to taproot, no taproot spend is verified at all: one with a wrong signature is
/// left to the interpreter, which accepts it.
#[test]
fn neutral_tampered_taproot_spend_is_not_refused_in_the_taproot_exception_block() {
    let mut generator = SeededGenerator::new(0x0752);
    let mut spend = form_spends::taproot_key_path(&mut generator);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[0][10] ^= 0x01);
    let flags = ScriptFlags::for_block(
        Network::Mainnet,
        BlockHeight::new(TAPROOT_EXCEPTION_HEIGHT),
        &block_hash_from_display_hex(TAPROOT_EXCEPTION_BLOCK),
    );

    assert_eq!(coverage_under(&spend, flags), Coverage::NotCovered);
}

/// Without P2SH, in the exception to BIP16, the redeem script does not run: a multisig whose
/// signatures fail is not refused.
#[test]
fn neutral_failing_redeem_script_is_not_refused_without_p2sh() {
    let mut generator = SeededGenerator::new(0x0753);
    let mut spend = form_spends::script_hash_multisig(&mut generator);
    // The last byte of the first signature's S, behind the dummy and the push length.
    let first_signature_length = usize::from(spend.transaction.inputs[0].script_sig[1]);
    spend.transaction.inputs[0].script_sig[first_signature_length] ^= 0x01;

    assert_eq!(
        spend.verdict_on(0, ScriptFlags::POST_TAPROOT),
        refused(ScriptError::EvalFalse)
    );
    assert_eq!(
        coverage_under(&spend, ScriptFlags::NONE),
        Coverage::NotCovered
    );
}

/// Without WITNESS, nobody verifies a witness program: a P2WPKH spend with a wrong signature is
/// not refused.
#[test]
fn neutral_tampered_witness_spend_is_not_refused_without_witness() {
    let mut generator = SeededGenerator::new(0x0754);
    let mut spend = form_spends::witness_key_hash(&mut generator);
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[0][8] ^= 0x01);
    let without_witness = ScriptFlags::from_rules(&[ScriptRule::PayToScriptHash]).unwrap();

    assert_eq!(
        coverage_under(&spend, without_witness),
        Coverage::NotCovered
    );
}
