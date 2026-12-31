// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rarer sides of the common forms: the `SIGHASH_SINGLE` bug, a hybrid key, a nested push that
//! is not the shortest, bare multisig, pay-to-anchor, a nested program that reads as false, the
//! annex.
//!
//! One more is in `historical_quirks.rs`: the removal of a signature from the script it signs, when
//! the signature is also one of the keys.

#[path = "support/form_signing.rs"]
mod form_signing;
#[path = "support/form_spends.rs"]
mod form_spends;
#[path = "support/generator.rs"]
mod generator;
#[path = "support/random_transactions.rs"]
mod random_transactions;

use bitcoin::hashes::{Hash, hash160};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Amount, ScriptBuf, TxOut};
use bitcoin2050_primitives::Witness;
use bitcoin2050_script::{
    Coverage, InputError, ScriptError, ScriptFlags, SignatureVerifier, SpentOutput, Template,
    TransactionDigests, VerificationFlags,
    sighash::{TaprootExtension, TapscriptLeaf},
    verify_input, verify_input_with_flags,
};
use form_signing::{
    compressed_key, ecdsa_signature, keypair, random_secret_key, schnorr_signature,
};
use form_spends::{Spend, push, refused};
use generator::SeededGenerator;
use random_transactions::{as_rust_bitcoin, random_transaction};

const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_PUSHDATA1: u8 = 0x4c;
const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_SINGLE: u8 = 0x03;
const ANNEX: [u8; 3] = [0x50, 0xaa, 0xbb];
/// Hybrid key headers: `0x06` for an even y, `0x07` for an odd one.
const HYBRID_EVEN_HEADER: u8 = 0x06;
const PARITY_BIT: u8 = 0x01;
fn legacy_digest(spend: &Spend, input_index: usize, script_code: &[u8]) -> [u8; 32] {
    let reference = as_rust_bitcoin(&spend.transaction);
    SighashCache::new(&reference)
        .legacy_signature_hash(
            input_index,
            &ScriptBuf::from_bytes(script_code.to_vec()),
            u32::from(SIGHASH_ALL),
        )
        .unwrap()
        .to_byte_array()
}

fn p2sh_script(redeem_script: &[u8]) -> Vec<u8> {
    let mut script_pubkey = vec![OP_HASH160, 0x14];
    script_pubkey.extend_from_slice(&hash160::Hash::hash(redeem_script).to_byte_array());
    script_pubkey.push(OP_EQUAL);
    script_pubkey
}

/// A signature with `SIGHASH_SINGLE` and no output at its position signs the number one: here,
/// input 1 of a transaction of one output.
#[test]
fn passing_p2pkh_signed_on_the_sighash_single_bug_verifies() {
    let mut generator = SeededGenerator::new(0x07a0);
    let secret_key = random_secret_key(&mut generator);
    let public_key = compressed_key(&secret_key);
    let script_pubkey = form_spends::key_hash_script(&public_key);
    let mut transaction = random_transaction(&mut generator, 2, 1);
    let mut number_one = [0_u8; 32];
    number_one[0] = 1;
    let mut script_sig = push(&ecdsa_signature(&secret_key, number_one, SIGHASH_SINGLE));
    script_sig.extend(push(&public_key));
    transaction.inputs[1].script_sig = script_sig;
    let spent_output = SpentOutput {
        amount_sats: 1,
        script_pubkey,
    };
    let spend = Spend {
        transaction,
        spent_outputs: vec![spent_output.clone(), spent_output],
    };

    let verdict = spend.verdict_on(1, ScriptFlags::POST_TAPROOT).unwrap();

    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::EcdsaSingleKey)
    );
}

/// A hybrid key (header `0x06` or `0x07`) is valid at consensus: `STRICTENC` is policy.
#[test]
fn passing_p2pk_with_a_hybrid_key_verifies() {
    let mut generator = SeededGenerator::new(0x07a1);
    let secret_key = random_secret_key(&mut generator);
    let uncompressed =
        secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &secret_key)
            .serialize_uncompressed();
    let mut hybrid = uncompressed;
    hybrid[0] = HYBRID_EVEN_HEADER | (uncompressed[64] & PARITY_BIT);
    let mut script_pubkey = push(&hybrid);
    script_pubkey.push(OP_CHECKSIG);
    let mut spend = form_spends::unsigned_spend(&mut generator, script_pubkey.clone());
    let digest = legacy_digest(&spend, 0, &script_pubkey);
    spend.transaction.inputs[0].script_sig =
        push(&ecdsa_signature(&secret_key, digest, SIGHASH_ALL));

    let verdict = spend.verdict().unwrap();

    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::EcdsaSingleKey)
    );
}

/// A 1-of-2 multisig as the output script itself.
#[test]
fn passing_bare_multisig_verifies() {
    let mut generator = SeededGenerator::new(0x07a2);
    let signer = random_secret_key(&mut generator);
    let other = random_secret_key(&mut generator);
    let mut script_pubkey = vec![OP_1];
    script_pubkey.extend(push(&compressed_key(&signer)));
    script_pubkey.extend(push(&compressed_key(&other)));
    script_pubkey.extend_from_slice(&[OP_2, OP_CHECKMULTISIG]);
    let mut spend = form_spends::unsigned_spend(&mut generator, script_pubkey.clone());
    let digest = legacy_digest(&spend, 0, &script_pubkey);
    let mut script_sig = vec![OP_0];
    script_sig.extend(push(&ecdsa_signature(&signer, digest, SIGHASH_ALL)));
    spend.transaction.inputs[0].script_sig = script_sig;

    let verdict = spend.verdict().unwrap();

    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::EcdsaMultisig)
    );
}

/// Anyone can spend pay-to-anchor.
#[test]
fn passing_pay_to_anchor_needs_no_signature() {
    let mut generator = SeededGenerator::new(0x07a3);
    let spend = form_spends::unsigned_spend(&mut generator, vec![OP_1, 0x02, 0x4e, 0x73]);

    let verdict = spend.verdict().unwrap();

    assert_eq!(verdict.coverage, Coverage::Verified(Template::NoSignature));
}

/// A P2WPKH program inside P2SH, pushed with `OP_PUSHDATA1` instead of the shortest push: it is
/// refused, but that is for the interpreter to say.
#[test]
fn neutral_p2sh_p2wpkh_pushed_with_pushdata1_is_left_to_the_interpreter() {
    let mut generator = SeededGenerator::new(0x07a4);
    let mut spend = form_spends::witness_key_hash(&mut generator);
    let redeem_script = spend.spent_outputs[0].script_pubkey.clone();
    spend.spent_outputs[0].script_pubkey = p2sh_script(&redeem_script);
    let mut script_sig = vec![OP_PUSHDATA1, u8::try_from(redeem_script.len()).unwrap()];
    script_sig.extend_from_slice(&redeem_script);
    spend.transaction.inputs[0].script_sig = script_sig;

    let verdict = spend.verdict().unwrap();

    assert_eq!(verdict.coverage, Coverage::NotCovered);
}

/// A P2WSH program inside P2SH is Verified when it is pushed the shortest way, and left to the interpreter when it is not: the
/// signatures are good all the same, and the spend is refused.
#[test]
fn neutral_p2sh_p2wsh_pushed_with_pushdata1_is_left_to_the_interpreter() {
    let mut generator = SeededGenerator::new(0x07a7);
    let mut spend = form_spends::witness_multisig(&mut generator, [0, 1]);
    let redeem_script = spend.spent_outputs[0].script_pubkey.clone();
    spend.spent_outputs[0].script_pubkey = p2sh_script(&redeem_script);
    spend.transaction.inputs[0].script_sig = push(&redeem_script);
    let shortest = spend.verdict().unwrap();
    let script_sig = [vec![OP_PUSHDATA1], push(&redeem_script)].concat();
    spend.transaction.inputs[0].script_sig = script_sig;
    let pushed_with_pushdata1 = spend.verdict().unwrap();

    assert_eq!(
        shortest.coverage,
        Coverage::Verified(Template::EcdsaMultisig)
    );
    assert_eq!(pushed_with_pushdata1.coverage, Coverage::NotCovered);
}

/// Anyone can spend pay-to-anchor, and nobody with something in the scriptSig, as any witness program: the interpreter says
/// it.
#[test]
fn neutral_pay_to_anchor_with_a_script_sig_is_left_to_the_interpreter() {
    let mut generator = SeededGenerator::new(0x07a8);
    let output = vec![OP_1, 0x02, 0x4e, 0x73];
    let mut spend = form_spends::unsigned_spend(&mut generator, output);
    spend.transaction.inputs[0].script_sig = vec![OP_1];

    let verdict = spend.verdict().unwrap();

    assert_eq!(verdict.coverage, Coverage::NotCovered);
}

/// A P2SH redeem script `OP_0 <20 zero bytes>` leaves a false program on the stack: refused before
/// any witness rule.
#[test]
fn breaking_nested_program_that_reads_false_is_refused() {
    let mut generator = SeededGenerator::new(0x07a5);
    let mut redeem_script = vec![OP_0, 0x14];
    redeem_script.extend_from_slice(&[0x00; 20]);
    let mut spend = form_spends::unsigned_spend(&mut generator, p2sh_script(&redeem_script));
    spend.transaction.inputs[0].script_sig = push(&redeem_script);

    assert_eq!(spend.verdict(), refused(ScriptError::EvalFalse));
}

/// The output pushes the hash it asks for above the stack. After a thousand elements it has no room, and that is the error,
/// whatever the last of them is: the script asked for, another one, or a program that reads as false. After 999, each gets
/// the verdict of its own.
#[test]
fn derived_a_full_stack_is_refused_before_the_redeem_script_is_looked_at() {
    const MAX_STACK_ELEMENTS: usize = 1_000;
    let mut generator = SeededGenerator::new(0x07a9);
    let asked_for = vec![OP_1];
    let program_that_reads_false = [vec![OP_0, 0x14], vec![0x00; 20]].concat();
    let mut verdicts_after = |element_count: usize, redeem_script: &[u8], output_of: &[u8]| {
        let mut spend = form_spends::unsigned_spend(&mut generator, p2sh_script(output_of));
        let mut script_sig = vec![OP_0; element_count - 1];
        script_sig.extend(push(redeem_script));
        spend.transaction.inputs[0].script_sig = script_sig;
        both_verdicts(&spend)
    };

    for (redeem_script, output_of, verdict_of_its_own) in [
        (&asked_for, &asked_for, Ok(())),
        (&vec![OP_2], &asked_for, Err(ScriptError::EvalFalse)),
        (
            &program_that_reads_false,
            &program_that_reads_false,
            Err(ScriptError::EvalFalse),
        ),
    ] {
        let with_room = verdicts_after(MAX_STACK_ELEMENTS - 1, redeem_script, output_of);
        let without = verdicts_after(MAX_STACK_ELEMENTS, redeem_script, output_of);
        let expected = verdict_of_its_own.map_err(InputError::Script);
        assert_eq!(with_room, [expected; 2], "{redeem_script:02x?}");
        assert_eq!(
            without,
            [Err(InputError::Script(ScriptError::StackSize)); 2],
            "{redeem_script:02x?}"
        );
    }
}

/// An output whose program is all zeros, or a negative zero, is refused as a script that leaves false, before its witness is
/// looked at. Asked directly or by its scripts, the error is that one, not the one its witness would get.
#[test]
fn derived_a_bare_program_that_reads_false_gets_the_same_error_both_ways() {
    let mut generator = SeededGenerator::new(0x07aa);
    let negative_zero = [vec![0x00; 31], vec![0x80]].concat();
    let key_hash_witness = vec![vec![0x30; 71], vec![0x02; 33]];
    let script_witness = vec![vec![OP_1]];
    let key_path_witness = vec![vec![0x01; 64]];
    for (version, program, witness) in [
        (OP_0, vec![0x00; 20], key_hash_witness),
        (OP_0, vec![0x00; 32], script_witness.clone()),
        (OP_0, negative_zero.clone(), script_witness),
        (OP_1, vec![0x00; 32], key_path_witness.clone()),
        (OP_1, negative_zero, key_path_witness),
    ] {
        let output = [vec![version], push(&program)].concat();
        let mut spend = form_spends::unsigned_spend(&mut generator, output.clone());
        spend.transaction.inputs[0].witness = Witness::from_items(witness);

        assert_eq!(
            both_verdicts(&spend),
            [Err(InputError::Script(ScriptError::EvalFalse)); 2],
            "{output:02x?}"
        );
    }
}

/// The verdict of [`verify_input`], then that of the interpreter alone.
fn both_verdicts(spend: &Spend) -> [Result<(), InputError>; 2] {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    let rules = ScriptFlags::POST_TAPROOT;
    let flags = VerificationFlags::from(rules);
    [
        verify_input(&verifier, &digests, 0, rules),
        verify_input_with_flags(&verifier, &digests, 0, flags),
    ]
}

/// A P2SH multisig signs in its scriptSig: with a witness beside it, good signatures do not save it.
#[test]
fn breaking_a_witness_beside_a_multisig_in_p2sh_is_unexpected() {
    let mut generator = SeededGenerator::new(0x07ab);
    let mut spend = form_spends::script_hash_multisig(&mut generator);
    assert_eq!(both_verdicts(&spend), [Ok(()); 2]);

    spend.transaction.inputs[0].witness = Witness::from_items(vec![vec![0x01]]);

    assert_eq!(
        both_verdicts(&spend),
        [Err(InputError::Script(ScriptError::WitnessUnexpected)); 2]
    );
}

/// A key path spend with an annex, signed over it (BIP341: the annex is signed).
fn key_path_spend_with_annex() -> Spend {
    let mut generator = SeededGenerator::new(0x07a6);
    let signer = keypair(&random_secret_key(&mut generator));
    let mut script_pubkey = vec![OP_1, 0x20];
    script_pubkey.extend_from_slice(&form_signing::x_only_key(&signer));
    let mut spend = form_spends::unsigned_spend(&mut generator, script_pubkey.clone());
    let reference = as_rust_bitcoin(&spend.transaction);
    let prevouts = [TxOut {
        value: Amount::from_sat(form_spends::SPENT_AMOUNT_SATS),
        script_pubkey: ScriptBuf::from_bytes(script_pubkey),
    }];
    let digest = SighashCache::new(&reference)
        .taproot_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            Some(Annex::new(&ANNEX).unwrap()),
            None,
            TapSighashType::Default,
        )
        .unwrap()
        .to_byte_array();
    spend.transaction.inputs[0].witness =
        Witness::from_items(vec![schnorr_signature(&signer, digest, 0), ANNEX.to_vec()]);
    spend
}

#[test]
fn passing_key_path_with_a_signed_annex_verifies() {
    let spend = key_path_spend_with_annex();

    let verdict = spend.verdict().unwrap();

    assert_eq!(
        verdict.coverage,
        Coverage::Verified(Template::SchnorrKeyPath)
    );
}

/// The annex is part of the signed message: changing it breaks the signature.
#[test]
fn inverse_changing_the_signed_annex_breaks_the_signature() {
    let mut spend = key_path_spend_with_annex();
    spend.transaction.inputs[0]
        .witness
        .edit(|items| items[1][2] ^= 0x01);

    assert_eq!(spend.verdict(), refused(ScriptError::SchnorrSignature));
}

/// BIP342 signs `0xffffffff` as the position of the code separator when none was executed: the
/// hash under that position is rust-bitcoin's, and not that of position 0.
#[test]
fn derived_tapscript_hash_signs_no_separator_as_all_ones() {
    let mut generator = SeededGenerator::new(0x07a7);
    let spend = form_spends::taproot_key_path(&mut generator);
    let leaf_script = [0x20; 33];
    let leaf_hash = TapLeafHash::from_script(
        &ScriptBuf::from_bytes(leaf_script.to_vec()),
        LeafVersion::TapScript,
    );
    let reference = as_rust_bitcoin(&spend.transaction);
    let prevouts = [TxOut {
        value: Amount::from_sat(form_spends::SPENT_AMOUNT_SATS),
        script_pubkey: ScriptBuf::from_bytes(spend.spent_outputs[0].script_pubkey.clone()),
    }];
    let reference_digest = SighashCache::new(&reference)
        .taproot_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            None,
            Some((leaf_hash, TapscriptLeaf::NO_CODE_SEPARATOR)),
            TapSighashType::Default,
        )
        .unwrap()
        .to_byte_array();
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    let ours_at = |code_separator_position| {
        let extension = TaprootExtension {
            annex: None,
            leaf: Some(TapscriptLeaf {
                tapleaf_hash: leaf_hash.to_byte_array(),
                code_separator_position,
            }),
        };
        digests.taproot(0, 0, &extension).unwrap().digest
    };

    assert_eq!(ours_at(TapscriptLeaf::NO_CODE_SEPARATOR), reference_digest);
    assert_ne!(ours_at(0), reference_digest);
}

/// A signature with one bit changed is refused, and the original is not.
#[test]
fn breaking_tampered_p2pkh_signature_is_refused_with_the_exact_error() {
    let mut generator = SeededGenerator::new(0x071e);
    let original = form_spends::pay_to_key_hash(&mut generator);
    let mut tampered = original.clone();
    tampered.transaction.inputs[0].script_sig[10] ^= 0x01;

    assert_eq!(tampered.verdict(), refused(ScriptError::EvalFalse));
    assert_eq!(
        original.verdict().map(|verdict| verdict.coverage),
        Ok(Coverage::Verified(Template::EcdsaSingleKey))
    );
}
