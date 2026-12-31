// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Taproot spends (BIP341), each rule with its exact error: the empty witness, the annex, the
//! signature of the key path, the control block, the commitment to the output key, and the leaf
//! versions to come.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::{
    InputError, InputScripts, ScriptError, SignatureVerifier, TransactionSignatureChecker,
    VerificationFlag, sighash::TransactionDigests, verify_script,
};
use taproot_spends::{
    ANNEX_TAG, Leaf, NO_CODE_SEPARATOR, SIGHASH_DEFAULT, SignedScriptPath, TaprootOutput,
    annex_of_size, edit_witness, fails_with, key_path_spend, keypair, sibling, spend_of,
    spend_of_script, taproot_flags, taproot_flags_with, verdict, verdict_now, x_only_key,
};

/// The hash types BIP341 defines.
const DEFINED_HASH_TYPES: [u8; 7] = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
/// `OP_1`, `OP_RETURN`, `OP_CHECKSIG`.
const OP_1: u8 = 0x51;
const OP_RETURN: u8 = 0x6a;
const OP_CHECKSIG: u8 = 0xac;
/// The deepest Merkle path BIP341 allows.
const MAX_PATH_NODES: usize = 128;
/// A leaf version no soft fork has defined yet.
const UNKNOWN_LEAF_VERSION: u8 = 0xc2;

/// `<key> OP_CHECKSIG`.
fn single_key_leaf(key: &[u8; 32]) -> Leaf {
    let mut script = vec![0x20];
    script.extend(key);
    script.push(OP_CHECKSIG);
    Leaf::tapscript(&script)
}

#[test]
fn passing_a_key_path_signature_verifies_under_every_defined_hash_type() {
    let internal = keypair(0x11);
    for hash_type in DEFINED_HASH_TYPES {
        let pair = key_path_spend(&internal, hash_type, None);
        assert_eq!(verdict_now(&pair), Ok(()), "{hash_type:#x}");
    }
}

#[test]
fn passing_a_key_path_spend_signed_with_its_annex_verifies() {
    let annex = annex_of_size(40);
    let pair = key_path_spend(&keypair(0x12), SIGHASH_DEFAULT, Some(&annex));
    assert_eq!(verdict_now(&pair), Ok(()));
}

#[test]
fn passing_a_script_path_through_the_deepest_path_verifies() {
    let signer = keypair(0x13);
    let mut leaf = single_key_leaf(&x_only_key(&signer));
    for node in 0..MAX_PATH_NODES {
        leaf.path.extend(sibling(u8::try_from(node).unwrap()));
    }
    let spend = SignedScriptPath {
        internal: &keypair(0x14),
        leaf: &leaf,
        signers: &[&signer],
        hash_type: SIGHASH_DEFAULT,
        code_separator_position: NO_CODE_SEPARATOR,
        extra_stack: &[],
        annex: None,
    };
    assert_eq!(verdict_now(&spend.spend()), Ok(()));
}

#[test]
fn passing_an_unknown_leaf_version_is_valid_whatever_its_script() {
    let leaf = Leaf {
        version: UNKNOWN_LEAF_VERSION,
        script: vec![OP_RETURN],
        path: Vec::new(),
    };
    let output = TaprootOutput::new(&keypair(0x15), Some(&leaf));
    let witness = vec![leaf.script.clone(), output.control_block(&leaf)];
    assert_eq!(verdict_now(&spend_of(&output, &witness)), Ok(()));
}

#[test]
fn breaking_an_empty_witness_fails_with_witness_program_witness_empty() {
    let output = TaprootOutput::new(&keypair(0x16), None);
    let pair = spend_of(&output, &[]);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::WitnessProgramWitnessEmpty)
    );
}

#[test]
fn breaking_key_path_signatures_of_other_sizes_fail_with_schnorr_sig_size() {
    let mut pair = key_path_spend(&keypair(0x17), SIGHASH_DEFAULT, None);
    for size_bytes in [0, 1, 63, 66, 72] {
        edit_witness(&mut pair, |items| *items = vec![vec![0x01; size_bytes]]);
        let expected = fails_with(ScriptError::SchnorrSignatureSize);
        assert_eq!(verdict_now(&pair), expected, "{size_bytes} bytes");
    }
}

#[test]
fn breaking_an_explicit_default_or_undefined_hash_type_fails_with_schnorr_sig_hashtype() {
    let mut pair = key_path_spend(&keypair(0x18), SIGHASH_DEFAULT, None);
    let signature = pair.spend.inputs[0].witness.to_items()[0].clone();
    for hash_type in [0x00, 0x04, 0x80, 0x84, 0xff] {
        let mut with_hash_type = signature.clone();
        with_hash_type.push(hash_type);
        edit_witness(&mut pair, |items| *items = vec![with_hash_type]);
        let expected = fails_with(ScriptError::SchnorrSignatureHashType);
        assert_eq!(verdict_now(&pair), expected, "{hash_type:#x}");
    }
}

#[test]
fn breaking_single_without_an_output_at_the_input_fails_with_schnorr_sig_hashtype() {
    let mut pair = key_path_spend(&keypair(0x19), SIGHASH_DEFAULT, None);
    pair.spend.outputs.clear();
    let mut signature = pair.spend.inputs[0].witness.to_items()[0].clone();
    signature.push(0x03);
    edit_witness(&mut pair, |items| *items = vec![signature]);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::SchnorrSignatureHashType)
    );
}

#[test]
fn breaking_a_damaged_key_path_signature_fails_with_schnorr_sig() {
    let mut pair = key_path_spend(&keypair(0x1a), SIGHASH_DEFAULT, None);
    edit_witness(&mut pair, |items| items[0][10] ^= 0x01);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn breaking_a_signature_made_without_the_annex_fails_with_schnorr_sig() {
    let mut pair = key_path_spend(&keypair(0x1b), SIGHASH_DEFAULT, None);
    edit_witness(&mut pair, |items| items.push(annex_of_size(10)));
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn breaking_control_blocks_of_a_wrong_size_fail_with_taproot_wrong_control_size() {
    let leaf = Leaf::tapscript(&[OP_1]);
    let output = TaprootOutput::new(&keypair(0x1c), Some(&leaf));
    let control_block = output.control_block(&leaf);
    let too_deep = 33 + 32 * (MAX_PATH_NODES + 1);
    for size_bytes in [0, 32, 34, 33 + 31, 33 + 33, too_deep] {
        let mut resized = control_block.clone();
        resized.resize(size_bytes, 0x00);
        let pair = spend_of(&output, &[leaf.script.clone(), resized]);
        let expected = fails_with(ScriptError::TaprootWrongControlSize);
        assert_eq!(verdict_now(&pair), expected, "{size_bytes} bytes");
    }
}

#[test]
fn breaking_a_control_block_that_does_not_commit_fails_with_witness_program_mismatch() {
    let mut leaf = Leaf::tapscript(&[OP_1]);
    leaf.path = sibling(0x33);
    let output = TaprootOutput::new(&keypair(0x1d), Some(&leaf));
    let control_block = output.control_block(&leaf);
    let parity_flipped = 0;
    let internal_key_flipped = 5;
    let path_flipped = 40;
    for position in [parity_flipped, internal_key_flipped, path_flipped] {
        let mut damaged = control_block.clone();
        damaged[position] ^= 0x01;
        let pair = spend_of(&output, &[leaf.script.clone(), damaged]);
        let expected = fails_with(ScriptError::WitnessProgramMismatch);
        assert_eq!(verdict_now(&pair), expected, "byte {position}");
    }
}

#[test]
fn breaking_an_internal_key_off_the_curve_fails_with_witness_program_mismatch() {
    let leaf = Leaf::tapscript(&[OP_1]);
    let output = TaprootOutput::new(&keypair(0x1e), Some(&leaf));
    let mut control_block = output.control_block(&leaf);
    // An x coordinate above the field size is the x of no point.
    control_block[1..33].copy_from_slice(&[0xff; 32]);
    let pair = spend_of(&output, &[leaf.script.clone(), control_block]);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::WitnessProgramMismatch)
    );
}

#[test]
fn breaking_an_unknown_leaf_version_fails_under_discourage_upgradable_taproot_version() {
    let leaf = Leaf {
        version: UNKNOWN_LEAF_VERSION,
        script: vec![OP_1],
        path: Vec::new(),
    };
    let output = TaprootOutput::new(&keypair(0x1f), Some(&leaf));
    let pair = spend_of(&output, &[leaf.script.clone(), output.control_block(&leaf)]);
    let flags = taproot_flags_with(&[VerificationFlag::DiscourageUpgradableTaprootVersion]);
    let expected = fails_with(ScriptError::DiscourageUpgradableTaprootVersion);
    assert_eq!(verdict(&pair, flags), expected);
}

#[test]
fn neutral_without_the_taproot_flag_any_spend_of_a_taproot_output_is_valid() {
    let output = TaprootOutput::new(&keypair(0x20), None);
    let flags = taproot_flags().without(VerificationFlag::Taproot).unwrap();
    for witness in [
        vec![],
        vec![vec![0x01; 63]],
        vec![vec![0x00], vec![0x01], vec![0x02]],
    ] {
        let pair = spend_of(&output, &witness);
        assert_eq!(verdict(&pair, flags), Ok(()), "{witness:?}");
    }
}

#[test]
fn neutral_a_lone_element_starting_with_the_annex_tag_is_a_key_path_signature() {
    let mut pair = key_path_spend(&keypair(0x21), SIGHASH_DEFAULT, None);
    let mut signature = pair.spend.inputs[0].witness.to_items()[0].clone();
    signature[0] = ANNEX_TAG;
    edit_witness(&mut pair, |items| *items = vec![signature]);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn neutral_a_version_1_program_of_another_size_is_no_taproot_output() {
    let mut script_pubkey = vec![0x51, 0x1f];
    script_pubkey.extend([0x42; 31]);
    let pair = spend_of_script(&script_pubkey, &[vec![0x01]]);
    assert_eq!(verdict_now(&pair), Ok(()));
    let flags = taproot_flags_with(&[VerificationFlag::DiscourageUpgradableWitnessProgram]);
    let expected = fails_with(ScriptError::DiscourageUpgradableWitnessProgram);
    assert_eq!(verdict(&pair, flags), expected);
}

#[test]
fn inverse_default_and_explicit_all_sign_different_messages() {
    let internal = keypair(0x23);
    let mut signed_default = key_path_spend(&internal, SIGHASH_DEFAULT, None);
    edit_witness(&mut signed_default, |items| items[0].push(0x01));
    assert_eq!(
        verdict_now(&signed_default),
        fails_with(ScriptError::SchnorrSignature)
    );
    let mut signed_all = key_path_spend(&internal, 0x01, None);
    edit_witness(&mut signed_all, |items| items[0].pop());
    assert_eq!(
        verdict_now(&signed_all),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn inverse_a_leaf_signature_signs_its_own_leaf_only() {
    let signer = keypair(0x24);
    let key = x_only_key(&signer);
    let leaf = single_key_leaf(&key);
    let mut other_leaf = single_key_leaf(&key);
    other_leaf.script.insert(0, 0x61);
    let spend = SignedScriptPath {
        internal: &keypair(0x25),
        leaf: &leaf,
        signers: &[&signer],
        hash_type: SIGHASH_DEFAULT,
        code_separator_position: NO_CODE_SEPARATOR,
        extra_stack: &[],
        annex: None,
    };
    let signed_pair = spend.spend();
    assert_eq!(verdict_now(&signed_pair), Ok(()));
    let signature = signed_pair.spend.inputs[0].witness.to_items()[0].clone();
    let other_output = TaprootOutput::new(&keypair(0x25), Some(&other_leaf));
    let witness = vec![
        signature,
        other_leaf.script.clone(),
        other_output.control_block(&other_leaf),
    ];
    let moved = spend_of(&other_output, &witness);
    assert_eq!(
        verdict_now(&moved),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn derived_every_taproot_error_has_the_name_of_the_vectors() {
    let expected = [
        (ScriptError::SchnorrSignatureSize, "SCHNORR_SIG_SIZE"),
        (
            ScriptError::SchnorrSignatureHashType,
            "SCHNORR_SIG_HASHTYPE",
        ),
        (ScriptError::SchnorrSignature, "SCHNORR_SIG"),
        (
            ScriptError::TaprootWrongControlSize,
            "TAPROOT_WRONG_CONTROL_SIZE",
        ),
        (
            ScriptError::TapscriptValidationWeight,
            "TAPSCRIPT_VALIDATION_WEIGHT",
        ),
        (
            ScriptError::TapscriptCheckMultiSig,
            "TAPSCRIPT_CHECKMULTISIG",
        ),
        (ScriptError::TapscriptMinimalIf, "TAPSCRIPT_MINIMALIF"),
        (
            ScriptError::TapscriptEmptyPublicKey,
            "TAPSCRIPT_EMPTY_PUBKEY",
        ),
        (
            ScriptError::DiscourageUpgradableTaprootVersion,
            "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
        ),
        (ScriptError::DiscourageOpSuccess, "DISCOURAGE_OP_SUCCESS"),
        (
            ScriptError::DiscourageUpgradablePublicKeyType,
            "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
        ),
    ];
    for (error, expected_name) in expected {
        assert_eq!(error.name(), expected_name);
        assert!(ScriptError::ALL.contains(&error), "{error:?}");
    }
}

#[test]
fn derived_verify_script_gives_the_verdict_of_verify_input() {
    let signer = keypair(0x26);
    let leaf = single_key_leaf(&x_only_key(&signer));
    let spend = SignedScriptPath {
        internal: &keypair(0x27),
        leaf: &leaf,
        signers: &[&signer],
        hash_type: 0x83,
        code_separator_position: NO_CODE_SEPARATOR,
        extra_stack: &[],
        annex: Some(&annex_of_size(3)),
    };
    let mut pair = spend.spend();
    for damage in [None, Some(0), Some(1)] {
        if let Some(element) = damage {
            edit_witness(&mut pair, |items| items[element][0] ^= 0x01);
        }
        let verifier = SignatureVerifier::new();
        let digests = TransactionDigests::new(&pair.spend, &pair.spent_outputs).unwrap();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let input = &pair.spend.inputs[0];
        let witness_items = input.witness.to_items();
        let scripts = InputScripts {
            script_sig: &input.script_sig,
            script_pubkey: &pair.spent_outputs[0].script_pubkey,
            witness: &witness_items,
        };
        let through_script = verify_script(&verifier, &scripts, taproot_flags(), &checker);
        let through_input = verdict_now(&pair);
        let expected = through_script.map_err(InputError::Script);
        assert_eq!(through_input, expected, "{damage:?}");
    }
}
