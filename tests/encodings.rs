// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The encoding rules, each under its flag and with its exact error: MINIMALDATA, MINIMALIF,
//! NULLDUMMY, NULLFAIL, `LOW_S`, STRICTENC, DERSIG and `WITNESS_PUBKEYTYPE`.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/signing.rs"]
mod signing;
#[path = "support/spends.rs"]
mod spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::ScriptError;
use script_text::pushed;
use signing::{hybrid_key, secret_key, uncompressed_key, with_high_s, with_padded_r};
use spends::{
    DerSignatures, LowS, MinimalData, MinimalIf, NullDummy, NullFail, P2sh, SIGHASH_ALL,
    StrictEncoding, VALID, Witness, WitnessPublicKeyType, default_key, fails_with, joined,
    p2wsh_output, pushed_with_pushdata1, run, run_p2wpkh, run_pay_to_key, run_text, script,
};

/// The hash type 0x04 has no base meaning: legacy hashing signs every output for it,
/// and STRICTENC refuses it.
const UNDEFINED_HASH_TYPE: u8 = 0x04;

fn unchanged(signature: &[u8]) -> Vec<u8> {
    signature.to_vec()
}

#[test]
fn breaking_a_needlessly_long_push_fails_with_minimaldata() {
    let script_pubkey = joined(&[&pushed_with_pushdata1(&[0x42]), &script("DROP 1")]);
    let result = run(&[], &script_pubkey, &[], &[MinimalData]);
    assert_eq!(result, fails_with(ScriptError::MinimalData));
}

#[test]
fn neutral_a_needlessly_long_push_is_valid_without_minimaldata() {
    let script_pubkey = joined(&[&pushed_with_pushdata1(&[0x42]), &script("DROP 1")]);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn neutral_a_needlessly_long_push_in_an_unexecuted_branch_is_valid_under_minimaldata() {
    let unexecuted = joined(&[
        &script("0 IF"),
        &pushed_with_pushdata1(&[0x42]),
        &script("ENDIF 1"),
    ]);
    assert_eq!(run(&[], &unexecuted, &[], &[MinimalData]), VALID);
}

#[test]
fn breaking_a_push_of_a_small_number_instead_of_its_opcode_fails_with_minimaldata() {
    let result = run_text("0x01 0x07", "7 EQUAL", &[MinimalData]);
    assert_eq!(result, fails_with(ScriptError::MinimalData));
}

#[test]
fn breaking_a_non_minimal_number_fails_with_scriptnum_under_minimaldata() {
    let result = run_text("0x02 0x0100", "1ADD 2 EQUAL", &[MinimalData]);
    assert_eq!(result, fails_with(ScriptError::ScriptNumber));
}

#[test]
fn neutral_a_non_minimal_number_is_read_without_minimaldata() {
    assert_eq!(run_text("0x02 0x0100", "1ADD 2 EQUAL", &[]), VALID);
}

#[test]
fn breaking_a_minimalif_condition_of_two_bytes_fails_in_witness_v0() {
    let witness_script = script("IF 1 ELSE 0 ENDIF");
    let witness = vec![vec![0x01, 0x00], witness_script.clone()];
    let result = run(
        &[],
        &p2wsh_output(&witness_script),
        &witness,
        &[P2sh, Witness, MinimalIf],
    );
    assert_eq!(result, fails_with(ScriptError::MinimalIf));
}

#[test]
fn breaking_a_minimalif_condition_other_than_one_fails_in_witness_v0() {
    let witness_script = script("IF 1 ELSE 0 ENDIF");
    let witness = vec![vec![0x02], witness_script.clone()];
    let result = run(
        &[],
        &p2wsh_output(&witness_script),
        &witness,
        &[P2sh, Witness, MinimalIf],
    );
    assert_eq!(result, fails_with(ScriptError::MinimalIf));
}

#[test]
fn neutral_minimalif_does_not_apply_to_legacy_scripts() {
    assert_eq!(
        run_text("0x02 0x0100", "IF 1 ELSE 0 ENDIF", &[MinimalIf]),
        VALID
    );
}

#[test]
fn passing_minimalif_accepts_one_and_empty_in_witness_v0() {
    let witness_script = script("IF 1 ELSE 1 ENDIF");
    let output = p2wsh_output(&witness_script);
    for condition in [vec![0x01], Vec::new()] {
        let witness = vec![condition, witness_script.clone()];
        assert_eq!(
            run(&[], &output, &witness, &[P2sh, Witness, MinimalIf]),
            VALID
        );
    }
}

#[test]
fn breaking_a_non_empty_multisig_dummy_fails_with_sig_nulldummy() {
    let result = run_text("1 0 0", "CHECKMULTISIG", &[NullDummy]);
    assert_eq!(result, fails_with(ScriptError::SignatureNullDummy));
}

#[test]
fn neutral_any_multisig_dummy_is_valid_without_nulldummy() {
    assert_eq!(run_text("1 0 0", "CHECKMULTISIG", &[]), VALID);
}

#[test]
fn breaking_a_failed_checksig_with_a_non_empty_signature_fails_with_nullfail() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[&pushed(&public_key), &script("CHECKSIG NOT")]);
    let result = run(&script("0x01 0x01"), &script_pubkey, &[], &[NullFail]);
    assert_eq!(result, fails_with(ScriptError::SignatureNullFail));
}

#[test]
fn neutral_a_failed_checksig_with_a_non_empty_signature_is_valid_without_nullfail() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[&pushed(&public_key), &script("CHECKSIG NOT")]);
    assert_eq!(run(&script("0x01 0x01"), &script_pubkey, &[], &[]), VALID);
}

#[test]
fn passing_a_failed_checksig_with_an_empty_signature_satisfies_nullfail() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[&pushed(&public_key), &script("CHECKSIG NOT")]);
    assert_eq!(run(&script("0"), &script_pubkey, &[], &[NullFail]), VALID);
}

#[test]
fn breaking_a_failed_checkmultisig_with_a_non_empty_signature_fails_with_nullfail() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[
        &script("1"),
        &pushed(&public_key),
        &script("1 CHECKMULTISIG NOT"),
    ]);
    let result = run(&script("0 0x01 0x01"), &script_pubkey, &[], &[NullFail]);
    assert_eq!(result, fails_with(ScriptError::SignatureNullFail));
}

#[test]
fn passing_a_valid_low_s_signature_satisfies_low_s() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(&public_key, &secret_key, SIGHASH_ALL, unchanged, &[LowS]);
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_high_s_signature_fails_with_sig_high_s() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(&public_key, &secret_key, SIGHASH_ALL, with_high_s, &[LowS]);
    assert_eq!(result, fails_with(ScriptError::SignatureHighS));
}

#[test]
fn neutral_a_high_s_signature_verifies_without_low_s() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(&public_key, &secret_key, SIGHASH_ALL, with_high_s, &[]);
    assert_eq!(result, VALID);
}

#[test]
fn breaking_an_undefined_hash_type_fails_with_sig_hashtype_under_strictenc() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(
        &public_key,
        &secret_key,
        UNDEFINED_HASH_TYPE,
        unchanged,
        &[StrictEncoding],
    );
    assert_eq!(result, fails_with(ScriptError::SignatureHashType));
}

#[test]
fn neutral_an_undefined_hash_type_verifies_without_strictenc() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(
        &public_key,
        &secret_key,
        UNDEFINED_HASH_TYPE,
        unchanged,
        &[],
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_hybrid_public_key_fails_with_pubkeytype_under_strictenc() {
    let secret_key = secret_key(1);
    let public_key = hybrid_key(&secret_key);
    let result = run_pay_to_key(
        &public_key,
        &secret_key,
        SIGHASH_ALL,
        unchanged,
        &[StrictEncoding],
    );
    assert_eq!(result, fails_with(ScriptError::PublicKeyType));
}

#[test]
fn neutral_a_hybrid_public_key_verifies_without_strictenc() {
    let secret_key = secret_key(1);
    let public_key = hybrid_key(&secret_key);
    let result = run_pay_to_key(&public_key, &secret_key, SIGHASH_ALL, unchanged, &[]);
    assert_eq!(result, VALID);
}

#[test]
fn breaking_a_lax_der_signature_fails_with_sig_der_under_dersig() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(
        &public_key,
        &secret_key,
        SIGHASH_ALL,
        with_padded_r,
        &[DerSignatures],
    );
    assert_eq!(result, fails_with(ScriptError::SignatureDer));
}

#[test]
fn breaking_a_lax_der_signature_fails_with_sig_der_under_strictenc_and_low_s_too() {
    let (secret_key, public_key) = default_key();
    for flag in [StrictEncoding, LowS] {
        let result = run_pay_to_key(
            &public_key,
            &secret_key,
            SIGHASH_ALL,
            with_padded_r,
            &[flag],
        );
        assert_eq!(result, fails_with(ScriptError::SignatureDer), "{flag:?}");
    }
}

#[test]
fn neutral_a_lax_der_signature_verifies_without_dersig() {
    let (secret_key, public_key) = default_key();
    let result = run_pay_to_key(&public_key, &secret_key, SIGHASH_ALL, with_padded_r, &[]);
    assert_eq!(result, VALID);
}

#[test]
fn neutral_an_empty_signature_passes_every_encoding_rule() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[&pushed(&public_key), &script("CHECKSIG NOT")]);
    let every_encoding_flag = [DerSignatures, LowS, StrictEncoding, NullFail];
    assert_eq!(
        run(&script("0"), &script_pubkey, &[], &every_encoding_flag),
        VALID
    );
}

#[test]
fn passing_a_compressed_p2wpkh_key_satisfies_witness_pubkeytype() {
    let (secret_key, public_key) = default_key();
    let result = run_p2wpkh(
        &public_key,
        &secret_key,
        &[P2sh, Witness, WitnessPublicKeyType],
    );
    assert_eq!(result, VALID);
}

#[test]
fn breaking_an_uncompressed_p2wpkh_key_fails_with_witness_pubkeytype() {
    let secret_key = secret_key(1);
    let public_key = uncompressed_key(&secret_key);
    let result = run_p2wpkh(
        &public_key,
        &secret_key,
        &[P2sh, Witness, WitnessPublicKeyType],
    );
    assert_eq!(result, fails_with(ScriptError::WitnessPublicKeyType));
}

#[test]
fn neutral_an_uncompressed_p2wpkh_key_verifies_without_witness_pubkeytype() {
    let secret_key = secret_key(1);
    let public_key = uncompressed_key(&secret_key);
    assert_eq!(
        run_p2wpkh(&public_key, &secret_key, &[P2sh, Witness]),
        VALID
    );
}

#[test]
fn inverse_the_signature_checked_first_decides_the_error_before_the_key() {
    let (_, public_key) = default_key();
    let mut bad_key = public_key.clone();
    bad_key[0] = 0x05;
    let script_pubkey = joined(&[&pushed(&bad_key), &script("CHECKSIG")]);
    let lax_signature = script("0x09 0x300602010102010101");
    let with_strict = run(&lax_signature, &script_pubkey, &[], &[StrictEncoding]);
    assert_eq!(with_strict, fails_with(ScriptError::PublicKeyType));
    let padded = script("0x0a 0x30070202000102010101");
    let with_bad_signature = run(&padded, &script_pubkey, &[], &[StrictEncoding]);
    assert_eq!(with_bad_signature, fails_with(ScriptError::SignatureDer));
}
