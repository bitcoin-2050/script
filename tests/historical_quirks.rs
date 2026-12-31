// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The behaviours consensus depends on although nobody would design them today, and the rules of
//! opcodes around them: the extra element of `OP_CHECKMULTISIG` and its order, the `SIGHASH_SINGLE`
//! bug, the removal of a signature from the script it signs, `CONST_SCRIPTCODE`, opcodes that fail
//! even unexecuted, negative zero, upgradable NOPs.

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

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{
    BlockHash, Hash256, OutPoint, TransactionInput, Witness as TransactionWitness,
};
use bitcoin2050_script::{
    Coverage, InputError, InputScripts, NoTransactionChecker, ScriptError, ScriptFlags,
    SignatureVerifier, SpentOutput, Template, TransactionDigests, VerificationFlags,
    verify_common_form, verify_script,
};
use script_text::pushed;
use secp256k1::{Scalar, SecretKey};
use signing::{compressed_key, legacy_digest, secret_key, sign};
use spends::{
    ConstScriptCode, DiscourageUpgradableNops, P2sh, SIGHASH_ALL, SIGHASH_SINGLE, StrictEncoding,
    VALID, Witness, default_key, fails_with, flags, joined, legacy_signature, p2sh_output,
    p2wsh_output, pay_to_key_script, run, run_pair, run_text, script, unsigned_spend,
};
use transactions::{FINAL_SEQUENCE, verdict_on};

/// `uint256::ONE` in internal byte order: what an input signs with `SIGHASH_SINGLE` when
/// no output sits at its position.
const ONE_DIGEST: [u8; 32] = {
    let mut digest = [0; 32];
    digest[0] = 1;
    digest
};

/// `<sig> 1 <key> 1 CHECKMULTISIG`'s pieces, signed over the output script.
fn one_of_one_multisig() -> (Vec<u8>, transactions::CreditAndSpend, Vec<u8>) {
    let (secret_key, public_key) = default_key();
    let script_pubkey = joined(&[
        &script("1"),
        &pushed(&public_key),
        &script("1 CHECKMULTISIG"),
    ]);
    let pair = unsigned_spend(&script_pubkey);
    let signature = legacy_signature(&pair, &secret_key, &script_pubkey, SIGHASH_ALL);
    (script_pubkey, pair, signature)
}

#[test]
fn passing_checkmultisig_consumes_one_extra_element() {
    let (_, pair, signature) = one_of_one_multisig();
    let script_sig = joined(&[&script("0"), &pushed(&signature)]);
    assert_eq!(run_pair(pair, script_sig, Vec::new(), &[]), VALID);
}

#[test]
fn breaking_checkmultisig_without_its_extra_element_fails_with_invalid_stack_operation() {
    let (_, pair, signature) = one_of_one_multisig();
    let result = run_pair(pair, pushed(&signature), Vec::new(), &[]);
    assert_eq!(result, fails_with(ScriptError::InvalidStackOperation));
}

/// A 2-of-2 multisig signed by both keys, the signatures in the order given.
fn two_of_two(signatures_in_key_order: bool) -> Result<(), InputError> {
    let first_secret = secret_key(1);
    let second_secret = secret_key(2);
    let script_pubkey = joined(&[
        &script("2"),
        &pushed(&compressed_key(&first_secret)),
        &pushed(&compressed_key(&second_secret)),
        &script("2 CHECKMULTISIG"),
    ]);
    let pair = unsigned_spend(&script_pubkey);
    let first = legacy_signature(&pair, &first_secret, &script_pubkey, SIGHASH_ALL);
    let second = legacy_signature(&pair, &second_secret, &script_pubkey, SIGHASH_ALL);
    let (lower, upper) = if signatures_in_key_order {
        (first, second)
    } else {
        (second, first)
    };
    let script_sig = joined(&[&script("0"), &pushed(&lower), &pushed(&upper)]);
    run_pair(pair, script_sig, Vec::new(), &[])
}

#[test]
fn inverse_checkmultisig_needs_signatures_in_the_order_of_their_keys() {
    assert_eq!(two_of_two(true), VALID);
    assert_eq!(two_of_two(false), fails_with(ScriptError::EvalFalse));
}

/// `1 <first> <second> 2 CHECKMULTISIG`: the second key, nearer the top, is tried first.
fn one_of_two(first_key: &[u8], second_key: &[u8]) -> Vec<u8> {
    joined(&[
        &script("1"),
        &pushed(first_key),
        &pushed(second_key),
        &script("2 CHECKMULTISIG"),
    ])
}

#[test]
fn neutral_a_badly_encoded_key_never_reached_by_checkmultisig_is_not_checked() {
    let (secret_key, public_key) = default_key();
    let bad_key = vec![0x05; 33];
    let bad_key_last = one_of_two(&bad_key, &public_key);
    let pair = unsigned_spend(&bad_key_last);
    let signature = legacy_signature(&pair, &secret_key, &bad_key_last, SIGHASH_ALL);
    let script_sig = joined(&[&script("0"), &pushed(&signature)]);
    let unchecked = run_pair(pair, script_sig, Vec::new(), &[StrictEncoding]);
    assert_eq!(unchecked, VALID);
}

#[test]
fn breaking_a_badly_encoded_key_tried_first_fails_with_pubkeytype() {
    let (secret_key, public_key) = default_key();
    let bad_key_first = one_of_two(&public_key, &[0x05; 33]);
    let pair = unsigned_spend(&bad_key_first);
    let signature = legacy_signature(&pair, &secret_key, &bad_key_first, SIGHASH_ALL);
    let script_sig = joined(&[&script("0"), &pushed(&signature)]);
    let checked = run_pair(pair, script_sig, Vec::new(), &[StrictEncoding]);
    assert_eq!(checked, fails_with(ScriptError::PublicKeyType));
}

#[test]
fn breaking_more_than_20_keys_fails_with_pubkey_count() {
    let result = run_text("0 0", "21 CHECKMULTISIG", &[]);
    assert_eq!(result, fails_with(ScriptError::PublicKeyCount));
}

#[test]
fn breaking_more_signatures_than_keys_fails_with_sig_count() {
    let result = run_text(
        "0 0 0",
        "2 0x21 0x020202020202020202020202020202020202020202020202020202020202020202 1 CHECKMULTISIG",
        &[],
    );
    assert_eq!(result, fails_with(ScriptError::SignatureCount));
}

/// A spend of two P2PK inputs to one output: the second input has no output at its
/// position.
fn two_inputs_one_output(script_pubkey: &[u8]) -> transactions::CreditAndSpend {
    let mut pair = unsigned_spend(script_pubkey);
    let first_input = pair.spend.inputs[0].clone();
    pair.spend.inputs.push(TransactionInput {
        previous_output: OutPoint {
            txid: first_input.previous_output.txid,
            output_index: 1,
        },
        script_sig: Vec::new(),
        sequence: FINAL_SEQUENCE,
        witness: TransactionWitness::default(),
    });
    pair.spent_outputs.push(SpentOutput {
        amount_sats: 0,
        script_pubkey: script_pubkey.to_vec(),
    });
    pair
}

fn verify_second_input(
    pair: &transactions::CreditAndSpend,
    signature: &[u8],
) -> Result<(), InputError> {
    let mut spend = pair.clone();
    spend.spend.inputs[1].script_sig = pushed(signature);
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&spend.spend, &spend.spent_outputs).unwrap();
    verdict_on(&verifier, &digests, 1, VerificationFlags::NONE)
}

#[test]
fn passing_single_without_a_matching_output_signs_the_number_one() {
    let (secret_key, public_key) = default_key();
    let pair = two_inputs_one_output(&pay_to_key_script(&public_key));
    let signature = sign(&secret_key, ONE_DIGEST, SIGHASH_SINGLE);
    assert_eq!(verify_second_input(&pair, &signature), VALID);
}

#[test]
fn neutral_a_signature_of_the_number_one_stays_valid_whatever_the_outputs_become() {
    let (secret_key, public_key) = default_key();
    let mut pair = two_inputs_one_output(&pay_to_key_script(&public_key));
    let signature = sign(&secret_key, ONE_DIGEST, SIGHASH_SINGLE);
    pair.spend.outputs[0].value.0 = 1;
    pair.spend.outputs[0].script_pubkey = script("RETURN").into();
    assert_eq!(verify_second_input(&pair, &signature), VALID);
}

#[test]
fn inverse_single_with_a_matching_output_does_not_sign_one() {
    let (secret_key, public_key) = default_key();
    let script_pubkey = pay_to_key_script(&public_key);
    let pair = unsigned_spend(&script_pubkey);
    let signature = sign(&secret_key, ONE_DIGEST, SIGHASH_SINGLE);
    let result = run_pair(pair, pushed(&signature), Vec::new(), &[]);
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

/// `<sig> DROP <key> CHECKSIG`, signed over the script without `<sig>`: a legacy signature is
/// taken out of the script before it is hashed.
fn signature_inside_its_own_script(
    delete_before_signing: bool,
) -> (Vec<u8>, transactions::CreditAndSpend, Vec<u8>) {
    let (secret_key, public_key) = default_key();
    let after_signature = joined(&[&script("DROP"), &pushed(&public_key), &script("CHECKSIG")]);
    // The output script is not known before the signature, which it contains: the pair
    // is built on a stand-in and its output replaced once signed (the legacy hash reads
    // neither the output script nor the txid of the stand-in's credit).
    let mut pair = unsigned_spend(&after_signature);
    let digest = legacy_digest(
        &pair.spend,
        &pair.spent_outputs,
        0,
        &after_signature,
        SIGHASH_ALL,
    );
    let mut signature = sign(&secret_key, digest, SIGHASH_ALL);
    if !delete_before_signing {
        let whole_script = joined(&[&pushed(&signature), &after_signature]);
        let whole_script_digest = legacy_digest(
            &pair.spend,
            &pair.spent_outputs,
            0,
            &whole_script,
            SIGHASH_ALL,
        );
        signature = sign(&secret_key, whole_script_digest, SIGHASH_ALL);
    }
    let script_pubkey = joined(&[&pushed(&signature), &after_signature]);
    pair.spent_outputs[0]
        .script_pubkey
        .clone_from(&script_pubkey);
    (script_pubkey, pair, signature)
}

#[test]
fn passing_a_signature_inside_its_own_script_code_is_deleted_before_hashing() {
    let (_, pair, signature) = signature_inside_its_own_script(true);
    assert_eq!(run_pair(pair, pushed(&signature), Vec::new(), &[]), VALID);
}

#[test]
fn inverse_a_signature_over_the_undeleted_script_code_fails() {
    let (_, pair, signature) = signature_inside_its_own_script(false);
    let result = run_pair(pair, pushed(&signature), Vec::new(), &[]);
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

/// The x coordinate of half the generator of the curve: the number R of a signature whose nonce is one half, in 21 bytes
/// where others have 32. It leaves room for a whole signature in the 65 bytes of a key.
const SHORT_R: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x78, 0xce, 0x56, 0x3f,
    0x89, 0xa0, 0xed, 0x94, 0x14, 0xf5, 0xaa, 0x28, 0xad, 0x0d, 0x96, 0xd6, 0x79, 0x5f, 0x9c, 0x63,
];
const SHORT_R_LEADING_ZEROS: usize = 11;
/// An uncompressed key, and the push of one.
const UNCOMPRESSED_KEY_BYTES: usize = 65;

/// A signature of `digest` as long as an uncompressed key, needless zeros in front of its S: no rule refuses them before
/// BIP66.
fn signature_as_long_as_a_key(secret_key: &SecretKey, digest: [u8; 32]) -> Vec<u8> {
    const BYTES_AROUND_R_AND_S: usize = 7;
    let scalar = |bytes: [u8; 32]| Scalar::from_be_bytes(bytes).unwrap();
    let mut two = [0; 32];
    two[31] = 2;
    // S is (digest + R * key) / nonce, and the nonce is one half.
    let s_number = secret_key
        .mul_tweak(&scalar(SHORT_R))
        .and_then(|product| product.add_tweak(&scalar(digest)))
        .and_then(|sum| sum.mul_tweak(&scalar(two)))
        .unwrap()
        .secret_bytes();
    let r_number = &SHORT_R[SHORT_R_LEADING_ZEROS..];
    let s_size = UNCOMPRESSED_KEY_BYTES - BYTES_AROUND_R_AND_S - r_number.len();
    let mut signature = vec![0x30, u8::try_from(UNCOMPRESSED_KEY_BYTES - 3).unwrap()];
    signature.extend([0x02, u8::try_from(r_number.len()).unwrap()]);
    signature.extend(r_number);
    signature.extend([0x02, u8::try_from(s_size).unwrap()]);
    signature.extend(vec![0x00; s_size - s_number.len()]);
    signature.extend(s_number);
    signature.push(SIGHASH_ALL);
    signature
}

/// Two of three, the third key being the second signature itself, and the scriptSig that spends it with `unsigned`. Each
/// signature signs the script without that key, since each is taken out of what every one of them signs.
fn multisig_with_a_signature_among_its_keys(
    unsigned: &transactions::CreditAndSpend,
) -> (Vec<u8>, Vec<u8>) {
    let (first_secret, second_secret) = (secret_key(3), secret_key(4));
    let two_keys = joined(&[
        &script("2"),
        &pushed(&compressed_key(&first_secret)),
        &pushed(&compressed_key(&second_secret)),
    ]);
    let end = script("3 CHECKMULTISIG");
    let signed_script = joined(&[&two_keys, &end]);
    let digest = legacy_digest(
        &unsigned.spend,
        &unsigned.spent_outputs,
        0,
        &signed_script,
        SIGHASH_ALL,
    );
    let first = sign(&first_secret, digest, SIGHASH_ALL);
    let second = signature_as_long_as_a_key(&second_secret, digest);
    assert_eq!(second.len(), UNCOMPRESSED_KEY_BYTES);
    let multisig = joined(&[&two_keys, &pushed(&second), &end]);
    let script_sig = joined(&[&script("0"), &pushed(&first), &pushed(&second)]);
    (multisig, script_sig)
}

/// The first signature is taken out of the signed script, and so is the second, found among the keys: bare and in P2SH,
/// directly and by the scripts. From BIP66 on, its needless zeros refuse it.
#[test]
fn passing_a_signature_written_among_the_keys_is_deleted_for_every_signature() {
    const HEIGHT_BEFORE_BIP66: u32 = 300_000;
    let any_block = BlockHash::from_hash(Hash256::from_bytes([0x42; 32]));
    let before_bip66 = ScriptFlags::for_block(
        Network::Mainnet,
        BlockHeight::new(HEIGHT_BEFORE_BIP66),
        &any_block,
    );
    // A legacy signature covers neither the script of the coin nor the scriptSig: the same transaction spends both outputs.
    let unsigned = unsigned_spend(&[]);
    let (multisig, bare_script_sig) = multisig_with_a_signature_among_its_keys(&unsigned);
    let p2sh_script_sig = joined(&[&bare_script_sig, &pushed(&multisig)]);
    let verifier = SignatureVerifier::new();
    for (output, script_sig) in [
        (multisig.clone(), bare_script_sig),
        (p2sh_output(&multisig), p2sh_script_sig),
    ] {
        let mut pair = unsigned.clone();
        pair.spent_outputs[0].script_pubkey = output;
        pair.spend.inputs[0].script_sig = script_sig;
        let digests = TransactionDigests::new(&pair.spend, &pair.spent_outputs).unwrap();

        let direct = verify_common_form(&verifier, &digests, 0, before_bip66).unwrap();
        let by_its_scripts = pair.verify(VerificationFlags::from(before_bip66));
        let since_bip66 = pair.verify(VerificationFlags::from(ScriptFlags::POST_TAPROOT));

        assert_eq!(direct.coverage, Coverage::Verified(Template::EcdsaMultisig));
        assert_eq!(by_its_scripts, VALID);
        assert_eq!(since_bip66, fails_with(ScriptError::SignatureDer));
    }
}

#[test]
fn breaking_a_signature_found_in_the_script_code_fails_with_sig_findanddelete() {
    let (_, pair, signature) = signature_inside_its_own_script(true);
    let result = run_pair(pair, pushed(&signature), Vec::new(), &[ConstScriptCode]);
    assert_eq!(result, fails_with(ScriptError::SignatureFindAndDelete));
}

#[test]
fn breaking_an_empty_signature_finds_op_0_in_the_script_code_under_const_scriptcode() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[
        &script("0 DROP 0"),
        &pushed(&public_key),
        &script("CHECKSIG NOT"),
    ]);
    let result = run(&[], &script_pubkey, &[], &[ConstScriptCode]);
    assert_eq!(result, fails_with(ScriptError::SignatureFindAndDelete));
}

#[test]
fn neutral_an_empty_signature_with_op_0_in_the_script_code_is_valid_without_the_flag() {
    let (_, public_key) = default_key();
    let script_pubkey = joined(&[
        &script("0 DROP 0"),
        &pushed(&public_key),
        &script("CHECKSIG NOT"),
    ]);
    assert_eq!(run(&[], &script_pubkey, &[], &[]), VALID);
}

#[test]
fn breaking_a_code_separator_in_a_legacy_script_fails_with_op_codeseparator() {
    let result = run_text("", "CODESEPARATOR 1", &[ConstScriptCode]);
    assert_eq!(result, fails_with(ScriptError::OpCodeSeparator));
}

#[test]
fn breaking_a_code_separator_fails_even_in_an_unexecuted_branch() {
    let result = run_text("", "0 IF CODESEPARATOR ENDIF 1", &[ConstScriptCode]);
    assert_eq!(result, fails_with(ScriptError::OpCodeSeparator));
}

#[test]
fn neutral_a_code_separator_in_witness_v0_is_allowed_under_const_scriptcode() {
    let witness_script = script("CODESEPARATOR 1");
    let output = p2wsh_output(&witness_script);
    let result = run(
        &[],
        &output,
        &[witness_script],
        &[P2sh, Witness, ConstScriptCode],
    );
    assert_eq!(result, VALID);
}

#[test]
fn derived_the_script_code_starts_after_the_last_executed_code_separator() {
    let (secret_key, public_key) = default_key();
    let signed_part = joined(&[&pushed(&public_key), &script("CHECKSIG")]);
    let script_pubkey = joined(&[&script("1 DROP CODESEPARATOR"), &signed_part]);
    let pair = unsigned_spend(&script_pubkey);
    let signature = legacy_signature(&pair, &secret_key, &signed_part, SIGHASH_ALL);
    assert_eq!(
        run_pair(pair.clone(), pushed(&signature), Vec::new(), &[]),
        VALID
    );
    let whole_signature = legacy_signature(&pair, &secret_key, &script_pubkey, SIGHASH_ALL);
    let result = run_pair(pair, pushed(&whole_signature), Vec::new(), &[]);
    assert_eq!(result, fails_with(ScriptError::EvalFalse));
}

#[test]
fn breaking_op_verif_fails_even_in_an_unexecuted_branch() {
    for opcode in ["VERIF", "VERNOTIF"] {
        let script_pubkey = format!("0 IF {opcode} ENDIF 1");
        let result = run_text("", &script_pubkey, &[]);
        assert_eq!(result, fails_with(ScriptError::BadOpcode), "{opcode}");
    }
}

#[test]
fn neutral_reserved_opcodes_are_harmless_in_an_unexecuted_branch() {
    for opcode in ["RESERVED", "VER", "RESERVED1", "RESERVED2", "0xba", "0xff"] {
        let script_pubkey = format!("0 IF {opcode} ENDIF 1");
        assert_eq!(run_text("", &script_pubkey, &[]), VALID, "{opcode}");
    }
}

#[test]
fn breaking_reserved_opcodes_fail_with_bad_opcode_when_executed() {
    for opcode in [
        "RESERVED",
        "VER",
        "RESERVED1",
        "RESERVED2",
        "CHECKSIGADD",
        "0xbb",
        "0xff",
    ] {
        let script_pubkey = format!("1 {opcode}");
        let result = run_text("", &script_pubkey, &[]);
        assert_eq!(result, fails_with(ScriptError::BadOpcode), "{opcode}");
    }
}

#[test]
fn breaking_a_disabled_opcode_fails_even_in_an_unexecuted_branch() {
    let disabled = [
        "CAT", "SUBSTR", "LEFT", "RIGHT", "INVERT", "AND", "OR", "XOR", "2MUL", "2DIV", "MUL",
        "DIV", "MOD", "LSHIFT", "RSHIFT",
    ];
    for opcode in disabled {
        let script_pubkey = format!("0 IF {opcode} ENDIF 1");
        let result = run_text("", &script_pubkey, &[]);
        assert_eq!(result, fails_with(ScriptError::DisabledOpcode), "{opcode}");
    }
}

#[test]
fn passing_negative_zero_is_false() {
    assert_eq!(run_text("0x01 0x80", "IF 0 ELSE 1 ENDIF", &[]), VALID);
    assert_eq!(run_text("0x02 0x0080", "IF 0 ELSE 1 ENDIF", &[]), VALID);
}

#[test]
fn neutral_upgradable_nops_do_nothing_unless_discouraged() {
    for opcode in [
        "NOP1", "NOP4", "NOP5", "NOP6", "NOP7", "NOP8", "NOP9", "NOP10",
    ] {
        let script_pubkey = format!("1 {opcode}");
        assert_eq!(run_text("", &script_pubkey, &[]), VALID, "{opcode}");
        let discouraged = run_text("", &script_pubkey, &[DiscourageUpgradableNops]);
        assert_eq!(
            discouraged,
            fails_with(ScriptError::DiscourageUpgradableNops),
            "{opcode}"
        );
    }
}

#[test]
fn breaking_unbalanced_conditionals_fail_with_unbalanced_conditional() {
    for script_pubkey in ["1 IF 1", "1 ENDIF", "1 ELSE 1"] {
        let result = run_text("", script_pubkey, &[]);
        assert_eq!(
            result,
            fails_with(ScriptError::UnbalancedConditional),
            "{script_pubkey}"
        );
    }
}

#[test]
fn breaking_op_return_fails_with_op_return_only_when_executed() {
    assert_eq!(
        run_text("", "1 RETURN", &[]),
        fails_with(ScriptError::OpReturn)
    );
    assert_eq!(run_text("", "0 IF RETURN ENDIF 1", &[]), VALID);
}

#[test]
fn breaking_a_push_cut_by_the_end_of_the_script_fails_with_bad_opcode() {
    for truncated in ["1 0x02 0x01", "1 0x4c", "1 0x4d 0x01", "1 0x4e 0x010000"] {
        let result = run_text("", truncated, &[]);
        assert_eq!(result, fails_with(ScriptError::BadOpcode), "{truncated}");
    }
}

#[test]
fn passing_an_arithmetic_result_beyond_four_bytes_can_be_pushed_but_not_reused() {
    assert_eq!(run_text("", "0x04 0xffffff7f DUP ADD DROP 1", &[]), VALID);
    let reused = run_text("", "0x04 0xffffff7f DUP ADD 1ADD", &[]);
    assert_eq!(reused, fails_with(ScriptError::ScriptNumber));
}

#[test]
fn breaking_a_failed_verify_names_its_opcode() {
    assert_eq!(
        run_text("", "0 VERIFY 1", &[]),
        fails_with(ScriptError::Verify)
    );
    assert_eq!(
        run_text("", "1 2 EQUALVERIFY 1", &[]),
        fails_with(ScriptError::EqualVerify)
    );
    assert_eq!(
        run_text("", "1 2 NUMEQUALVERIFY 1", &[]),
        fails_with(ScriptError::NumEqualVerify)
    );
    let checksig_verify = run_text("0", "0 CHECKSIGVERIFY 1", &[]);
    assert_eq!(checksig_verify, fails_with(ScriptError::CheckSigVerify));
    let multisig_verify = run_text("0 0x01 0x01", "1 0 1 CHECKMULTISIGVERIFY 1", &[]);
    assert_eq!(
        multisig_verify,
        fails_with(ScriptError::CheckMultiSigVerify)
    );
}

#[test]
fn breaking_the_alternate_stack_empty_fails_with_invalid_altstack_operation() {
    let result = run_text("", "FROMALTSTACK 1", &[]);
    assert_eq!(result, fails_with(ScriptError::InvalidAltStackOperation));
}

#[test]
fn derived_the_script_sig_and_the_output_script_run_on_one_stack_not_one_script() {
    // CVE-2010-5141: a scriptSig ending in an open IF does not capture the output script.
    let result = run_text("0 IF", "ENDIF 1", &[]);
    assert_eq!(result, fails_with(ScriptError::UnbalancedConditional));
}

#[test]
fn derived_verify_script_alone_judges_without_a_transaction() {
    let scripts = InputScripts {
        script_sig: &[],
        script_pubkey: &script("1 2 ADD 3 EQUAL"),
        witness: &[],
    };
    let verifier = SignatureVerifier::new();
    let verdict = verify_script(&verifier, &scripts, flags(&[]), &NoTransactionChecker);
    assert_eq!(verdict, Ok(()));
}
