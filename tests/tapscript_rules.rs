// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tapscript (BIP342), each rule with its exact error: the scan for an `OP_SUCCESSx`, the initial
//! stack, no limit of size or operations, the input of `OP_IF`, `OP_CHECKMULTISIG` refused, empty
//! and unknown keys, empty signatures, `OP_CHECKSIGADD`, the validation budget, and the position of
//! the code separator.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::Witness;
use bitcoin2050_script::{ScriptError, VerificationFlag, VerificationFlags};
use script_text::{parse_script, pushed};
use taproot_spends::{
    Leaf, NO_CODE_SEPARATOR, SIGHASH_DEFAULT, ScriptPathWitness, SignedScriptPath, TaprootOutput,
    fails_with, keypair, schnorr_signature, script_path_witness, serialized_witness_size,
    signature_hash, signed_leaf, spend_of, taproot_flags, taproot_flags_with, verdict, verdict_now,
    x_only_key,
};
use transactions::CreditAndSpend;

/// The `OP_SUCCESSx` of BIP342's list, written here apart from the table of the interpreter.
const OP_SUCCESS_RANGES: [(u8, u8); 8] = [
    (80, 80),
    (98, 98),
    (126, 129),
    (131, 134),
    (137, 138),
    (141, 142),
    (149, 153),
    (187, 254),
];
/// The limits BIP342 keeps: elements on the stack, and bytes in one of them.
const MAX_STACK_ELEMENTS: usize = 1_000;
const MAX_ELEMENT_BYTES: usize = 520;
/// `VALIDATION_WEIGHT_PER_SIGOP_PASSED` and `VALIDATION_WEIGHT_OFFSET` (BIP342).
const WEIGHT_PER_SIGNATURE: usize = 50;
const WEIGHT_OFFSET: usize = 50;
const OP_SUCCESS_80: u8 = 0x50;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_2DUP: u8 = 0x6e;
/// Signature checks of the budget tests: few enough that the padding which makes their
/// budget exact stays one element of at most 520 bytes.
const BUDGET_TEST_CHECKS: usize = 12;

fn is_op_success(opcode: u8) -> bool {
    OP_SUCCESS_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&opcode))
}

/// A spend of the leaf `script` with `stack` below it, under a fresh internal key.
fn leaf_spend(script: &[u8], stack: &[Vec<u8>]) -> CreditAndSpend {
    let leaf = Leaf::tapscript(script);
    let output = TaprootOutput::new(&keypair(0x31), Some(&leaf));
    let parts = ScriptPathWitness {
        stack: stack.to_vec(),
        annex: None,
    };
    spend_of(&output, &script_path_witness(&output, &leaf, &parts))
}

fn run_leaf(script_text: &str, stack: &[Vec<u8>]) -> CreditAndSpend {
    leaf_spend(&parse_script(script_text), stack)
}

/// `<key> OP_CHECKSIG` with the signer's key.
fn key_push(signer: &secp256k1::Keypair) -> Vec<u8> {
    pushed(&x_only_key(signer))
}

/// A leaf whose script is `before <key> opcode after`, signed by `signer` under the code
/// separator position given, with `extra_stack` above the signature.
fn signed_leaf_spend(
    script: &[u8],
    signer: &secp256k1::Keypair,
    code_separator_position: u32,
    extra_stack: &[Vec<u8>],
) -> CreditAndSpend {
    let leaf = Leaf::tapscript(script);
    SignedScriptPath {
        internal: &keypair(0x32),
        leaf: &leaf,
        signers: &[signer],
        hash_type: SIGHASH_DEFAULT,
        code_separator_position,
        extra_stack,
        annex: None,
    }
    .spend()
}

fn concatenated(pieces: &[&[u8]]) -> Vec<u8> {
    pieces.concat()
}

#[test]
fn passing_checksig_with_a_valid_signature_leaves_true() {
    let signer = keypair(0x33);
    let script = concatenated(&[&key_push(&signer), &[OP_CHECKSIG]]);
    let pair = signed_leaf_spend(&script, &signer, NO_CODE_SEPARATOR, &[]);
    assert_eq!(verdict_now(&pair), Ok(()));
}

#[test]
fn passing_checksigadd_counts_the_valid_signatures_of_a_two_of_three() {
    let signers = [keypair(0x34), keypair(0x35), keypair(0x36)];
    let script = concatenated(&[
        &key_push(&signers[0]),
        &[OP_CHECKSIG],
        &key_push(&signers[1]),
        &[OP_CHECKSIGADD],
        &key_push(&signers[2]),
        &[OP_CHECKSIGADD],
        &parse_script("2 NUMEQUAL"),
    ]);
    let leaf = Leaf::tapscript(&script);
    let output = TaprootOutput::new(&keypair(0x37), Some(&leaf));
    let mut pair = spend_of(&output, &[]);
    let digest = signature_hash(
        &pair,
        SIGHASH_DEFAULT,
        None,
        Some(signed_leaf(&leaf, NO_CODE_SEPARATOR)),
    );
    // The first key checked takes the top element: the witness lists them reversed.
    let stack = vec![
        schnorr_signature(&signers[2], digest, SIGHASH_DEFAULT),
        Vec::new(),
        schnorr_signature(&signers[0], digest, SIGHASH_DEFAULT),
    ];
    let parts = ScriptPathWitness { stack, annex: None };
    pair.spend.inputs[0].witness = Witness::from_items(script_path_witness(&output, &leaf, &parts));
    assert_eq!(verdict_now(&pair), Ok(()));
}

/// Two of three, and all three sign: `OP_NUMEQUAL` wants two exactly, `OP_GREATERTHANOREQUAL` two at least.
#[test]
fn breaking_one_signature_too_many_is_refused_by_numequal_alone() {
    let signers = [keypair(0x34), keypair(0x35), keypair(0x36)];
    for (comparison, expected) in [
        ("2 NUMEQUAL", fails_with(ScriptError::EvalFalse)),
        ("2 GREATERTHANOREQUAL", Ok(())),
    ] {
        let script = concatenated(&[
            &key_push(&signers[0]),
            &[OP_CHECKSIG],
            &key_push(&signers[1]),
            &[OP_CHECKSIGADD],
            &key_push(&signers[2]),
            &[OP_CHECKSIGADD],
            &parse_script(comparison),
        ]);
        let pair = SignedScriptPath {
            internal: &keypair(0x37),
            leaf: &Leaf::tapscript(&script),
            // The first key checked takes the top element.
            signers: &[&signers[2], &signers[1], &signers[0]],
            hash_type: SIGHASH_DEFAULT,
            code_separator_position: NO_CODE_SEPARATOR,
            extra_stack: &[],
            annex: None,
        }
        .spend();

        assert_eq!(verdict_now(&pair), expected, "{comparison}");
    }
}

#[test]
fn passing_a_script_beyond_10_000_bytes_and_201_operations_runs() {
    let mut script = Vec::new();
    for _ in 0..5_001 {
        script.extend(parse_script("1 DROP"));
    }
    script.extend(parse_script("1"));
    assert!(script.len() > 10_000);
    assert_eq!(verdict_now(&leaf_spend(&script, &[])), Ok(()));
}

#[test]
fn passing_an_initial_stack_of_1000_elements_is_allowed() {
    let stack = vec![Vec::new(); MAX_STACK_ELEMENTS];
    let mut script = Vec::new();
    for _ in 0..MAX_STACK_ELEMENTS / 2 {
        script.extend(parse_script("2DROP"));
    }
    script.extend(parse_script("1"));
    assert_eq!(verdict_now(&leaf_spend(&script, &stack)), Ok(()));
}

#[test]
fn passing_minimal_if_conditions_are_empty_or_one() {
    for condition in [vec![], vec![0x01]] {
        let pair = run_leaf("IF 1 ELSE 1 ENDIF", std::slice::from_ref(&condition));
        assert_eq!(verdict_now(&pair), Ok(()), "{condition:?}");
    }
}

/// The leaf `<key> (2DUP CHECKSIGVERIFY) × checks 2DROP DROP 1` and its spend, one
/// signature reused `checks` times above a padding element of `padding_bytes`.
fn budget_spend(checks: usize, padding_bytes: usize) -> CreditAndSpend {
    let signer = keypair(0x38);
    let mut script = key_push(&signer);
    for _ in 0..checks {
        script.extend([OP_2DUP, OP_CHECKSIGVERIFY]);
    }
    script.extend(parse_script("2DROP DROP 1"));
    let leaf = Leaf::tapscript(&script);
    let output = TaprootOutput::new(&keypair(0x39), Some(&leaf));
    let mut pair = spend_of(&output, &[]);
    let digest = signature_hash(
        &pair,
        SIGHASH_DEFAULT,
        None,
        Some(signed_leaf(&leaf, NO_CODE_SEPARATOR)),
    );
    let stack = vec![
        vec![0x42; padding_bytes],
        schnorr_signature(&signer, digest, SIGHASH_DEFAULT),
    ];
    let parts = ScriptPathWitness { stack, annex: None };
    pair.spend.inputs[0].witness = Witness::from_items(script_path_witness(&output, &leaf, &parts));
    pair
}

/// The padding that makes the budget of `checks` signatures exactly enough.
fn exact_padding_bytes(checks: usize) -> usize {
    let needed_weight = checks * WEIGHT_PER_SIGNATURE;
    for padding_bytes in 0..needed_weight {
        let pair = budget_spend(checks, padding_bytes);
        let witness = pair.spend.inputs[0].witness.to_items();
        if serialized_witness_size(&witness) + WEIGHT_OFFSET == needed_weight {
            return padding_bytes;
        }
    }
    panic!("no exact padding for {checks} checks");
}

#[test]
fn passing_a_validation_budget_spent_to_its_last_unit_is_enough() {
    let checks = BUDGET_TEST_CHECKS;
    let pair = budget_spend(checks, exact_padding_bytes(checks));
    assert_eq!(verdict_now(&pair), Ok(()));
}

#[test]
fn breaking_one_signature_beyond_the_budget_fails_with_tapscript_validation_weight() {
    let checks = BUDGET_TEST_CHECKS;
    let pair = budget_spend(checks, exact_padding_bytes(checks) - 1);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::TapscriptValidationWeight)
    );
}

#[test]
fn breaking_op_success_fails_under_discourage_op_success() {
    let pair = leaf_spend(&[OP_SUCCESS_80], &[]);
    let flags = taproot_flags_with(&[VerificationFlag::DiscourageOpSuccess]);
    assert_eq!(
        verdict(&pair, flags),
        fails_with(ScriptError::DiscourageOpSuccess)
    );
}

#[test]
fn breaking_an_unreadable_script_before_any_op_success_fails_with_bad_opcode() {
    let cut_push_then_success = [0x4c, 0x05, 0x00, OP_SUCCESS_80];
    let pair = leaf_spend(&cut_push_then_success, &[]);
    assert_eq!(verdict_now(&pair), fails_with(ScriptError::BadOpcode));
}

#[test]
fn breaking_an_initial_stack_of_1001_elements_fails_with_stack_size() {
    let stack = vec![Vec::new(); MAX_STACK_ELEMENTS + 1];
    let pair = run_leaf("1", &stack);
    assert_eq!(verdict_now(&pair), fails_with(ScriptError::StackSize));
}

#[test]
fn breaking_a_521_byte_witness_element_fails_with_push_size() {
    let pair = run_leaf("DROP 1", &[vec![0x01; MAX_ELEMENT_BYTES + 1]]);
    assert_eq!(verdict_now(&pair), fails_with(ScriptError::PushSize));
}

#[test]
fn breaking_a_non_minimal_if_condition_fails_with_tapscript_minimalif() {
    for leaf_text in ["IF 1 ELSE 1 ENDIF", "NOTIF 1 ELSE 1 ENDIF"] {
        for condition in [vec![0x02], vec![0x00], vec![0x01, 0x00], vec![0x00, 0x01]] {
            let pair = run_leaf(leaf_text, std::slice::from_ref(&condition));
            let expected = fails_with(ScriptError::TapscriptMinimalIf);
            assert_eq!(verdict_now(&pair), expected, "{leaf_text} {condition:?}");
        }
    }
}

#[test]
fn breaking_checkmultisig_fails_with_tapscript_checkmultisig() {
    for leaf_text in ["0 0 0 CHECKMULTISIG", "0 0 0 CHECKMULTISIGVERIFY 1"] {
        let pair = run_leaf(leaf_text, &[]);
        let expected = fails_with(ScriptError::TapscriptCheckMultiSig);
        assert_eq!(verdict_now(&pair), expected, "{leaf_text}");
    }
}

#[test]
fn breaking_an_empty_public_key_fails_with_tapscript_empty_pubkey_even_without_signature() {
    for signature in [Vec::new(), vec![0x01; 64]] {
        for leaf_text in ["0 CHECKSIG", "0 CHECKSIGVERIFY 1", "0 0 CHECKSIGADD"] {
            let pair = run_leaf(leaf_text, std::slice::from_ref(&signature));
            let expected = fails_with(ScriptError::TapscriptEmptyPublicKey);
            assert_eq!(
                verdict_now(&pair),
                expected,
                "{leaf_text} {}",
                signature.len()
            );
        }
    }
}

#[test]
fn breaking_an_unknown_key_type_fails_under_discourage_upgradable_pubkeytype() {
    let unknown_key = vec![0x02; 33];
    let script = concatenated(&[&pushed(&unknown_key), &[OP_CHECKSIG]]);
    let flags = taproot_flags_with(&[VerificationFlag::DiscourageUpgradablePublicKeyType]);
    for signature in [Vec::new(), vec![0x01; 64]] {
        let pair = leaf_spend(&script, &[signature]);
        let expected = fails_with(ScriptError::DiscourageUpgradablePublicKeyType);
        assert_eq!(verdict(&pair, flags), expected);
    }
}

#[test]
fn breaking_checksigverify_with_an_empty_signature_fails_with_checksigverify() {
    let signer = keypair(0x3a);
    let script = concatenated(&[&key_push(&signer), &[OP_CHECKSIGVERIFY], &parse_script("1")]);
    let pair = leaf_spend(&script, &[Vec::new()]);
    assert_eq!(verdict_now(&pair), fails_with(ScriptError::CheckSigVerify));
}

#[test]
fn breaking_a_non_empty_invalid_signature_fails_the_script_without_nullfail() {
    let signer = keypair(0x3b);
    let script = concatenated(&[&key_push(&signer), &[OP_CHECKSIG], &parse_script("NOT")]);
    let wrong = leaf_spend(&script, &[vec![0x01; 64]]);
    assert_eq!(
        verdict_now(&wrong),
        fails_with(ScriptError::SchnorrSignature)
    );
    let short = leaf_spend(&script, &[vec![0x01; 63]]);
    assert_eq!(
        verdict_now(&short),
        fails_with(ScriptError::SchnorrSignatureSize)
    );
}

#[test]
fn breaking_checksigadd_on_two_elements_fails_with_invalid_stack_operation() {
    let pair = run_leaf("CHECKSIGADD", &[vec![], vec![]]);
    assert_eq!(
        verdict_now(&pair),
        fails_with(ScriptError::InvalidStackOperation)
    );
}

#[test]
fn breaking_checksigadd_on_a_five_byte_or_non_minimal_number_fails_with_scriptnum() {
    let signer = keypair(0x3c);
    let script = concatenated(&[&key_push(&signer), &[OP_CHECKSIGADD]]);
    let five_bytes = vec![0x01, 0x00, 0x00, 0x00, 0x01];
    let pair = leaf_spend(&script, &[Vec::new(), five_bytes]);
    assert_eq!(verdict_now(&pair), fails_with(ScriptError::ScriptNumber));
    let non_minimal = leaf_spend(&script, &[Vec::new(), vec![0x00]]);
    let flags = taproot_flags_with(&[VerificationFlag::MinimalData]);
    assert_eq!(
        verdict(&non_minimal, flags),
        fails_with(ScriptError::ScriptNumber)
    );
}

#[test]
fn breaking_a_signature_at_another_code_separator_position_fails_with_schnorr_sig() {
    let signer = keypair(0x3d);
    let script = concatenated(&[
        &parse_script("CODESEPARATOR"),
        &key_push(&signer),
        &[OP_CHECKSIG],
    ]);
    let at_separator = signed_leaf_spend(&script, &signer, 0, &[]);
    assert_eq!(verdict_now(&at_separator), Ok(()));
    let without_separator = signed_leaf_spend(&script, &signer, NO_CODE_SEPARATOR, &[]);
    assert_eq!(
        verdict_now(&without_separator),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn breaking_two_elements_or_none_left_fail_with_cleanstack_and_false_with_eval_false() {
    assert_eq!(
        verdict_now(&run_leaf("1 1", &[])),
        fails_with(ScriptError::CleanStack)
    );
    assert_eq!(
        verdict_now(&run_leaf("1 DROP", &[])),
        fails_with(ScriptError::CleanStack)
    );
    assert_eq!(
        verdict_now(&run_leaf("0", &[])),
        fails_with(ScriptError::EvalFalse)
    );
}

#[test]
fn neutral_an_op_success_makes_any_script_valid_wherever_it_sits() {
    let big_push = concatenated(&[&[0x4d, 0x09, 0x02], &[0x00; 521]]);
    let scripts: [Vec<u8>; 5] = [
        vec![OP_SUCCESS_80],
        concatenated(&[&parse_script("RETURN"), &[OP_SUCCESS_80]]),
        concatenated(&[
            &parse_script("0 IF"),
            &[OP_SUCCESS_80],
            &parse_script("ENDIF"),
        ]),
        concatenated(&[&big_push, &[OP_SUCCESS_80]]),
        concatenated(&[&[OP_SUCCESS_80], &[0x4c, 0x05]]),
    ];
    for script in &scripts {
        assert_eq!(
            verdict_now(&leaf_spend(script, &[])),
            Ok(()),
            "{script:02x?}"
        );
    }
    let too_high = vec![Vec::new(); MAX_STACK_ELEMENTS + 1];
    assert_eq!(
        verdict_now(&leaf_spend(&[OP_SUCCESS_80], &too_high)),
        Ok(())
    );
    let too_long = [vec![0x01; MAX_ELEMENT_BYTES + 1]];
    assert_eq!(
        verdict_now(&leaf_spend(&[OP_SUCCESS_80], &too_long)),
        Ok(())
    );
}

#[test]
fn neutral_an_empty_signature_is_false_and_spends_no_budget() {
    let signer = keypair(0x3e);
    let script = concatenated(&[&key_push(&signer), &[OP_CHECKSIG], &parse_script("NOT")]);
    assert_eq!(verdict_now(&leaf_spend(&script, &[Vec::new()])), Ok(()));
    // A budget of 50 plus a small witness cannot pay for 60 signature checks.
    let mut many_checks = Vec::new();
    for _ in 0..60 {
        many_checks.extend(concatenated(&[
            &parse_script("0"),
            &key_push(&signer),
            &[OP_CHECKSIG],
            &parse_script("DROP"),
        ]));
    }
    many_checks.extend(parse_script("1"));
    assert_eq!(verdict_now(&leaf_spend(&many_checks, &[])), Ok(()));
}

#[test]
fn neutral_the_minimalif_policy_flag_changes_nothing_in_tapscript() {
    let flags = taproot_flags_with(&[VerificationFlag::MinimalIf]);
    let valid = run_leaf("IF 1 ELSE 1 ENDIF", &[vec![0x01]]);
    assert_eq!(verdict(&valid, flags), Ok(()));
    let invalid = run_leaf("IF 1 ELSE 1 ENDIF", &[vec![0x02]]);
    assert_eq!(
        verdict(&invalid, flags),
        fails_with(ScriptError::TapscriptMinimalIf)
    );
}

#[test]
fn neutral_an_unknown_key_type_with_a_signature_succeeds_and_without_one_is_false() {
    let unknown_key = vec![0x03; 33];
    let script = concatenated(&[&pushed(&unknown_key), &[OP_CHECKSIG]]);
    assert_eq!(verdict_now(&leaf_spend(&script, &[vec![0x01; 64]])), Ok(()));
    assert_eq!(
        verdict_now(&leaf_spend(&script, &[Vec::new()])),
        fails_with(ScriptError::EvalFalse)
    );
}

#[test]
fn neutral_an_unexecuted_checkmultisig_is_harmless() {
    let pair = run_leaf("0 IF CHECKMULTISIG ENDIF 1", &[]);
    assert_eq!(verdict_now(&pair), Ok(()));
}

#[test]
fn inverse_checksigadd_is_a_bad_opcode_before_tapscript() {
    let executed = parse_script("0 0 0 CHECKSIGADD");
    let executed_spend =
        taproot_spends::spend_of_script(&pay_to_witness_script(&executed), &[executed]);
    assert_eq!(
        verdict_now(&executed_spend),
        fails_with(ScriptError::BadOpcode)
    );
    let unexecuted = parse_script("0 IF CHECKSIGADD ENDIF 1");
    let unexecuted_spend =
        taproot_spends::spend_of_script(&pay_to_witness_script(&unexecuted), &[unexecuted]);
    assert_eq!(verdict_now(&unexecuted_spend), Ok(()));
}

/// The P2WSH output of `witness_script`: `OP_0 <SHA-256 of the script>`.
fn pay_to_witness_script(witness_script: &[u8]) -> Vec<u8> {
    let script_hash = bitcoin2050_primitives::Sha256::digest(witness_script);
    concatenated(&[&[0x00, 0x20], &script_hash])
}

#[test]
fn inverse_the_code_separator_position_follows_the_executed_separator() {
    let signer = keypair(0x3f);
    // Positions: 0 IF, 1 CODESEPARATOR, 2 ELSE, 3 CODESEPARATOR, 4 ENDIF, 5 <key>, 6 CHECKSIG.
    let script = concatenated(&[
        &parse_script("IF CODESEPARATOR ELSE CODESEPARATOR ENDIF"),
        &key_push(&signer),
        &[OP_CHECKSIG],
    ]);
    let left = signed_leaf_spend(&script, &signer, 1, &[vec![0x01]]);
    assert_eq!(verdict_now(&left), Ok(()));
    let right = signed_leaf_spend(&script, &signer, 3, &[Vec::new()]);
    assert_eq!(verdict_now(&right), Ok(()));
    let crossed = signed_leaf_spend(&script, &signer, 1, &[Vec::new()]);
    assert_eq!(
        verdict_now(&crossed),
        fails_with(ScriptError::SchnorrSignature)
    );
}

#[test]
fn inverse_op_verif_fails_even_unexecuted_in_tapscript_as_it_is_no_op_success() {
    for opcode in [0x65_u8, 0x66] {
        let script = concatenated(&[&parse_script("0 IF"), &[opcode], &parse_script("ENDIF 1")]);
        let pair = leaf_spend(&script, &[]);
        assert_eq!(
            verdict_now(&pair),
            fails_with(ScriptError::BadOpcode),
            "{opcode:#x}"
        );
    }
}

#[test]
fn derived_the_op_success_opcodes_are_those_of_bip342() {
    let mut success_count = 0;
    for opcode in 0..=u8::MAX {
        // `OP_RETURN` first: only an `OP_SUCCESSx`, found by the scan, makes it valid.
        let script = [0x6a, opcode];
        let result = verdict_now(&leaf_spend(&script, &[]));
        let is_valid = result == Ok(());
        assert_eq!(is_valid, is_op_success(opcode), "{opcode:#x}: {result:?}");
        success_count += usize::from(is_valid);
    }
    assert_eq!(success_count, 87);
}

#[test]
fn derived_the_budget_counts_the_whole_witness_and_the_annex() {
    let checks = BUDGET_TEST_CHECKS;
    let padding_bytes = exact_padding_bytes(checks);
    let mut with_annex = budget_spend(checks, padding_bytes - 1);
    assert_eq!(
        verdict_now(&with_annex),
        fails_with(ScriptError::TapscriptValidationWeight)
    );
    // The annex counts in the witness size: its length byte and its tag pay for the
    // missing byte, once the signature signs the annex.
    let witness = with_annex.spend.inputs[0].witness.to_items();
    let leaf = Leaf::tapscript(&witness[witness.len() - 2]);
    let annex = vec![taproot_spends::ANNEX_TAG];
    let signed = signed_leaf(&leaf, NO_CODE_SEPARATOR);
    let digest = signature_hash(&with_annex, SIGHASH_DEFAULT, Some(&annex), Some(signed));
    with_annex.spend.inputs[0].witness.edit(|items| {
        items[1] = schnorr_signature(&keypair(0x38), digest, SIGHASH_DEFAULT);
        items.push(annex);
    });
    assert_eq!(verdict_now(&with_annex), Ok(()));
    let witness_bytes = serialized_witness_size(&with_annex.spend.inputs[0].witness.to_items());
    assert_eq!(
        witness_bytes + WEIGHT_OFFSET,
        checks * WEIGHT_PER_SIGNATURE + 1
    );
}

#[test]
fn derived_the_flags_of_a_block_since_taproot_judge_tapscript_alone() {
    let flags: VerificationFlags = taproot_flags();
    for flag in VerificationFlag::ALL {
        assert_eq!(flags.contains(flag), flag.is_consensus(), "{flag:?}");
    }
}
