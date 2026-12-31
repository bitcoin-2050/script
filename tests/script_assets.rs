// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The 2,244 cases of `script_assets_test.json`. A success passes under every set of rules inside
//! its own, or under every set when it is `final`; a failure fails under every set that holds its
//! own. The file names no error: those of nearly every failing case are written here, by the family
//! its name begins with.

#[path = "support/script_assets.rs"]
mod script_assets;
#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::{Sha256, Transaction};
use bitcoin2050_script::{
    InputError, ScriptError, SignatureVerifier, TransactionDigests, VerificationFlag,
    VerificationFlags,
};
use script_assets::{AssetCase, InputScripts, all_consensus_flag_sets, asset_cases, is_subset};
use script_text::encode_hex;
use transactions::verdict_on;

const ASSET_CASE_COUNT: usize = 2_244;
const FAILURE_COUNT: usize = 1_493;
const FINAL_COUNT: usize = 558;
const CONSENSUS_FLAG_SET_COUNT: usize = 64;
const SCRIPT_ASSETS_SHA256: &str =
    "cd789a58ec45916e1721cdd14e82ca4c93100959f1cef4e229b22e3bf539f095";

/// The error of each family of failing cases, the end a loop added to its name left out. Two
/// errors where the file does not say which of two wrong signatures the case holds.
/// `alwaysvalid/notsuccessx`, whose error depends on the opcode, and `opsuccess/exexecif` are not
/// here: only their verdict is checked.
const EXPECTED_ERRORS: [(&str, &[ScriptError]); 78] = {
    use ScriptError::{
        BadOpcode, CheckSigVerify, CleanStack, EvalFalse, InvalidStackOperation, OpReturn,
        PushSize, SchnorrSignature, SchnorrSignatureHashType, SchnorrSignatureSize, ScriptNumber,
        StackSize, TaprootWrongControlSize, TapscriptCheckMultiSig, TapscriptEmptyPublicKey,
        TapscriptMinimalIf, TapscriptValidationWeight, WitnessProgramMismatch,
        WitnessProgramWitnessEmpty,
    };
    [
        ("sig/key", &[SchnorrSignature]),
        ("sig/bitflip", &[SchnorrSignature]),
        ("output/invalid_x", &[WitnessProgramMismatch]),
        ("sighash/purepk", &[SchnorrSignature]),
        ("sighash/keypath_hashtype", &[SchnorrSignature]),
        ("sighash/scriptpath_hashtype", &[SchnorrSignature]),
        ("sighash/keypath_hashtype_mis", &[SchnorrSignatureHashType]),
        (
            "sighash/scriptpath_hashtype_mis",
            &[SchnorrSignatureHashType],
        ),
        ("sighash/pk_codesep", &[SchnorrSignature]),
        ("sighash/codesep_pk", &[SchnorrSignature]),
        ("sighash/branched_codesep/left", &[SchnorrSignature]),
        ("sighash/branched_codesep/right", &[SchnorrSignature]),
        ("sighash/annex", &[SchnorrSignature]),
        ("sighash/keypath", &[SchnorrSignature]),
        ("sighash/keypath_unk_hashtype", &[SchnorrSignatureHashType]),
        (
            "sighash/scriptpath_unk_hashtype",
            &[SchnorrSignatureHashType],
        ),
        ("sighash/hashtype0to1_keypath", &[SchnorrSignature]),
        ("siglen/empty_keypath", &[SchnorrSignatureSize]),
        ("siglen/empty_csv", &[CheckSigVerify]),
        ("siglen/empty_cs", &[EvalFalse]),
        ("siglen/empty_csa", &[EvalFalse]),
        ("siglen/empty_cs_neg", &[SchnorrSignatureSize]),
        ("siglen/empty_csa_neg", &[SchnorrSignatureSize]),
        (
            "siglen/padzero_keypath",
            &[SchnorrSignatureHashType, SchnorrSignatureSize],
        ),
        (
            "siglen/padzero_cs_neg",
            &[SchnorrSignatureHashType, SchnorrSignatureSize],
        ),
        (
            "siglen/popbyte_keypath",
            &[SchnorrSignatureSize, SchnorrSignature],
        ),
        ("siglen/invalid_csa_neg", &[SchnorrSignature]),
        ("applic/scriptpath", &[OpReturn]),
        ("spendpath/negflag", &[WitnessProgramMismatch]),
        ("spendpath/bitflipmerkle", &[WitnessProgramMismatch]),
        ("spendpath/bitflippubkey", &[WitnessProgramMismatch]),
        ("spendpath/emptywit", &[WitnessProgramWitnessEmpty]),
        ("spendpath/padlongcontrol", &[TaprootWrongControlSize]),
        ("spendpath/trunclongcontrol", &[TaprootWrongControlSize]),
        ("spendpath/padshortcontrol", &[TaprootWrongControlSize]),
        ("spendpath/truncshortcontrol", &[TaprootWrongControlSize]),
        ("tapscript/inputmaxlimit", &[PushSize]),
        (
            "tapscript/disabled_checkmultisig",
            &[TapscriptCheckMultiSig],
        ),
        (
            "tapscript/disabled_checkmultisigverify",
            &[TapscriptCheckMultiSig],
        ),
        ("tapscript/minimalif", &[TapscriptMinimalIf]),
        ("tapscript/minimalnotif", &[TapscriptMinimalIf]),
        ("tapscript/unkpk/checksig", &[TapscriptEmptyPublicKey]),
        ("tapscript/unkpk/checksigadd", &[TapscriptEmptyPublicKey]),
        ("tapscript/oldpk/checksig", &[SchnorrSignature]),
        ("tapscript/oldpk/checksigverify", &[SchnorrSignature]),
        ("tapscript/emptypk/checksig", &[TapscriptEmptyPublicKey]),
        (
            "tapscript/emptypk/checksigverify",
            &[TapscriptEmptyPublicKey],
        ),
        ("tapscript/emptypk/checksigadd", &[TapscriptEmptyPublicKey]),
        ("tapscript/checksigaddresults", &[ScriptNumber]),
        ("tapscript/checksigaddoversize", &[ScriptNumber]),
        ("tapscript/checksigadd3args", &[InvalidStackOperation]),
        ("tapscript/emptysigs/checksig", &[TapscriptEmptyPublicKey]),
        (
            "tapscript/emptysigs/nochecksigverify",
            &[TapscriptEmptyPublicKey],
        ),
        (
            "tapscript/emptysigs/checksigadd",
            &[TapscriptEmptyPublicKey],
        ),
        ("tapscript/1000stack", &[StackSize]),
        ("tapscript/1000inputs", &[StackSize]),
        ("tapscript/pushmaxlimit", &[PushSize]),
        ("tapscript/bigmulti", &[StackSize]),
        ("tapscript/cleanstack", &[CleanStack]),
        ("tapscript/sigopsratio", &[TapscriptValidationWeight]),
        ("unkver/bare", &[CleanStack]),
        ("unkver/return", &[OpReturn]),
        ("unkver/undecodable", &[BadOpcode]),
        ("unkver/bigpush", &[PushSize]),
        ("unkver/1001push", &[StackSize]),
        ("unkver/1001inputs", &[StackSize]),
        ("opsuccess/bare", &[CleanStack]),
        ("opsuccess/unexecif", &[CleanStack]),
        ("opsuccess/return", &[OpReturn]),
        ("opsuccess/undecodable", &[BadOpcode]),
        ("opsuccess/undecodable_bypass", &[BadOpcode]),
        ("opsuccess/bigpush", &[PushSize]),
        ("opsuccess/1001push", &[StackSize]),
        ("opsuccess/1001inputs", &[StackSize]),
        ("legacy/pk-wrongkey", &[EvalFalse]),
        ("legacy/pkh-sighashflip", &[EvalFalse]),
        // One family under two spellings: the file kept the first.
        ("compact/nocsa", &[BadOpcode]),
        ("compat/nocsa", &[BadOpcode]),
    ]
};

/// The errors expected for `family`, `None` when the table has none.
fn expected_errors(family: &str) -> Option<&'static [ScriptError]> {
    for (known_family, errors) in EXPECTED_ERRORS {
        if known_family == family {
            return Some(errors);
        }
    }
    None
}

/// `siglen/empty_cs_neg` and `siglen/empty_csa_neg` fail with random bytes for a signature, nearly
/// always of a wrong size. In two cases the size happens to be right, and the failure comes later:
/// only their verdict is checked.
fn has_a_right_size_by_chance(family: &str, failure: &InputScripts) -> bool {
    const RIGHT_SIZES_BYTES: [usize; 2] = [64, 65];
    let is_random_size_family = matches!(family, "siglen/empty_cs_neg" | "siglen/empty_csa_neg");
    let signature_bytes = failure.witness.first().map_or(0, Vec::len);
    is_random_size_family && RIGHT_SIZES_BYTES.contains(&signature_bytes)
}

/// The family of a case name: the hash type or the ratio a loop appended, removed.
fn family_of(comment: &str) -> &str {
    let has_loop_suffix = comment.contains("hashtype_") || comment.contains("sigopsratio_");
    if !has_loop_suffix {
        return comment;
    }
    comment
        .rsplit_once('_')
        .map_or(comment, |(family, _)| family)
}

fn our_result(
    case: &AssetCase,
    transaction: &Transaction,
    flags: VerificationFlags,
) -> Result<(), InputError> {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(transaction, &case.spent_outputs).unwrap();
    verdict_on(&verifier, &digests, case.input_index, flags)
}

#[test]
fn passing_every_success_passes_under_its_flags_and_every_set_inside_them() {
    let flag_sets = all_consensus_flag_sets();
    let mut checked = 0;
    for case in asset_cases() {
        let Some(success) = &case.success else {
            continue;
        };
        let transaction = case.transaction_with(success);
        for flags in &flag_sets {
            if !case.is_final && !is_subset(*flags, case.flags) {
                continue;
            }
            let result = our_result(&case, &transaction, *flags);
            assert_eq!(result, Ok(()), "{} under {flags:?}", case.comment);
            checked += 1;
        }
    }
    assert!(checked > ASSET_CASE_COUNT * 16, "{checked} verifications");
}

#[test]
fn breaking_every_failure_fails_under_its_flags_and_every_set_holding_them() {
    let flag_sets = all_consensus_flag_sets();
    let mut failures = 0;
    for case in asset_cases() {
        let Some(failure) = &case.failure else {
            continue;
        };
        let transaction = case.transaction_with(failure);
        for flags in &flag_sets {
            if !is_subset(case.flags, *flags) {
                continue;
            }
            let result = our_result(&case, &transaction, *flags);
            assert!(
                matches!(result, Err(InputError::Script(_))),
                "{} under {flags:?}: {result:?}",
                case.comment
            );
        }
        failures += 1;
    }
    assert_eq!(failures, FAILURE_COUNT);
}

#[test]
fn breaking_every_failure_gives_the_error_of_its_family() {
    let mut with_one_error = 0;
    let mut with_two_errors = 0;
    let mut without_error = 0;
    let mut mismatches = Vec::new();
    for case in asset_cases() {
        let Some(failure) = &case.failure else {
            continue;
        };
        let transaction = case.transaction_with(failure);
        let result = our_result(&case, &transaction, case.flags);
        let family = family_of(&case.comment);
        let expected =
            expected_errors(family).filter(|_| !has_a_right_size_by_chance(family, failure));
        let Some(expected) = expected else {
            assert!(
                matches!(result, Err(InputError::Script(_))),
                "{}",
                case.comment
            );
            without_error += 1;
            continue;
        };
        let Err(InputError::Script(error)) = result else {
            panic!("{} passed: {result:?}", case.comment);
        };
        if !expected.contains(&error) {
            let sizes: Vec<usize> = failure.witness.iter().map(Vec::len).take(2).collect();
            mismatches.push(format!(
                "{} {sizes:?}: {error:?}, expected {expected:?}",
                case.comment
            ));
            continue;
        }
        if expected.len() == 1 {
            with_one_error += 1;
        } else {
            with_two_errors += 1;
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
    // Every failing case but those of the two families without an error, 83 and 1, and the two
    // signatures that have a right size by chance.
    assert_eq!(without_error, 86);
    assert_eq!(
        with_one_error + with_two_errors + without_error,
        FAILURE_COUNT
    );
    assert_eq!(with_two_errors, 10);
}

#[test]
fn neutral_without_taproot_every_taproot_case_passes_its_failure_too() {
    let witness_only =
        VerificationFlags::new(&[VerificationFlag::P2sh, VerificationFlag::Witness]).unwrap();
    let mut checked = 0;
    for case in asset_cases() {
        let Some(failure) = &case.failure else {
            continue;
        };
        let spent = &case.spent_outputs[case.input_index].script_pubkey;
        let is_taproot_output = spent.len() == 34 && spent.starts_with(&[0x51, 0x20]);
        if !is_taproot_output {
            continue;
        }
        let transaction = case.transaction_with(failure);
        for flags in [witness_only, VerificationFlags::NONE] {
            let result = our_result(&case, &transaction, flags);
            assert_eq!(result, Ok(()), "{} under {flags:?}", case.comment);
        }
        checked += 1;
    }
    assert!(checked > 1_000, "{checked} taproot failures");
}

#[test]
fn inverse_success_and_failure_of_a_case_differ_only_by_the_input_scripts() {
    for case in asset_cases() {
        let (Some(success), Some(failure)) = (&case.success, &case.failure) else {
            continue;
        };
        let passing = case.transaction_with(success);
        let failing = case.transaction_with(failure);
        assert_eq!(
            our_result(&case, &passing, case.flags),
            Ok(()),
            "{}",
            case.comment
        );
        assert!(
            our_result(&case, &failing, case.flags).is_err(),
            "{}",
            case.comment
        );
        let mut swapped_back = failing.clone();
        swapped_back.inputs[case.input_index] = passing.inputs[case.input_index].clone();
        assert_eq!(swapped_back, passing, "{}", case.comment);
    }
}

#[test]
fn derived_the_file_is_the_one_its_readme_names() {
    let fingerprint = encode_hex(&Sha256::digest(
        script_assets::SCRIPT_ASSETS_JSON.as_bytes(),
    ));
    assert_eq!(fingerprint, SCRIPT_ASSETS_SHA256);
    let cases = asset_cases();
    assert_eq!(cases.len(), ASSET_CASE_COUNT);
    let failures = cases.iter().filter(|case| case.failure.is_some()).count();
    let finals = cases.iter().filter(|case| case.is_final).count();
    assert_eq!((failures, finals), (FAILURE_COUNT, FINAL_COUNT));
    assert_eq!(all_consensus_flag_sets().len(), CONSENSUS_FLAG_SET_COUNT);
}

#[test]
fn derived_only_two_families_of_failures_have_no_error_here() {
    let mut families: Vec<&str> = Vec::new();
    let cases = asset_cases();
    for case in &cases {
        if case.failure.is_none() {
            continue;
        }
        let family = family_of(&case.comment);
        if !families.contains(&family) {
            families.push(family);
        }
    }
    let unnamed: Vec<&&str> = families
        .iter()
        .filter(|family| expected_errors(family).is_none())
        .collect();
    assert_eq!(unnamed, [&"alwaysvalid/notsuccessx", &"opsuccess/exexecif"]);
}
