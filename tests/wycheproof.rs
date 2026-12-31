// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ECDSA signatures of Project Wycheproof for Bitcoin, spent through a script: each is accepted or refused as its file
//! says, for the reason that its bytes give.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_primitives::Sha256;
use bitcoin2050_script::{
    InputScripts, NoTransactionChecker, ScriptError, ScriptWriter, SignatureChecker,
    SignatureVerifier, SignatureVersion, TaprootSpendData, VerificationFlag, VerificationFlags,
    X_ONLY_PUBLIC_KEY_BYTES, verify_script,
};
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("data/wycheproof/ecdsa_secp256k1_sha256_bitcoin_test.json");
const VALID_COUNT: usize = 162;
const INVALID_COUNT: usize = 301;
/// Why each invalid signature is refused, and how many are for each reason.
const INVALID_COUNT_BY_REFUSAL: [(ScriptError, usize); 4] = [
    (ScriptError::SignatureDer, 222),
    (ScriptError::EvalFalse, 71),
    (ScriptError::SignatureHighS, 5),
    (ScriptError::PushSize, 3),
];
/// What spends when no rule bears on the encoding: the valid ones, and those that only their encoding makes invalid.
const ACCEPTED_WITHOUT_RULES_COUNT: usize = 198;
const ENCODING_RULES: [VerificationFlag; 2] =
    [VerificationFlag::DerSignatures, VerificationFlag::LowS];
/// The longest item that a script pushes, in bytes.
const LONGEST_PUSH: usize = 520;
const SIGHASH_ALL: u8 = 1;
const LONGEST_DIRECT_PUSH: u8 = 75;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;

struct Case {
    shown: String,
    public_key: Vec<u8>,
    message_hash: [u8; 32],
    der_signature: Vec<u8>,
    is_valid: bool,
}

/// Every signature is judged over this hash, whatever the script: Wycheproof signs messages, not transactions.
struct FixedHashChecker {
    verifier: SignatureVerifier,
    message_hash: [u8; 32],
}

impl SignatureChecker for FixedHashChecker {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _script_code: &[u8],
        _version: SignatureVersion,
    ) -> bool {
        let Some((_hash_type, der_signature)) = signature.split_last() else {
            return false;
        };
        self.verifier
            .verify_ecdsa(&self.message_hash, der_signature, public_key)
            .is_ok()
    }

    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool {
        NoTransactionChecker.is_lock_time_satisfied(required_lock_time)
    }

    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool {
        NoTransactionChecker.is_sequence_satisfied(required_sequence)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        NoTransactionChecker.check_schnorr_signature(signature, public_key, spend)
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in value.as_str().unwrap().as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}

fn cases() -> Vec<Case> {
    let document: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    let mut cases = Vec::new();
    for group in document["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            cases.push(Case {
                shown: format!("{}: {}", test["tcId"], test["comment"]),
                public_key: bytes(&group["publicKey"]["uncompressed"]),
                message_hash: Sha256::digest(&bytes(&test["msg"])),
                der_signature: bytes(&test["sig"]),
                is_valid: test["result"] == "valid",
            });
        }
    }
    let valid_count = cases.iter().filter(|case| case.is_valid).count();
    assert_eq!(valid_count, VALID_COUNT);
    assert_eq!(cases.len() - valid_count, INVALID_COUNT);
    cases
}

/// The push of `item`, longer than a script may push when it is so: the refusal is the interpreter's.
fn pushed(item: &[u8]) -> Vec<u8> {
    let mut script = match u8::try_from(item.len()) {
        Ok(length @ ..=LONGEST_DIRECT_PUSH) => vec![length],
        Ok(length) => vec![OP_PUSHDATA1, length],
        Err(_) => {
            let [low, high] = u16::try_from(item.len()).unwrap().to_le_bytes();
            vec![OP_PUSHDATA2, low, high]
        }
    };
    script.extend_from_slice(item);
    script
}

/// The verdict on `<signature>` spending `<public key> OP_CHECKSIG`.
fn spend(case: &Case, flags: &[VerificationFlag]) -> Result<(), ScriptError> {
    let mut signature = case.der_signature.clone();
    signature.push(SIGHASH_ALL);
    let script_sig = pushed(&signature);
    let mut script_pubkey = ScriptWriter::new();
    script_pubkey.push(&case.public_key).unwrap();
    script_pubkey.operation("OP_CHECKSIG").unwrap();
    let script_pubkey = script_pubkey.into_script();
    let scripts = InputScripts {
        script_sig: &script_sig,
        script_pubkey: &script_pubkey,
        witness: &[],
    };
    let checker = FixedHashChecker {
        verifier: SignatureVerifier::new(),
        message_hash: case.message_hash,
    };
    let flags = VerificationFlags::new(flags).unwrap();
    verify_script(&checker.verifier, &scripts, flags, &checker)
}

#[test]
fn passing_every_valid_signature_spends_under_every_rule_of_encoding() {
    let mut played = 0;
    for case in cases().iter().filter(|case| case.is_valid) {
        for flags in [
            &[][..],
            &[VerificationFlag::DerSignatures],
            &[VerificationFlag::DerSignatures, VerificationFlag::LowS],
        ] {
            assert_eq!(spend(case, flags), Ok(()), "{} {flags:?}", case.shown);
        }
        played += 1;
    }
    assert_eq!(played, VALID_COUNT);
}

#[test]
fn breaking_every_invalid_signature_is_refused_for_what_its_bytes_are() {
    let mut counts = [0; INVALID_COUNT_BY_REFUSAL.len()];
    for case in cases().iter().filter(|case| !case.is_valid) {
        let refusal = spend(case, &ENCODING_RULES).expect_err(&case.shown);
        let place = INVALID_COUNT_BY_REFUSAL
            .iter()
            .position(|(expected, _)| *expected == refusal);
        counts[place.expect(&case.shown)] += 1;
    }
    assert_eq!(counts, INVALID_COUNT_BY_REFUSAL.map(|(_, count)| count));
}

/// Before the rule of DER, a signature written another way spent: which ones, an older version of the library of the network says.
#[test]
fn neutral_without_the_rules_of_encoding_the_older_library_accepts_the_same_signatures() {
    let mut accepted = 0;
    for case in cases() {
        if case.der_signature.len() >= LONGEST_PUSH {
            assert_eq!(spend(&case, &[]), Err(ScriptError::PushSize));
            continue;
        }
        let is_accepted = spend(&case, &[]).is_ok();
        assert_eq!(
            is_accepted,
            is_accepted_by_the_older_library(&case),
            "{}",
            case.shown
        );
        accepted += usize::from(is_accepted);
    }
    assert_eq!(accepted, ACCEPTED_WITHOUT_RULES_COUNT);
}

fn is_accepted_by_the_older_library(case: &Case) -> bool {
    let Ok(mut signature) = secp256k1::ecdsa::Signature::from_der_lax(&case.der_signature) else {
        return false;
    };
    signature.normalize_s();
    let public_key = secp256k1::PublicKey::from_slice(&case.public_key).unwrap();
    let message = secp256k1::Message::from_digest(case.message_hash);
    secp256k1::Secp256k1::verification_only()
        .verify_ecdsa(&message, &signature, &public_key)
        .is_ok()
}

#[test]
fn inverse_the_malleated_signature_spends_when_no_rule_asks_for_the_lower_half() {
    let cases = cases();
    let mut malleated = cases
        .iter()
        .filter(|case| case.shown.contains("Signature malleability"));
    let case = malleated.next().unwrap();
    assert!(malleated.next().is_none());
    assert_eq!(
        spend(case, &ENCODING_RULES),
        Err(ScriptError::SignatureHighS)
    );
    assert_eq!(spend(case, &[VerificationFlag::DerSignatures]), Ok(()));
}

#[test]
fn derived_the_key_in_its_short_form_gives_the_same_verdicts() {
    for mut case in cases() {
        let verdict = spend(&case, &ENCODING_RULES);
        let is_odd = case.public_key[64] % 2 == 1;
        case.public_key.truncate(33);
        case.public_key[0] = if is_odd { 3 } else { 2 };
        assert_eq!(spend(&case, &ENCODING_RULES), verdict, "{}", case.shown);
    }
}
