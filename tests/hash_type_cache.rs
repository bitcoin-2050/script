// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The signature messages kept from one signature to the next, attacked by two signatures of one
//! input with any two hash types: each must sign what it would alone, whichever came first. The
//! input judged is the second of two, once with an output of its own and once without one:
//! `SIGHASH_SINGLE` then signs the number one before segwit.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/signing.rs"]
mod signing;

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use bitcoin2050_script::{
    Coverage, InputError, InputScripts, ScriptError, ScriptFlags, SignatureVerifier, SpentOutput,
    Template, TransactionDigests, TransactionSignatureChecker, VerificationFlags, VerificationWork,
    verify_common_form, verify_input_with_flags, verify_script,
};
use script_text::pushed;

const JUDGED_INPUT: usize = 1;
const AMOUNT_SATS: u64 = 70_000;
const LARGE_OUTPUT_SCRIPT_BYTES: usize = 100_000;
/// The end of a message: its last block or two, then the second SHA-256.
const MOST_COMPRESSIONS_TO_END_A_MESSAGE: u64 = 3;
const OP_0: u8 = 0x00;
const OP_2: u8 = 0x52;
const OP_NOP: u8 = 0x61;
const OP_CHECKMULTISIG: u8 = 0xae;
/// One type of each of the six kinds, and two undefined ones of the first.
const SECOND_TYPES: [u8; 8] = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x00, 0x44];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Legacy,
    WitnessV0,
}

/// How the script is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// It has a common form.
    Direct,
    /// It starts with an `OP_NOP`: nobody writes that, so it is left to the interpreter.
    Interpreted,
}

/// `2 <key> <key> 2 OP_CHECKMULTISIG`.
fn two_keys_script(way: Way) -> Vec<u8> {
    let mut script = match way {
        Way::Direct => Vec::new(),
        Way::Interpreted => vec![OP_NOP],
    };
    script.push(OP_2);
    for key_number in [1, 2] {
        let key = signing::compressed_key(&signing::secret_key(key_number));
        script.extend(pushed(&key));
    }
    script.extend([OP_2, OP_CHECKMULTISIG]);
    script
}

struct TwoSignatures {
    transaction: Transaction,
    spent_outputs: Vec<SpentOutput>,
}

impl TwoSignatures {
    /// The second input spends `script`, signed with `hash_types` in the keys' order; the
    /// transaction has `output_count` outputs.
    fn new(script: &[u8], version: Version, hash_types: [u8; 2], output_count: usize) -> Self {
        let script_pubkey = match version {
            Version::Legacy => script.to_vec(),
            Version::WitnessV0 => [&[OP_0], &pushed(&signing::sha256_of(script))[..]].concat(),
        };
        let mut inputs = Vec::new();
        for output_index in 0..2 {
            inputs.push(TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([8; 32])),
                    output_index,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd - output_index,
                witness: Witness::default(),
            });
        }
        let output = TransactionOutput {
            value: SerializedAmount(1_234),
            script_pubkey: vec![OP_2; 30].into(),
        };
        let mut spend = TwoSignatures {
            transaction: Transaction {
                version: 2,
                inputs,
                outputs: vec![output; output_count],
                lock_time: 17,
            },
            spent_outputs: vec![
                SpentOutput {
                    amount_sats: AMOUNT_SATS,
                    script_pubkey,
                };
                2
            ],
        };
        spend.sign(script, version, hash_types);
        spend
    }

    /// Each signature over a hash made alone, by a function that keeps nothing.
    fn sign(&mut self, script: &[u8], version: Version, hash_types: [u8; 2]) {
        let digest_of = match version {
            Version::Legacy => signing::legacy_digest,
            Version::WitnessV0 => signing::segwit_v0_digest,
        };
        let mut signatures = Vec::new();
        for (key_number, hash_type) in (1..).zip(hash_types) {
            let digest = digest_of(
                &self.transaction,
                &self.spent_outputs,
                JUDGED_INPUT,
                script,
                hash_type,
            );
            signatures.push(signing::sign(
                &signing::secret_key(key_number),
                digest,
                hash_type,
            ));
        }
        let input = &mut self.transaction.inputs[JUDGED_INPUT];
        match version {
            Version::Legacy => {
                input.script_sig.push(OP_0);
                for signature in &signatures {
                    input.script_sig.extend(pushed(signature));
                }
            }
            Version::WitnessV0 => {
                input.witness = Witness::from_items(
                    [vec![Vec::new()], signatures, vec![script.to_vec()]].concat(),
                );
            }
        }
    }

    fn verdict(&self, verifier: &SignatureVerifier) -> Result<(), InputError> {
        let digests = TransactionDigests::new(&self.transaction, &self.spent_outputs).unwrap();
        let flags = VerificationFlags::from(ScriptFlags::POST_TAPROOT);
        verify_input_with_flags(verifier, &digests, JUDGED_INPUT, flags)
    }

    /// The first output made large, then the input signed again.
    fn with_a_large_output(mut self, script: &[u8], hash_types: [u8; 2]) -> Self {
        self.transaction.outputs[0].script_pubkey = vec![OP_2; LARGE_OUTPUT_SCRIPT_BYTES].into();
        self.transaction.inputs[JUDGED_INPUT].script_sig.clear();
        self.sign(script, Version::Legacy, hash_types);
        self
    }
}

/// What the signatures of a valid input cost, verified in one way or the other.
fn work_of(
    way: Way,
    verifier: &SignatureVerifier,
    digests: &TransactionDigests,
) -> VerificationWork {
    let rules = ScriptFlags::POST_TAPROOT;
    match way {
        Way::Direct => {
            let verdict = verify_common_form(verifier, digests, JUDGED_INPUT, rules).unwrap();
            assert_eq!(
                verdict.coverage,
                Coverage::Verified(Template::EcdsaMultisig)
            );
            verdict.work
        }
        Way::Interpreted => {
            let checker =
                TransactionSignatureChecker::new(verifier, digests, JUDGED_INPUT).unwrap();
            let script_pubkey = two_keys_script(way);
            let scripts = InputScripts {
                script_sig: &checker.input().script_sig,
                script_pubkey: &script_pubkey,
                witness: &[],
            };
            verify_script(verifier, &scripts, VerificationFlags::from(rules), &checker).unwrap();
            checker.work()
        }
    }
}

/// Every pair of types compared, with and without an output for the input judged.
fn for_every_pair(version: Version, script: &[u8], mut check: impl FnMut(&str, &TwoSignatures)) {
    for output_count in [1, 2] {
        for first in 0..=u8::MAX {
            for second in SECOND_TYPES {
                for hash_types in [[first, second], [second, first]] {
                    let spend = TwoSignatures::new(script, version, hash_types, output_count);
                    let name =
                        format!("{version:?}, types {hash_types:02x?}, {output_count} outputs");
                    check(&name, &spend);
                }
            }
        }
    }
}

#[test]
fn passing_two_signatures_of_any_two_hash_types_are_both_right() {
    let verifier = SignatureVerifier::new();
    for version in [Version::Legacy, Version::WitnessV0] {
        for_every_pair(
            version,
            &two_keys_script(Way::Interpreted),
            |name, spend| {
                assert_eq!(spend.verdict(&verifier), Ok(()), "{name}");
            },
        );
    }
}

/// Without the `OP_NOP`, the script is one that is verified directly.
#[test]
fn neutral_the_direct_way_finds_them_right_too() {
    let verifier = SignatureVerifier::new();
    for version in [Version::Legacy, Version::WitnessV0] {
        for_every_pair(version, &two_keys_script(Way::Direct), |name, spend| {
            let digests =
                TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
            let rules = ScriptFlags::POST_TAPROOT;
            let verdict = verify_common_form(&verifier, &digests, JUDGED_INPUT, rules).unwrap();
            let expected = Coverage::Verified(Template::EcdsaMultisig);
            assert_eq!(verdict.coverage, expected, "{name}");
        });
    }
}

/// The type of a signature changed to another that signs the same bytes but for its own
/// four: the message kept for the kind must not make it right.
#[test]
fn breaking_a_signature_whose_type_is_changed_is_never_right() {
    let verifier = SignatureVerifier::new();
    let script = two_keys_script(Way::Interpreted);
    for (signed, claimed) in [
        (0x01, 0x00),
        (0x00, 0x41),
        (0x02, 0x22),
        (0x81, 0x80),
        (0x83, 0xa3),
    ] {
        for version in [Version::Legacy, Version::WitnessV0] {
            let mut spend = TwoSignatures::new(&script, version, [0x01, signed], 2);
            let input = &mut spend.transaction.inputs[JUDGED_INPUT];
            match version {
                Version::Legacy => *input.script_sig.last_mut().unwrap() = claimed,
                Version::WitnessV0 => {
                    input
                        .witness
                        .edit(|items| *items[2].last_mut().unwrap() = claimed);
                }
            }

            assert_eq!(
                spend.verdict(&verifier),
                Err(InputError::Script(ScriptError::EvalFalse)),
                "{version:?}, {signed:02x} said {claimed:02x}"
            );
        }
    }
}

/// The two signatures the other way round: the keys come in order, so neither matches.
#[test]
fn inverse_the_signatures_in_the_other_order_are_refused() {
    let verifier = SignatureVerifier::new();
    let script = two_keys_script(Way::Interpreted);
    let mut spend = TwoSignatures::new(&script, Version::WitnessV0, [0x01, 0x02], 2);
    spend.transaction.inputs[JUDGED_INPUT]
        .witness
        .edit(|items| items.swap(1, 2));

    assert!(spend.verdict(&verifier).is_err());
}

#[test]
fn derived_the_hash_made_alone_is_the_one_the_pair_signs() {
    let verifier = SignatureVerifier::new();
    let spend = TwoSignatures::new(
        &two_keys_script(Way::Interpreted),
        Version::Legacy,
        [0x03, 0x03],
        1,
    );

    assert_eq!(spend.verdict(&verifier), Ok(()));
}

/// Before segwit, a signature hashes the whole transaction. Two signatures of one kind hash it
/// once, or an input with many of them would cost the square of its size.
#[test]
fn derived_two_hash_types_of_one_kind_hash_the_transaction_once() {
    let verifier = SignatureVerifier::new();
    let hash_types = [0x01, 0x41];
    for way in [Way::Direct, Way::Interpreted] {
        let script = two_keys_script(way);
        let spend = TwoSignatures::new(&script, Version::Legacy, hash_types, 2)
            .with_a_large_output(&script, hash_types);
        let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
        let one_pass = digests
            .legacy(JUDGED_INPUT, &script, 1)
            .unwrap()
            .compressions;

        let work = work_of(way, &verifier, &digests);

        let bound = one_pass + work.signature_hashes * MOST_COMPRESSIONS_TO_END_A_MESSAGE;
        assert_eq!(work.signature_hashes, 2, "{way:?}");
        assert!(work.signature_hash_compressions <= bound, "{way:?}");
    }
}
