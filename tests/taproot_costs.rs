// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a taproot input costs to hash. Its annex is hashed once, and so is its `SIGHASH_SINGLE`
//! output; each signature then hashes a message of fixed size. Otherwise a valid block whose
//! inputs carry a large annex, or spend next to a large output, with many signatures each, would
//! cost the square of its size in hashing.
//!
//! The costs are counted in SHA-256 compressions, the same on every machine, on the direct way and
//! on the interpreter's.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_primitives::Witness;
use bitcoin2050_script::{
    Coverage, InputError, InputScripts, ScriptError, ScriptFlags, SignatureVerifier, Template,
    TransactionDigests, TransactionSignatureChecker, verify_common_form, verify_script,
};
use script_text::pushed;
use secp256k1::Keypair;
use taproot_spends::{
    Leaf, NO_CODE_SEPARATOR, ScriptPathWitness, TaprootOutput, annex_of_size, keypair,
    schnorr_signature, script_path_witness, signature_hash, signed_leaf, spend_of, taproot_flags,
    x_only_key,
};
use transactions::CreditAndSpend;

/// Keys of the leaf, each with its signature.
const LEAF_KEY_COUNT: u8 = 12;
const OP_NOP: u8 = 0x61;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const SIGHASH_DEFAULT: u8 = 0x00;
const SIGHASH_SINGLE: u8 = 0x03;
/// A small annex, a large one, and a large output script.
const SMALL_ANNEX_BYTES: usize = 1;
const LARGE_ANNEX_BYTES: usize = 50_000;
const LARGE_OUTPUT_SCRIPT_BYTES: usize = 50_000;
const SHA256_BLOCK_BYTES: usize = 64;

/// How the leaf is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// It has a common form.
    Direct,
    /// It starts with an `OP_NOP`: nobody writes that, so it is left to the interpreter.
    Interpreted,
}

const BOTH_WAYS: [Way; 2] = [Way::Direct, Way::Interpreted];

/// One spend of the leaf.
#[derive(Debug, Clone, Copy)]
struct CostCase<'case> {
    way: Way,
    hash_type: u8,
    annex: Option<&'case [u8]>,
    output_script: Option<&'case [u8]>,
}

impl CostCase<'_> {
    /// Without annex, and with a small output.
    fn plain(way: Way, hash_type: u8) -> Self {
        Self {
            way,
            hash_type,
            annex: None,
            output_script: None,
        }
    }
}

/// `<key 1> OP_CHECKSIGVERIFY ... <key n> OP_CHECKSIG`.
fn all_keys_leaf(way: Way, signers: &[Keypair]) -> Leaf {
    let mut script = match way {
        Way::Direct => Vec::new(),
        Way::Interpreted => vec![OP_NOP],
    };
    for signer in signers {
        script.extend(pushed(&x_only_key(signer)));
        script.push(OP_CHECKSIGVERIFY);
    }
    *script.last_mut().unwrap() = OP_CHECKSIG;
    Leaf::tapscript(&script)
}

/// The spend of `case`, with one signature per key.
fn all_keys_spend(case: &CostCase<'_>) -> CreditAndSpend {
    let signers: Vec<Keypair> = (1..=LEAF_KEY_COUNT).map(keypair).collect();
    let leaf = all_keys_leaf(case.way, &signers);
    let output = TaprootOutput::new(&keypair(0x70), Some(&leaf));
    let mut pair = spend_of(&output, &[]);
    if let Some(output_script) = case.output_script {
        pair.spend.outputs[0].script_pubkey = output_script.to_vec().into();
    }
    let signed = signed_leaf(&leaf, NO_CODE_SEPARATOR);
    let digest = signature_hash(&pair, case.hash_type, case.annex, Some(signed));
    // The first key checked takes the top element: the witness lists them reversed.
    let mut stack = Vec::new();
    for signer in signers.iter().rev() {
        stack.push(schnorr_signature(signer, digest, case.hash_type));
    }
    let parts = ScriptPathWitness {
        stack,
        annex: case.annex.map(<[u8]>::to_vec),
    };
    pair.spend.inputs[0].witness = Witness::from_items(script_path_witness(&output, &leaf, &parts));
    pair
}

/// The SHA-256 compressions of a message: its padding takes nine bytes.
fn compressions_of(message_bytes: usize) -> u64 {
    u64::try_from((message_bytes + 9).div_ceil(SHA256_BLOCK_BYTES)).unwrap()
}

/// The SHA-256 compressions of the signature hashes of a valid spend.
fn hash_cost(case: &CostCase<'_>) -> u64 {
    let pair = all_keys_spend(case);
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&pair.spend, &pair.spent_outputs).unwrap();
    let work = match case.way {
        Way::Direct => {
            let rules = ScriptFlags::POST_TAPROOT;
            let verdict = verify_common_form(&verifier, &digests, 0, rules).unwrap();
            let expected = Coverage::Verified(Template::TapscriptAllKeys);
            assert_eq!(verdict.coverage, expected);
            verdict.work
        }
        Way::Interpreted => {
            let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
            let input = &pair.spend.inputs[0];
            let witness_items = input.witness.to_items();
            let scripts = InputScripts {
                script_sig: &input.script_sig,
                script_pubkey: &pair.spent_outputs[0].script_pubkey,
                witness: &witness_items,
            };
            let verdict = verify_script(&verifier, &scripts, taproot_flags(), &checker);
            assert_eq!(verdict, Ok(()));
            checker.work()
        }
    };
    assert_eq!(work.schnorr_verifications, u64::from(LEAF_KEY_COUNT));
    assert_eq!(work.signature_hashes, u64::from(LEAF_KEY_COUNT));
    work.signature_hash_compressions
}

#[test]
fn passing_both_ways_cost_the_same_hashes() {
    let annex = annex_of_size(LARGE_ANNEX_BYTES);
    let cost_of = |way| {
        hash_cost(&CostCase {
            annex: Some(&annex),
            ..CostCase::plain(way, SIGHASH_DEFAULT)
        })
    };
    assert_eq!(cost_of(Way::Direct), cost_of(Way::Interpreted));
}

#[test]
fn breaking_a_signature_that_did_not_sign_the_annex_fails_whatever_its_size() {
    for way in BOTH_WAYS {
        for annex_bytes in [SMALL_ANNEX_BYTES, LARGE_ANNEX_BYTES] {
            let mut pair = all_keys_spend(&CostCase::plain(way, SIGHASH_DEFAULT));
            let witness = &mut pair.spend.inputs[0].witness;
            witness.push(&annex_of_size(annex_bytes));
            assert_eq!(
                pair.verify(taproot_flags()),
                Err(InputError::Script(ScriptError::SchnorrSignature))
            );
        }
    }
}

#[test]
fn neutral_the_cost_of_the_signatures_does_not_grow_with_the_annex() {
    let small_annex = annex_of_size(SMALL_ANNEX_BYTES);
    let large_annex = annex_of_size(LARGE_ANNEX_BYTES);
    for way in BOTH_WAYS {
        let cost_with = |annex| {
            hash_cost(&CostCase {
                annex: Some(annex),
                ..CostCase::plain(way, SIGHASH_DEFAULT)
            })
        };
        assert_eq!(cost_with(&large_annex), cost_with(&small_annex), "{way:?}");
    }
}

#[test]
fn inverse_a_large_single_output_is_hashed_once_for_every_signature() {
    let small_output = [0x51];
    let large_output = vec![0x6a; LARGE_OUTPUT_SCRIPT_BYTES];
    // The amount, the length of the script on one byte or three, the script.
    let added_once = compressions_of(8 + 3 + large_output.len()) - compressions_of(8 + 1 + 1);
    for way in BOTH_WAYS {
        let cost_with = |output_script| {
            hash_cost(&CostCase {
                output_script: Some(output_script),
                ..CostCase::plain(way, SIGHASH_SINGLE)
            })
        };
        let added_cost = cost_with(&large_output) - cost_with(&small_output);
        assert_eq!(added_cost, added_once, "{way:?}");
    }
}

#[test]
fn derived_each_signature_costs_one_message_of_fixed_size() {
    let annex = annex_of_size(LARGE_ANNEX_BYTES);
    for way in BOTH_WAYS {
        let cost = hash_cost(&CostCase {
            annex: Some(&annex),
            ..CostCase::plain(way, SIGHASH_DEFAULT)
        });
        // A tapscript message is under 256 bytes: at most four compressions after those of the
        // tag, whatever the annex.
        assert!(cost <= u64::from(LEAF_KEY_COUNT) * 4, "{cost}");
        assert_eq!(cost % u64::from(LEAF_KEY_COUNT), 0);
    }
}
