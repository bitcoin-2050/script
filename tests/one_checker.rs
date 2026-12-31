// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One checker that judges several witnesses of the same input: what it keeps from one serves the
//! next, and never changes a verdict.

#[path = "support/script_text.rs"]
mod script_text;
#[path = "support/taproot_spends.rs"]
mod taproot_spends;
#[path = "support/transactions.rs"]
mod transactions;
#[path = "support/vectors.rs"]
mod vectors;

use bitcoin2050_script::sighash::{TransactionDigests, annex_hash};
use bitcoin2050_script::{
    ScriptError, SignatureChecker, SignatureVerifier, TaprootSpendData, TransactionSignatureChecker,
};
use taproot_spends::{
    SIGHASH_DEFAULT, annex_of_size, edit_witness, key_path_spend, keypair, spent_output,
    tweaked_keypair, x_only_key,
};

/// The signature of a key path spend signed with `annex`.
fn signature_with(annex: Option<&[u8]>) -> Vec<u8> {
    let mut pair = key_path_spend(&keypair(0x21), SIGHASH_DEFAULT, annex);
    edit_witness(&mut pair, |items| items[0].clone())
}

/// Two annexes, then none: each signature is good with its own annex and with no other, in whatever
/// order the checker meets them.
#[test]
fn neutral_a_checker_judges_each_annex_like_a_fresh_one() {
    let annexes = [Some(annex_of_size(10)), Some(annex_of_size(20)), None];
    let pair = key_path_spend(&keypair(0x21), SIGHASH_DEFAULT, None);
    let spent_outputs = [spent_output(&pair)];
    let digests = TransactionDigests::new(&pair.spend, &spent_outputs).unwrap();
    let verifier = SignatureVerifier::new();
    let output_key = x_only_key(&tweaked_keypair(&keypair(0x21)));
    let one_checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
    for signed in &annexes {
        let signature = signature_with(signed.as_deref());
        for judged in &annexes {
            let spend = TaprootSpendData {
                annex_hash: judged.as_deref().map(annex_hash),
                leaf: None,
            };
            let expected = if judged == signed {
                Ok(())
            } else {
                Err(ScriptError::SchnorrSignature)
            };

            let verdict = one_checker.check_schnorr_signature(&signature, &output_key, &spend);

            assert_eq!(verdict, expected);
            let fresh = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
            let fresh_verdict = fresh.check_schnorr_signature(&signature, &output_key, &spend);
            assert_eq!(fresh_verdict, expected);
        }
    }
}

/// The keys that a verifier keeps are many: a log that shows it says that they are there, and not which.
#[test]
fn derived_a_verifier_shows_that_it_keeps_keys() {
    let shown = format!("{:?}", SignatureVerifier::new());
    assert_eq!(
        shown,
        "SignatureVerifier { recent_keys: RecentKeys { .. } }"
    );
}
