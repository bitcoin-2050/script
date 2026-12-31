// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Any input under any flags. The judge never stops; it gives the same verdict twice; removing a
//! rule never makes a valid input invalid, which is what makes a soft fork one; and under the
//! rules of a block, the direct way agrees with the interpreter.

#![no_main]

#[path = "../../tests/support/block_rules.rs"]
mod block_rules;
#[path = "../../tests/support/fuzz_case.rs"]
mod fuzz_case;

use bitcoin2050_script::{
    SignatureVerifier, TransactionDigests, VerificationFlag, VerificationFlags, verify_input,
    verify_input_with_flags,
};
use block_rules::block_rules_in;
use fuzz_case::FuzzCase;
use libfuzzer_sys::fuzz_target;

fn check(case: &FuzzCase) {
    let Ok(digests) = TransactionDigests::new(&case.transaction, &case.spent_outputs) else {
        return;
    };
    let verifier = SignatureVerifier::new();
    let verdict_under =
        |flags| verify_input_with_flags(&verifier, &digests, case.input_index, flags);

    let verdict = verdict_under(case.flags);
    assert_eq!(verdict, verdict_under(case.flags), "judged twice");
    if verdict.is_ok() {
        for flag in VerificationFlag::ALL {
            if let Ok(fewer_flags) = case.flags.without(flag) {
                assert_eq!(verdict_under(fewer_flags), Ok(()), "without {flag:?}");
            }
        }
    }
    let rules = block_rules_in(case.flags);
    let direct = verify_input(&verifier, &digests, case.input_index, rules);
    assert_eq!(direct, verdict_under(VerificationFlags::from(rules)));
}

fuzz_target!(|bytes: &[u8]| {
    if let Some(case) = fuzz_case::decode_fuzz_case(bytes) {
        check(&case);
    }
});
