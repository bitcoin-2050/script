// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verdict on one input of a transaction.

use crate::checker::TransactionSignatureChecker;
use crate::common_form::{Coverage, verify_common_form};
use crate::error::InputError;
use crate::flags::VerificationFlags;
use crate::rules::ScriptFlags;
use crate::sighash::{SpentOutputRef, TransactionDigests};
use crate::signature::SignatureVerifier;
use crate::spend::{InputScripts, verify_script};

/// Verifies input `input_index` of the transaction `digests` hashes, under the `rules` of its
/// block.
///
/// The output it spends is the one `digests` hold at the same position. An input is judged on
/// its scripts alone: whether the coin exists, is mature and is worth enough is not asked here.
///
/// # Errors
///
/// [`InputError::Script`] for an invalid input: its transaction, and any block that holds it, is
/// invalid. [`InputError::InputIndexOutOfRange`] for an input the transaction does not have, and
/// [`InputError::SpentOutputCount`] when whoever holds the outputs does not give the one it spends.
pub fn verify_input(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    input_index: usize,
    rules: ScriptFlags,
) -> Result<(), InputError> {
    match verify_common_form(verifier, digests, input_index, rules)?.coverage {
        Coverage::Verified(_) => Ok(()),
        Coverage::NotCovered => verify_input_with_flags(
            verifier,
            digests,
            input_index,
            VerificationFlags::from(rules),
        ),
    }
}

/// Verifies input `input_index` by running its scripts, under any set of `flags`.
///
/// For the rules of a block, [`verify_input`] gives the same verdict faster. This one also knows
/// the rules of policy, those a node asks of a transaction before it relays it.
///
/// # Errors
///
/// [`InputError::Script`] when a script fails, [`InputError::InputIndexOutOfRange`] for an input
/// the transaction does not have, [`InputError::SpentOutputCount`] for one whose output is not given.
pub fn verify_input_with_flags(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    input_index: usize,
    flags: VerificationFlags,
) -> Result<(), InputError> {
    let checker = TransactionSignatureChecker::new(verifier, digests, input_index)?;
    let spent_output = spent_output_of(digests, input_index)?;
    let input = checker.input();
    let witness_items = input.witness.to_items();
    let scripts = InputScripts {
        script_sig: &input.script_sig,
        script_pubkey: spent_output.script_pubkey,
        witness: &witness_items,
    };
    verify_script(verifier, &scripts, flags, &checker)?;
    Ok(())
}

/// The output that input `input_index` spends.
///
/// `digests` were made for as many outputs as inputs, but a
/// [`SpentOutputSource`](crate::SpentOutputSource) may say a number and not give them all: those it
/// gives are counted, for the message.
///
/// # Errors
///
/// [`InputError::SpentOutputCount`].
pub(crate) fn spent_output_of<'digests>(
    digests: &TransactionDigests<'digests>,
    input_index: usize,
) -> Result<SpentOutputRef<'digests>, InputError> {
    let spent_outputs = digests.spent_outputs();
    spent_outputs
        .get(input_index)
        .ok_or_else(|| InputError::SpentOutputCount {
            input_count: digests.transaction().inputs.len(),
            spent_output_count: spent_outputs.iter().count(),
        })
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{OutPoint, Transaction, TransactionInput, Witness};

    use super::*;
    use crate::sighash::{SpentOutputSource, SpentOutputs};

    const OP_TRUE: u8 = 0x51;

    /// It says that it holds an output for each of the two inputs, and gives the first one alone.
    #[derive(Debug)]
    struct SaysTwoGivesOne;

    impl SpentOutputSource for SaysTwoGivesOne {
        fn output_count(&self) -> usize {
            2
        }

        fn output_at(&self, input_index: usize) -> Option<SpentOutputRef<'_>> {
            (input_index == 0).then_some(SpentOutputRef {
                amount_sats: 1,
                script_pubkey: &[OP_TRUE],
            })
        }
    }

    fn transaction_of_two_inputs() -> Transaction {
        let input = TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        };
        Transaction {
            version: 2,
            inputs: vec![input.clone(), input],
            outputs: Vec::new(),
            lock_time: 0,
        }
    }

    /// The input exists, and its coin is missing: that is what the error says, not that there is no such input.
    #[test]
    fn breaking_an_input_whose_output_is_not_given_is_not_said_to_be_missing() {
        let transaction = transaction_of_two_inputs();
        let outputs = SpentOutputs::from_source(&SaysTwoGivesOne);
        let digests = TransactionDigests::with_spent(&transaction, outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let rules = ScriptFlags::POST_TAPROOT;
        let verdicts_on = |input_index| {
            [
                verify_input(&verifier, &digests, input_index, rules),
                verify_input_with_flags(&verifier, &digests, input_index, rules.into()),
            ]
        };

        let one_for_two = InputError::SpentOutputCount {
            input_count: 2,
            spent_output_count: 1,
        };
        let no_third_input = InputError::InputIndexOutOfRange {
            input_index: 2,
            input_count: 2,
        };
        assert_eq!(verdicts_on(0), [Ok(()); 2]);
        assert_eq!(verdicts_on(1), [Err(one_for_two); 2]);
        assert_eq!(verdicts_on(2), [Err(no_third_input); 2]);
    }
}
