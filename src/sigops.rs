// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How many signatures a script may check, counted without running it. A block has a limit
//! ([`MAX_BLOCK_SIGOPS_COST`]), so that nobody can make one that takes minutes to verify.
//!
//! An operation counts wherever it is, run or not. In an old script it costs
//! [`WITNESS_SCALE_FACTOR`], in a witness one (BIP141). Tapscript has a budget of its own (BIP342),
//! and counts for nothing here.
//!
//! Counting stops, without an error, at a push that is cut: the script fails there anyway.

use bitcoin2050_primitives::Transaction;
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;

use crate::error::InputError;
use crate::limits::MAX_MULTISIG_KEYS;
use crate::opcode::{
    OP_16, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, small_number,
};
use crate::reader::{Instructions, WitnessProgram, pay_to_script_hash, witness_program};
use crate::rules::{ScriptFlags, ScriptRule};

/// The most the signature operations of a block may cost together.
pub const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;

/// The programs of version 0 (BIP141): a key hash, or the hash of a script.
const KEY_HASH_PROGRAM_BYTES: usize = 20;
const SCRIPT_HASH_PROGRAM_BYTES: usize = 32;

/// How the keys of a multisig are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultisigCounting {
    /// Always 20, the most a multisig may have: the scripts of before P2SH.
    Largest,
    /// The number written just before, `OP_1` to `OP_16`, and 20 if there is none: redeem scripts
    /// and witness scripts.
    Announced,
}

/// The signature operations of `script`.
#[must_use]
pub fn script_sigop_count(script: &[u8], counting: MultisigCounting) -> u32 {
    let mut count: u32 = 0;
    let mut previous_opcode = None;
    for instruction in Instructions::new(script) {
        let Ok(instruction) = instruction else {
            break;
        };
        let added = match instruction.opcode {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => multisig_sigops(previous_opcode, counting),
            _ => 0,
        };
        count = count.saturating_add(added);
        previous_opcode = Some(instruction.opcode);
    }
    count
}

fn multisig_sigops(previous_opcode: Option<u8>, counting: MultisigCounting) -> u32 {
    let announced = previous_opcode.and_then(small_number);
    match (counting, announced) {
        (MultisigCounting::Announced, Some(key_count)) => u32::from(key_count),
        (MultisigCounting::Announced | MultisigCounting::Largest, _) => {
            u32::try_from(MAX_MULTISIG_KEYS).unwrap_or(u32::MAX)
        }
    }
}

/// The signature operations of the scripts a transaction holds itself, its witnesses left out: all
/// that can be counted without the outputs it spends.
#[must_use]
pub fn legacy_sigop_count(transaction: &Transaction) -> u32 {
    let mut count: u32 = 0;
    let script_sigs = transaction
        .inputs
        .iter()
        .map(|input| input.script_sig.as_slice());
    let script_pubkeys = transaction
        .outputs
        .iter()
        .map(|output| output.script_pubkey.as_slice());
    for script in script_sigs.chain(script_pubkeys) {
        count = count.saturating_add(script_sigop_count(script, MultisigCounting::Largest));
    }
    count
}

/// What the last instruction of `script_sig` pushes; `None` if it does anything but push.
fn last_push(script_sig: &[u8]) -> Option<&[u8]> {
    let mut last_push: &[u8] = &[];
    for instruction in Instructions::new(script_sig) {
        let instruction = instruction.ok()?;
        if instruction.opcode > OP_16 {
            return None;
        }
        last_push = instruction.push_data;
    }
    Some(last_push)
}

/// The signature operations of the redeem script of an input that spends a P2SH output; zero for
/// any other output, and for a `script_sig` that does anything but push.
#[must_use]
pub fn redeem_script_sigop_count(spent_script: &[u8], script_sig: &[u8]) -> u32 {
    if pay_to_script_hash(spent_script).is_none() {
        return 0;
    }
    last_push(script_sig).map_or(0, |redeem_script| {
        script_sigop_count(redeem_script, MultisigCounting::Announced)
    })
}

/// The signature operations of the witness of an input that spends a segwit output of version 0,
/// itself or inside a P2SH one: one for a key hash, those of the witness script for a script hash.
/// Zero before segwit.
#[must_use]
pub fn witness_sigop_count(
    spent_script: &[u8],
    script_sig: &[u8],
    witness_items: &[Vec<u8>],
    rules: ScriptFlags,
) -> u32 {
    let last_item = witness_items.last().map(Vec::as_slice);
    last_witness_item_sigop_count(spent_script, script_sig, last_item, rules)
}

/// [`witness_sigop_count`], from the one item it depends on: the last of the witness.
fn last_witness_item_sigop_count(
    spent_script: &[u8],
    script_sig: &[u8],
    last_item: Option<&[u8]>,
    rules: ScriptFlags,
) -> u32 {
    if !rules.enforces(ScriptRule::Witness) {
        return 0;
    }
    let direct_program = witness_program(spent_script);
    let is_nested = pay_to_script_hash(spent_script).is_some();
    let program = match direct_program {
        None if is_nested => last_push(script_sig).and_then(witness_program),
        found => found,
    };
    program.map_or(0, |program| program_sigop_count(program, last_item))
}

fn program_sigop_count(program: WitnessProgram<'_>, last_item: Option<&[u8]>) -> u32 {
    if program.version != 0 {
        return 0;
    }
    match (program.program.len(), last_item) {
        (KEY_HASH_PROGRAM_BYTES, _) => 1,
        (SCRIPT_HASH_PROGRAM_BYTES, Some(witness_script)) => {
            script_sigop_count(witness_script, MultisigCounting::Announced)
        }
        (_, _) => 0,
    }
}

/// What the signature operations of a transaction cost towards [`MAX_BLOCK_SIGOPS_COST`].
///
/// `legacy_count` is its [`legacy_sigop_count`], which a caller often has already; `spent_scripts`
/// are the scripts of the outputs it spends, one for each input, in the same order. For a coinbase,
/// which spends none, the cost is that of its own scripts.
///
/// # Errors
///
/// [`InputError::SpentOutputCount`] when there is not one script for each input: the cost would be
/// too low, and a block that costs too much would look good.
pub fn transaction_sigop_cost<'spent>(
    transaction: &Transaction,
    legacy_count: u32,
    spent_scripts: impl Iterator<Item = &'spent [u8]>,
    rules: ScriptFlags,
) -> Result<u64, InputError> {
    let mut cost = u64::from(legacy_count).saturating_mul(WITNESS_SCALE_FACTOR);
    let has_redeem_scripts = rules.enforces(ScriptRule::PayToScriptHash);
    let mut spent_scripts = spent_scripts;
    let mut spent_output_count: usize = 0;
    for (input, spent_script) in transaction.inputs.iter().zip(spent_scripts.by_ref()) {
        spent_output_count = spent_output_count.saturating_add(1);
        if has_redeem_scripts {
            let redeem_count = redeem_script_sigop_count(spent_script, &input.script_sig);
            let redeem_cost = u64::from(redeem_count).saturating_mul(WITNESS_SCALE_FACTOR);
            cost = cost.saturating_add(redeem_cost);
        }
        let last_item = input.witness.items().last();
        let witness_count =
            last_witness_item_sigop_count(spent_script, &input.script_sig, last_item, rules);
        cost = cost.saturating_add(u64::from(witness_count));
    }
    spent_output_count = spent_output_count.saturating_add(spent_scripts.count());
    let input_count = transaction.inputs.len();
    let spends_nothing = spent_output_count == 0 && transaction.is_coinbase();
    if spent_output_count != input_count && !spends_nothing {
        return Err(InputError::SpentOutputCount {
            input_count,
            spent_output_count,
        });
    }
    Ok(cost)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        OutPoint, SerializedAmount, TransactionInput, TransactionOutput, Witness,
    };

    use super::*;
    use crate::opcode::{OP_1, OP_ENDIF, OP_EQUAL, OP_HASH160, OP_IF, OP_PUSHDATA2};

    const OP_2: u8 = 0x52;

    fn push(data: &[u8]) -> Vec<u8> {
        let mut script = vec![u8::try_from(data.len()).unwrap()];
        script.extend_from_slice(data);
        script
    }

    /// `OP_1 <key> <key> OP_2 OP_CHECKMULTISIG OP_IF OP_CHECKSIG OP_ENDIF`, the keys of 20 bytes.
    fn two_keys_and_one_check() -> Vec<u8> {
        let mut script = vec![OP_1];
        script.extend(push(&[0; 20]));
        script.extend(push(&[0; 20]));
        script.extend([OP_2, OP_CHECKMULTISIG, OP_IF, OP_CHECKSIG, OP_ENDIF]);
        script
    }

    /// A P2SH output: the count never looks at the hash.
    fn script_hash_output() -> Vec<u8> {
        let mut script = vec![OP_HASH160];
        script.extend(push(&[0x33; 20]));
        script.push(OP_EQUAL);
        script
    }

    #[test]
    fn passing_a_two_key_multisig_and_a_checksig_count_three_or_twenty_one() {
        let script = two_keys_and_one_check();

        assert_eq!(script_sigop_count(&script, MultisigCounting::Announced), 3);
        assert_eq!(script_sigop_count(&script, MultisigCounting::Largest), 21);
        assert_eq!(script_sigop_count(&[], MultisigCounting::Announced), 0);
    }

    /// Only the opcode right before a multisig says how many keys it has: a push between the two hides the number, and the
    /// multisig counts for the most.
    #[test]
    fn breaking_a_push_between_the_number_and_the_multisig_hides_the_number() {
        let right_before = [OP_2, OP_CHECKMULTISIG];
        let behind_a_push = [&[OP_2][..], &push(&[0x44; 3]), &[OP_CHECKMULTISIG]].concat();
        let behind_an_empty_push = [OP_2, 0x00, OP_CHECKMULTISIG];
        let count = |script: &[u8]| script_sigop_count(script, MultisigCounting::Announced);

        assert_eq!(count(&right_before), 2);
        assert_eq!(count(&behind_a_push), 20);
        assert_eq!(count(&behind_an_empty_push), 20);
    }

    /// The redeem script is the last push of a script that only pushes.
    #[test]
    fn breaking_a_signature_script_that_is_not_push_only_counts_no_redeem_script() {
        let mut push_only = vec![0x00];
        push_only.extend(push(&two_keys_and_one_check()));
        let mut with_an_operation = push_only.clone();
        with_an_operation.push(OP_CHECKSIG);
        let output = script_hash_output();

        assert_eq!(redeem_script_sigop_count(&output, &push_only), 3);
        assert_eq!(redeem_script_sigop_count(&output, &with_an_operation), 0);
        assert_eq!(redeem_script_sigop_count(&[OP_CHECKSIG], &push_only), 0);
    }

    /// What comes before a cut push counts, what hides behind it does not.
    #[test]
    fn neutral_a_truncated_push_stops_the_count_without_error() {
        let script = [
            OP_CHECKSIG,
            OP_CHECKSIG,
            OP_PUSHDATA2,
            0xff,
            0xff,
            OP_CHECKSIG,
        ];

        assert_eq!(script_sigop_count(&script, MultisigCounting::Largest), 2);
    }

    #[test]
    fn inverse_witness_operations_count_only_under_the_witness_rule() {
        let key_hash_program = [vec![0x00], push(&[0x11; 20])].concat();
        let script_hash_program = [vec![0x00], push(&[0x22; 32])].concat();
        let witness = [vec![0x01], two_keys_and_one_check()];
        let before_segwit = ScriptFlags::from_rules(&[ScriptRule::PayToScriptHash]).unwrap();
        let count =
            |spent_script: &[u8], rules| witness_sigop_count(spent_script, &[], &witness, rules);

        assert_eq!(count(&key_hash_program, ScriptFlags::POST_TAPROOT), 1);
        assert_eq!(count(&script_hash_program, ScriptFlags::POST_TAPROOT), 3);
        assert_eq!(count(&key_hash_program, before_segwit), 0);
        assert_eq!(count(&script_hash_program, before_segwit), 0);
    }

    #[test]
    fn derived_a_nested_witness_program_counts_as_a_direct_one() {
        let program = [vec![0x00], push(&[0x22; 32])].concat();
        let witness = [two_keys_and_one_check()];
        let rules = ScriptFlags::POST_TAPROOT;

        let direct = witness_sigop_count(&program, &[], &witness, rules);
        let nested = witness_sigop_count(&script_hash_output(), &push(&program), &witness, rules);

        assert_eq!(nested, direct);
        assert_eq!(nested, 3);
    }

    /// Four for an operation of an old script, four in a redeem script, one in a witness.
    #[test]
    fn derived_the_cost_of_a_transaction_adds_up_its_three_kinds_of_scripts() {
        let input = |script_sig: Vec<u8>, stack_items: Vec<Vec<u8>>| TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: 0,
            witness: Witness::from_items(stack_items),
        };
        let transaction = Transaction {
            version: 2,
            inputs: vec![
                input(push(&two_keys_and_one_check()), Vec::new()),
                input(Vec::new(), vec![two_keys_and_one_check()]),
            ],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![OP_CHECKSIG].into(),
            }],
            lock_time: 0,
        };
        let spent_scripts = [
            script_hash_output(),
            [vec![0x00], push(&[0x22; 32])].concat(),
        ];
        let legacy_count = legacy_sigop_count(&transaction);

        let cost = transaction_sigop_cost(
            &transaction,
            legacy_count,
            spent_scripts.iter().map(Vec::as_slice),
            ScriptFlags::POST_TAPROOT,
        );

        assert_eq!(legacy_count, 1);
        assert_eq!(cost, Ok(4 + 3 * 4 + 3));
    }

    /// A transaction of `inputs`, each of which spends an output of its own, and one output of one signature operation.
    fn transaction_of(previous_outputs: &[OutPoint]) -> Transaction {
        let inputs = previous_outputs
            .iter()
            .map(|previous_output| TransactionInput {
                previous_output: *previous_output,
                script_sig: push(&two_keys_and_one_check()),
                sequence: 0,
                witness: Witness::default(),
            });
        Transaction {
            version: 2,
            inputs: inputs.collect(),
            outputs: vec![TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![OP_CHECKSIG].into(),
            }],
            lock_time: 0,
        }
    }

    /// The cost of `transaction` when it spends `count` P2SH outputs.
    fn cost_with(transaction: &Transaction, count: usize) -> Result<u64, InputError> {
        let spent_scripts = vec![script_hash_output(); count];
        transaction_sigop_cost(
            transaction,
            legacy_sigop_count(transaction),
            spent_scripts.iter().map(Vec::as_slice),
            ScriptFlags::POST_TAPROOT,
        )
    }

    /// With a script too few the cost would be too low; with one too many, some input is judged by the script of another.
    #[test]
    fn breaking_scripts_that_are_not_one_for_each_input_give_no_cost() {
        let spent = |output_index| OutPoint {
            output_index,
            ..OutPoint::NULL
        };
        let transaction = transaction_of(&[spent(0), spent(1)]);

        assert_eq!(cost_with(&transaction, 2), Ok(4 + 2 * 3 * 4));
        for spent_output_count in [0, 1, 3, 4] {
            assert_eq!(
                cost_with(&transaction, spent_output_count),
                Err(InputError::SpentOutputCount {
                    input_count: 2,
                    spent_output_count,
                })
            );
        }
    }

    /// Its only input spends nothing: there is no script to give, and what it writes there is not run.
    #[test]
    fn neutral_a_coinbase_costs_its_own_scripts_alone() {
        let coinbase = transaction_of(&[OutPoint::NULL]);

        assert!(coinbase.is_coinbase());
        assert_eq!(cost_with(&coinbase, 0), Ok(4));
    }

    /// The largest opcode that pushes is among the pushes; the one after it is not.
    #[test]
    fn breaking_a_redeem_script_counts_only_after_pushes_alone() {
        const OP_NOP: u8 = OP_16 + 1;
        let redeem_push = push(&two_keys_and_one_check()[..45]);
        let after_the_last_push = [&[OP_16][..], &redeem_push].concat();
        let after_another_opcode = [&[OP_NOP][..], &redeem_push].concat();
        let expected =
            script_sigop_count(&two_keys_and_one_check()[..45], MultisigCounting::Announced);

        assert_eq!(expected, 2);
        assert_eq!(
            redeem_script_sigop_count(&script_hash_output(), &after_the_last_push),
            expected
        );
        assert_eq!(
            redeem_script_sigop_count(&script_hash_output(), &after_another_opcode),
            0
        );
    }

    /// A witness program pushed by the spend of any other output than P2SH is data, and nothing more.
    #[test]
    fn neutral_a_program_pushed_for_an_output_that_is_not_p2sh_counts_for_nothing() {
        let key_hash_program = [&[0x00][..], &push(&[0x11; 20])].concat();
        let script_sig = push(&key_hash_program);
        let rules = ScriptFlags::POST_TAPROOT;

        assert_eq!(witness_sigop_count(&[OP_1], &script_sig, &[], rules), 0);
        assert_eq!(
            witness_sigop_count(&script_hash_output(), &script_sig, &[], rules),
            1
        );
    }

    /// The count of a transaction is that of its scripts, none included.
    #[test]
    fn derived_the_count_of_a_transaction_is_the_sum_of_its_scripts() {
        let with_outputs = |scripts: &[Vec<u8>]| {
            let outputs = scripts.iter().map(|script| TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: script.clone().into(),
            });
            Transaction {
                version: 1,
                inputs: Vec::new(),
                outputs: outputs.collect(),
                lock_time: 0,
            }
        };
        let one_script = two_keys_and_one_check();
        let of_one = script_sigop_count(&one_script, MultisigCounting::Largest);

        assert_eq!(legacy_sigop_count(&with_outputs(&[])), 0);
        let twice = with_outputs(&[one_script.clone(), one_script]);
        assert_eq!(legacy_sigop_count(&twice), 2 * of_one);
    }
}
