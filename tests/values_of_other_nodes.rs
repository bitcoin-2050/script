// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The values that nodes write in the code of their own tests, beside their files of vectors: how many signature operations a
//! script counts, what a cut push gives, which signatures a multisig takes, how a number is pushed, two hashes of taproot. Where they come
//! from is in the `NOTICE` file at the root.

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

use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid, Witness};
use bitcoin2050_script::sigops::{
    MultisigCounting, legacy_sigop_count, redeem_script_sigop_count, script_sigop_count,
    transaction_sigop_cost,
};
use bitcoin2050_script::taproot::{merkle_root, tapleaf_hash};
use bitcoin2050_script::{ScriptError, ScriptFlags, ScriptRule, ScriptWriter, is_push_only};
use script_text::pushed;
use secp256k1::SecretKey;
use signing::{compressed_key, hash160_of, secret_key, uncompressed_key};
use spends::{
    CheckLockTimeVerify, MinimalData, P2sh, SIGHASH_ALL, StrictEncoding, VALID,
    Witness as WitnessRule, default_key, fails_with, joined, legacy_signature, p2sh_output,
    p2wsh_output, run, run_pair, script, unsigned_spend, witness_v0_output,
};
use transactions::credit_and_spend;

/// The keys that a multisig counts for when their number is not read.
const LARGEST_MULTISIG: u32 = 20;
/// The weight of a byte outside the witness: the cost of an operation counted there.
const LEGACY_COST: u64 = 4;
/// The numbers from zero whose push is tried: enough for one, two and three bytes.
const PUSHED_NUMBER_COUNT: i64 = 67_000;
/// The longest item that a script may push.
const MAX_ITEM_BYTES: usize = 520;

#[test]
fn passing_a_script_counts_its_known_signature_operations() {
    let two_hashes = joined(&[
        &script("1"),
        &pushed(&[0; 20]),
        &pushed(&[0; 20]),
        &script("2 CHECKMULTISIG"),
    ]);
    let with_a_branch = joined(&[&two_hashes, &script("IF CHECKSIG ENDIF")]);
    let mut three_keys = script("1");
    for number in 1..=3 {
        three_keys.extend(pushed(&compressed_key(&secret_key(number))));
    }
    three_keys.extend(script("3 CHECKMULTISIG"));

    let known: [(&[u8], u32, u32); 4] = [
        (&[], 0, 0),
        (&two_hashes, 2, LARGEST_MULTISIG),
        (&with_a_branch, 3, 21),
        (&three_keys, 3, LARGEST_MULTISIG),
    ];
    for (counted, announced, largest) in known {
        assert_eq!(
            script_sigop_count(counted, MultisigCounting::Announced),
            announced
        );
        assert_eq!(
            script_sigop_count(counted, MultisigCounting::Largest),
            largest
        );
    }

    let output_with_a_branch = p2sh_output(&with_a_branch);
    let opening = joined(&[&script("0"), &pushed(&with_a_branch)]);
    assert_eq!(
        redeem_script_sigop_count(&output_with_a_branch, &opening),
        3
    );
    let output = p2sh_output(&three_keys);
    assert_eq!(script_sigop_count(&output, MultisigCounting::Announced), 0);
    assert_eq!(script_sigop_count(&output, MultisigCounting::Largest), 0);
    let script_sig = joined(&[
        &script("1"),
        &pushed(&[0; 20]),
        &pushed(&[0; 20]),
        &pushed(&three_keys),
    ]);
    assert_eq!(redeem_script_sigop_count(&output, &script_sig), 3);
}

/// A multisig counts for the most keys it may have in both scripts, whatever number it announces: a smaller count would let a block over the limit.
#[test]
fn derived_the_scripts_of_a_transaction_count_a_multisig_for_twenty_keys() {
    let multisig = script("1 CHECKMULTISIG");
    let mut pair = credit_and_spend(&[], 0, &multisig, &[]);
    pair.spend.outputs.clear();
    assert_eq!(legacy_sigop_count(&pair.spend), LARGEST_MULTISIG);
    pair.credit.inputs[0].script_sig = multisig.clone();
    pair.credit.outputs[0].script_pubkey = multisig.into();
    assert_eq!(legacy_sigop_count(&pair.credit), 2 * LARGEST_MULTISIG);
}

fn cost_of(transaction: &Transaction, spent_script: &[u8], rules: &[ScriptRule]) -> u64 {
    let rules = ScriptFlags::from_rules(rules).unwrap();
    let legacy_count = legacy_sigop_count(transaction);
    transaction_sigop_cost(transaction, legacy_count, [spent_script].into_iter(), rules).unwrap()
}

/// One way to spend the same key, what it costs, and the error of its script: no signature is given.
struct KnownCost {
    output: Vec<u8>,
    script_sig: Vec<u8>,
    witness: Vec<Vec<u8>>,
    cost: u64,
    cost_without_witness: u64,
    error: ScriptError,
}

const ALL_RULES: [ScriptRule; 2] = [ScriptRule::PayToScriptHash, ScriptRule::Witness];

fn known_costs() -> Vec<KnownCost> {
    let (_, public_key) = default_key();
    let key = pushed(&public_key);
    let multisig = joined(&[&script("1"), &key, &key, &script("2 CHECKMULTISIGVERIFY")]);
    let key_program = witness_v0_output(&hash160_of(&public_key));
    let script_program = p2wsh_output(&multisig);
    let no_signature = vec![Vec::new(), Vec::new()];
    let no_signature_then_script = vec![Vec::new(), Vec::new(), multisig.clone()];
    vec![
        KnownCost {
            output: multisig.clone(),
            script_sig: script("0 0"),
            witness: Vec::new(),
            cost: 0,
            cost_without_witness: 0,
            error: ScriptError::CheckMultiSigVerify,
        },
        KnownCost {
            output: p2sh_output(&multisig),
            script_sig: joined(&[&script("0 0"), &pushed(&multisig)]),
            witness: Vec::new(),
            cost: 2 * LEGACY_COST,
            cost_without_witness: 2 * LEGACY_COST,
            error: ScriptError::CheckMultiSigVerify,
        },
        KnownCost {
            output: key_program.clone(),
            script_sig: Vec::new(),
            witness: no_signature.clone(),
            cost: 1,
            cost_without_witness: 0,
            error: ScriptError::EqualVerify,
        },
        KnownCost {
            output: p2sh_output(&key_program),
            script_sig: pushed(&key_program),
            witness: no_signature,
            cost: 1,
            cost_without_witness: 0,
            error: ScriptError::EqualVerify,
        },
        KnownCost {
            output: script_program.clone(),
            script_sig: Vec::new(),
            witness: no_signature_then_script.clone(),
            cost: 2,
            cost_without_witness: 0,
            error: ScriptError::CheckMultiSigVerify,
        },
        KnownCost {
            output: p2sh_output(&script_program),
            script_sig: pushed(&script_program),
            witness: no_signature_then_script,
            cost: 2,
            cost_without_witness: 0,
            error: ScriptError::CheckMultiSigVerify,
        },
    ]
}

#[test]
fn derived_each_way_to_spend_a_key_costs_its_known_signature_operations() {
    for known in known_costs() {
        let pair = credit_and_spend(&known.output, 1, &known.script_sig, &known.witness);
        let cost = |rules: &[ScriptRule]| cost_of(&pair.spend, &known.output, rules);
        assert_eq!(cost(&ALL_RULES), known.cost, "{:?}", known.output);
        assert_eq!(
            cost(&[ScriptRule::PayToScriptHash]),
            known.cost_without_witness
        );
        assert_eq!(cost(&[]), 0);
        let verdict = run(
            &known.script_sig,
            &known.output,
            &known.witness,
            &[P2sh, WitnessRule],
        );
        assert_eq!(verdict, fails_with(known.error));
    }
    let multisig = &known_costs()[0].output;
    let creation = credit_and_spend(multisig, 1, &[], &[]).credit;
    let in_an_output = u64::from(LARGEST_MULTISIG) * LEGACY_COST;
    assert_eq!(cost_of(&creation, &[], &ALL_RULES), in_an_output);
}

#[test]
fn neutral_a_later_version_and_a_coinbase_cost_no_witness_operation() {
    let (_, public_key) = default_key();
    let mut output = witness_v0_output(&hash160_of(&public_key));
    let witness = [Vec::new(), Vec::new()];
    let mut pair = credit_and_spend(&output, 1, &[], &witness);
    assert_eq!(cost_of(&pair.spend, &output, &ALL_RULES), 1);

    pair.spend.inputs[0].previous_output = OutPoint {
        txid: Txid::from_hash(Hash256::ZERO),
        output_index: u32::MAX,
    };
    pair.spend.inputs[0].witness = Witness::from_items(witness.to_vec());
    let rules = ScriptFlags::from_rules(&ALL_RULES).unwrap();
    let as_a_coinbase = transaction_sigop_cost(&pair.spend, 0, std::iter::empty(), rules);
    assert_eq!(as_a_coinbase, Ok(0));

    output[0] = 0x51;
    let of_version_one = credit_and_spend(&output, 1, &[], &witness);
    assert_eq!(cost_of(&of_version_one.spend, &output, &ALL_RULES), 0);
}

/// One byte pushed in the four ways, then three pushes cut before their data.
#[test]
fn breaking_a_cut_push_is_a_bad_opcode_and_each_whole_one_leaves_the_same_item() {
    let is_the_item = script("0x01 0x5a EQUAL");
    let whole: [&[u8]; 4] = [
        &[0x01, 0x5a],
        &[0x4c, 0x01, 0x5a],
        &[0x4d, 0x01, 0x00, 0x5a],
        &[0x4e, 0x01, 0x00, 0x00, 0x00, 0x5a],
    ];
    for push in whole {
        assert_eq!(run(push, &is_the_item, &[], &[P2sh]), VALID, "{push:?}");
    }
    let cut: [&[u8]; 3] = [
        &[0x4c, 0x01],
        &[0x4d, 0x01, 0x00],
        &[0x4e, 0x01, 0x00, 0x00, 0x00],
    ];
    for push in cut {
        let verdict = run(push, &[], &[], &[P2sh]);
        assert_eq!(verdict, fails_with(ScriptError::BadOpcode), "{push:?}");
    }
    assert!(!is_push_only(&[0x01]));
}

#[test]
fn breaking_a_lock_time_asked_of_an_empty_stack_is_refused() {
    let verdict = run(
        &[],
        &script("CHECKLOCKTIMEVERIFY"),
        &[],
        &[CheckLockTimeVerify],
    );
    assert_eq!(verdict, fails_with(ScriptError::InvalidStackOperation));
}

/// The scriptSig of a multisig: the item that it takes for nothing, then a signature of each of `signers`.
fn multisig_verdict(
    multisig: &[u8],
    signers: &[&SecretKey],
) -> Result<(), bitcoin2050_script::InputError> {
    let pair = unsigned_spend(multisig);
    let mut script_sig = script("0");
    for signer in signers {
        let signature = legacy_signature(&pair, signer, multisig, SIGHASH_ALL);
        script_sig.extend(pushed(&signature));
    }
    run_pair(pair, script_sig, Vec::new(), &[P2sh, StrictEncoding])
}

#[test]
fn breaking_a_multisig_takes_the_signatures_of_its_keys_in_their_order_only() {
    let [first, second, third, stranger] = [1, 2, 3, 4].map(secret_key);
    let [first_key, third_key] = [&first, &third].map(|key| pushed(&compressed_key(key)));
    let second_key = pushed(&uncompressed_key(&second));
    let one_of_two = joined(&[
        &script("1"),
        &first_key,
        &second_key,
        &script("2 CHECKMULTISIG"),
    ]);
    let two_of_three = joined(&[
        &script("2"),
        &first_key,
        &second_key,
        &third_key,
        &script("3 CHECKMULTISIG"),
    ]);
    let refused = fails_with(ScriptError::EvalFalse);

    assert_eq!(multisig_verdict(&one_of_two, &[&first]), VALID);
    assert_eq!(multisig_verdict(&one_of_two, &[&second]), VALID);
    assert_eq!(multisig_verdict(&one_of_two, &[&third]), refused);

    for signers in [[&first, &second], [&first, &third], [&second, &third]] {
        assert_eq!(multisig_verdict(&two_of_three, &signers), VALID);
    }
    let wrong = [
        [&second, &second],
        [&second, &first],
        [&third, &second],
        [&stranger, &second],
        [&first, &stranger],
    ];
    for signers in wrong {
        assert_eq!(multisig_verdict(&two_of_three, &signers), refused);
    }
    let unsigned = multisig_verdict(&two_of_three, &[]);
    assert_eq!(unsigned, fails_with(ScriptError::InvalidStackOperation));
}

/// Every signature and every pair of signatures of four keys, against two of two, one of two and two of three.
#[test]
fn derived_only_the_pairs_in_the_order_of_the_keys_open_a_multisig() {
    let signers = [1, 2, 3, 4].map(secret_key);
    let keys = signers.each_ref().map(|key| pushed(&compressed_key(key)));
    let both = joined(&[&script("2"), &keys[0], &keys[1], &script("2 CHECKMULTISIG")]);
    let either = joined(&[&script("1"), &keys[0], &keys[1], &script("2 CHECKMULTISIG")]);
    let escrow = joined(&[
        &script("2"),
        &keys[0],
        &keys[1],
        &keys[2],
        &script("3 CHECKMULTISIG"),
    ]);
    let refused = fails_with(ScriptError::EvalFalse);
    let opens_when = |is_right: bool| if is_right { VALID } else { refused };

    for (place, signer) in signers.iter().enumerate() {
        let alone = multisig_verdict(&both, &[signer]);
        assert_eq!(alone, fails_with(ScriptError::InvalidStackOperation));
        assert_eq!(multisig_verdict(&either, &[signer]), opens_when(place < 2));
        for (next_place, next_signer) in signers.iter().enumerate() {
            let pair = [signer, next_signer];
            let is_ordered = place < next_place;
            assert_eq!(
                multisig_verdict(&both, &pair),
                opens_when(is_ordered && next_place < 2)
            );
            assert_eq!(
                multisig_verdict(&escrow, &pair),
                opens_when(is_ordered && next_place < 3)
            );
        }
    }
    let one_for_a_signature = script("0 1");
    let verdict = run_pair(
        unsigned_spend(&either),
        one_for_a_signature,
        Vec::new(),
        &[P2sh, StrictEncoding],
    );
    assert_eq!(verdict, fails_with(ScriptError::SignatureDer));
}

/// A signature signs the outputs: it no longer passes once one of them has changed.
#[test]
fn inverse_a_multisig_refuses_its_signature_once_an_output_has_changed() {
    let (signer, public_key) = default_key();
    let key = pushed(&public_key);
    let multisig = joined(&[&script("1"), &key, &key, &script("2 CHECKMULTISIG")]);
    let mut pair = unsigned_spend(&multisig);
    let signature = legacy_signature(&pair, &signer, &multisig, SIGHASH_ALL);
    let script_sig = joined(&[&script("0"), &pushed(&signature)]);
    let flags = [P2sh, StrictEncoding];

    let before = run_pair(pair.clone(), script_sig.clone(), Vec::new(), &flags);
    pair.spend.outputs[0].value.0 += 1;
    let after = run_pair(pair, script_sig, Vec::new(), &flags);

    assert_eq!(before, VALID);
    assert_eq!(after, fails_with(ScriptError::EvalFalse));
}

#[test]
fn derived_every_number_and_every_length_is_written_as_the_shortest_push() {
    let accepts_all = script("1");
    let mut written = Vec::new();
    for number in 0..PUSHED_NUMBER_COUNT {
        let mut writer = ScriptWriter::new();
        writer.number(number);
        written.push(writer.into_script());
    }
    for size in 0..=MAX_ITEM_BYTES {
        let mut writer = ScriptWriter::new();
        writer.push(&vec![0x49; size]).unwrap();
        written.push(writer.into_script());
    }
    for push in written {
        assert!(is_push_only(&push), "{push:?}");
        let verdict = run(&push, &accepts_all, &[], &[MinimalData]);
        assert_eq!(verdict, VALID, "{push:?}");
    }
}

/// The numbers that nodes try their arithmetic on, and how far from each they look: around every size of a number, one to five bytes.
const TRIED_NUMBERS: [i64; 13] = [
    0,
    1,
    -2,
    127,
    128,
    -255,
    256,
    (1 << 15) - 1,
    -(1 << 16),
    (1 << 24) - 1,
    1 << 31,
    1 - (1 << 32),
    1 << 40,
];
const OFFSETS: [i64; 9] = [1, 0x79, 0x80, 0x81, 0xff, 0x7fff, 0x8000, 0xffff, 0x10000];
/// The largest number that an operation of arithmetic reads: four bytes, one bit of them for the sign.
const LARGEST_OPERAND: i64 = 0x7fff_ffff;

/// The bytes of a number, written apart from the crate: those of its magnitude, the last bit for the sign.
fn number_bytes(number: i64) -> Vec<u8> {
    let magnitude = number.unsigned_abs();
    let magnitude_bits = u64::BITS - magnitude.leading_zeros();
    let size_bytes = if number == 0 {
        0
    } else {
        magnitude_bits / 8 + 1
    };
    let size_bytes = usize::try_from(size_bytes).unwrap();
    let mut bytes = magnitude.to_le_bytes()[..size_bytes].to_vec();
    if let (true, Some(last)) = (number < 0, bytes.last_mut()) {
        *last |= 0x80;
    }
    bytes
}

/// Checks that `operation` gives `expected`, or refuses an operand too large.
fn check_operation(operands: &[i64], operation: &str, expected: i64) {
    let mut script_sig = Vec::new();
    for operand in operands {
        script_sig.extend(pushed(&number_bytes(*operand)));
    }
    let output = joined(&[
        &script(operation),
        &pushed(&number_bytes(expected)),
        &script("EQUAL"),
    ]);
    let is_read = operands
        .iter()
        .all(|operand| operand.abs() <= LARGEST_OPERAND);
    let verdict = if is_read {
        VALID
    } else {
        fails_with(ScriptError::ScriptNumber)
    };
    assert_eq!(
        run(&script_sig, &output, &[], &[]),
        verdict,
        "{operands:?} {operation}"
    );
}

fn check_every_operation(left: i64, right: i64) {
    let comparisons = [
        ("NUMEQUAL", left == right),
        ("NUMNOTEQUAL", left != right),
        ("LESSTHAN", left < right),
        ("GREATERTHAN", left > right),
        ("LESSTHANOREQUAL", left <= right),
        ("GREATERTHANOREQUAL", left >= right),
    ];
    check_operation(&[left, right], "ADD", left + right);
    check_operation(&[left, right], "SUB", left - right);
    check_operation(&[right, left], "SUB", right - left);
    check_operation(&[left], "NEGATE", -left);
    for (operation, is_true) in comparisons {
        check_operation(&[left, right], operation, i64::from(is_true));
    }
}

#[test]
fn derived_arithmetic_on_every_tried_number_is_that_of_whole_numbers() {
    for number in TRIED_NUMBERS {
        for (offset, other) in OFFSETS.into_iter().zip(TRIED_NUMBERS) {
            for written in [number, number + offset, number - offset] {
                let mut writer = ScriptWriter::new();
                writer.number(written);
                let pushes_it = run(
                    &writer.into_script(),
                    &joined(&[&pushed(&number_bytes(written)), &script("EQUAL")]),
                    &[],
                    &[],
                );
                assert_eq!(pushes_it, VALID, "{written}");
            }
            let (sum, difference) = (number + other, number - other);
            let pairs = [
                (number, number),
                (number, -number),
                (number, other),
                (number, -other),
                (sum, other),
                (sum, -other),
                (difference, other),
                (difference, -other),
                (sum, sum),
                (sum, difference),
                (difference, sum),
                (difference, difference),
            ];
            for (left, right) in pairs {
                check_every_operation(left, right);
            }
        }
    }
}

/// The bytes of a hash that is written as identifiers are shown, the last byte first.
fn shown(digits: &str) -> [u8; 32] {
    *digits.parse::<Hash256>().unwrap().as_bytes()
}

#[test]
fn passing_a_branch_and_two_leaves_of_taproot_have_their_known_hashes() {
    let left = shown("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7");
    let right = shown("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a");
    let branch = shown("a64c5b7b943315f9b805d7a7296bedfcfd08919270a1f7a1466e98f8693d8cd9");
    assert_eq!(merkle_root(left, &right), branch);
    assert_eq!(merkle_root(right, &left), branch);

    let leaves = [
        (
            0xc0,
            "edbc10c272a1215dcdcc11d605b9027b5ad6ed97cd45521203f136767b5b9c06",
        ),
        (
            0xc2,
            "8b5c4f90ae6bf76e259dbef5d8a59df06359c391b59263741b25eca76451b27a",
        ),
    ];
    for (version, expected) in leaves {
        assert_eq!(tapleaf_hash(version, b"foobar"), shown(expected));
    }
}
