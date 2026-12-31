// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Spends drawn from a seed, signed for real, then often damaged: P2PK (compressed, uncompressed,
//! hybrid key), P2PKH, bare multisig, P2SH multisig, P2WPKH, P2SH-P2WPKH, P2WSH multisig,
//! P2SH-P2WSH, lock times and an HTLC in P2WSH, and random scripts without signatures. A failure
//! is found again by its seed and its number.

#![allow(
    dead_code,
    reason = "each user of the support uses a different part of it"
)]

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use bitcoin2050_script::{SpentOutput, TransactionDigests};
use secp256k1::SecretKey;

use super::generator::SeededGenerator;
use super::script_text::{push_data, push_number, pushed};
use super::signing::{compressed_key, hash160_of, hybrid_key, sha256_of, sign, uncompressed_key};

/// A spend of input `input_index` of `transaction`, which spends `spent_outputs`.
#[derive(Debug, Clone)]
pub(crate) struct GeneratedSpend {
    pub(crate) shape: &'static str,
    pub(crate) transaction: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
    pub(crate) input_index: usize,
}

const OP_0: u8 = 0x00;
const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_DROP: u8 = 0x75;
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_SHA256: u8 = 0xa8;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const OP_PUSHDATA1: u8 = 0x4c;
/// The hash types a signature is drawn with: the six defined ones, and two undefined.
const HASH_TYPES: [u8; 8] = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x00, 0x04];
/// Opcodes the random scripts draw from: every family of the interpreter, including the
/// disabled, reserved and invalid ones, so that every error path is reached.
const RANDOM_SCRIPT_OPCODES: [u8; 48] = [
    0x00, 0x4f, 0x51, 0x52, 0x53, 0x60, 0x61, 0x63, 0x64, 0x65, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
    0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c,
    0x7d, 0x7e, 0x82, 0x87, 0x88, 0x8b, 0x91, 0x93, 0x9c, 0xa3, 0xa5, 0xa8, 0xab, 0xb0, 0xb1, 0xba,
];

/// The draws of one spend: keys, hash type, sizes.
struct Signer<'generator> {
    generator: &'generator mut SeededGenerator,
}

impl Signer<'_> {
    fn secret_key(&mut self) -> SecretKey {
        loop {
            if let Ok(secret_key) = SecretKey::from_slice(&self.generator.bytes::<32>()) {
                return secret_key;
            }
        }
    }

    fn hash_type(&mut self) -> u8 {
        let mostly_all = self.generator.one_in(2);
        if mostly_all {
            return HASH_TYPES[0];
        }
        HASH_TYPES[self.generator.index_below(HASH_TYPES.len())]
    }

    /// A public key in the encoding the draw picks, compressed most of the time.
    fn public_key(&mut self, secret_key: &SecretKey) -> Vec<u8> {
        match self.generator.below(8) {
            0 => uncompressed_key(secret_key),
            1 => hybrid_key(secret_key),
            _ => compressed_key(secret_key),
        }
    }
}

/// A transaction of one to three inputs and outputs, the spent one at a drawn position.
fn unsigned_transaction(
    generator: &mut SeededGenerator,
    script_pubkey: &[u8],
) -> (Transaction, Vec<SpentOutput>, usize) {
    let input_count = 1 + generator.index_below(3);
    let output_count = 1 + generator.index_below(3);
    let input_index = generator.index_below(input_count);
    let mut inputs = Vec::new();
    let mut spent_outputs = Vec::new();
    for _ in 0..input_count {
        inputs.push(TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(generator.bytes::<32>())),
                output_index: u32::try_from(generator.below(4)).unwrap(),
            },
            script_sig: Vec::new(),
            sequence: drawn_sequence(generator),
            witness: Witness::default(),
        });
        spent_outputs.push(SpentOutput {
            amount_sats: generator.below(2_100_000_000_000),
            script_pubkey: script_pubkey.to_vec(),
        });
    }
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        outputs.push(TransactionOutput {
            value: SerializedAmount(i64::try_from(generator.below(1_000_000)).unwrap()),
            script_pubkey: pushed(&generator.bytes::<20>()).into(),
        });
    }
    let version = if generator.one_in(2) { 2 } else { 1 };
    let lock_time = drawn_lock_time(generator);
    let transaction = Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    };
    (transaction, spent_outputs, input_index)
}

fn drawn_sequence(generator: &mut SeededGenerator) -> u32 {
    match generator.below(4) {
        0 => 0xffff_ffff,
        1 => 0xffff_fffe,
        2 => u32::try_from(generator.below(0x1_0000)).unwrap(),
        _ => u32::try_from(generator.below(1 << 32)).unwrap(),
    }
}

fn drawn_lock_time(generator: &mut SeededGenerator) -> u32 {
    match generator.below(3) {
        0 => 0,
        1 => u32::try_from(generator.below(1_000_000)).unwrap(),
        _ => 500_000_000 + u32::try_from(generator.below(1_000_000_000)).unwrap(),
    }
}

/// How a script is signed: the hash, and over which script code.
#[derive(Clone, Copy)]
enum SigningRule {
    Legacy,
    WitnessV0,
}

fn signature_for(
    signer: &mut Signer<'_>,
    spend: &GeneratedSpend,
    secret_key: &SecretKey,
    script_code: &[u8],
    rule: SigningRule,
) -> Vec<u8> {
    let hash_type = signer.hash_type();
    let digests = TransactionDigests::new(&spend.transaction, &spend.spent_outputs).unwrap();
    let digest = match rule {
        SigningRule::Legacy => digests.legacy(spend.input_index, script_code, i32::from(hash_type)),
        SigningRule::WitnessV0 => {
            digests.segwit_v0(spend.input_index, script_code, i32::from(hash_type))
        }
    };
    sign(secret_key, digest.unwrap().digest, hash_type)
}

/// `m <keys> n CHECKMULTISIG`, with `m` of the `n` secret keys, in key order.
fn multisig_parts(signer: &mut Signer<'_>) -> (Vec<u8>, Vec<SecretKey>) {
    let key_count = 1 + signer.generator.index_below(3);
    let required_count = 1 + signer.generator.index_below(key_count);
    let mut script = Vec::new();
    push_number(&mut script, i64::try_from(required_count).unwrap());
    let mut secret_keys = Vec::new();
    for _ in 0..key_count {
        let secret_key = signer.secret_key();
        script.extend(pushed(&signer.public_key(&secret_key)));
        secret_keys.push(secret_key);
    }
    push_number(&mut script, i64::try_from(key_count).unwrap());
    script.push(OP_CHECKMULTISIG);
    let mut signing_keys = secret_keys;
    while signing_keys.len() > required_count {
        let dropped = signer.generator.index_below(signing_keys.len());
        signing_keys.remove(dropped);
    }
    (script, signing_keys)
}

fn spend_of(
    generator: &mut SeededGenerator,
    shape: &'static str,
    script_pubkey: &[u8],
) -> GeneratedSpend {
    let (transaction, spent_outputs, input_index) = unsigned_transaction(generator, script_pubkey);
    GeneratedSpend {
        shape,
        transaction,
        spent_outputs,
        input_index,
    }
}

impl GeneratedSpend {
    fn set_script_sig(&mut self, script_sig: Vec<u8>) {
        self.transaction.inputs[self.input_index].script_sig = script_sig;
    }

    fn set_witness(&mut self, stack_items: Vec<Vec<u8>>) {
        self.transaction.inputs[self.input_index].witness = Witness::from_items(stack_items);
    }
}

fn pay_to_key(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let secret_key = signer.secret_key();
    let public_key = signer.public_key(&secret_key);
    let script_pubkey = [pushed(&public_key), vec![OP_CHECKSIG]].concat();
    let mut spend = spend_of(signer.generator, "p2pk", &script_pubkey);
    let signature = signature_for(
        &mut signer,
        &spend,
        &secret_key,
        &script_pubkey,
        SigningRule::Legacy,
    );
    spend.set_script_sig(pushed(&signature));
    spend
}

fn key_hash_script(public_key: &[u8]) -> Vec<u8> {
    [
        &[OP_DUP, OP_HASH160][..],
        &pushed(&hash160_of(public_key)),
        &[OP_EQUALVERIFY, OP_CHECKSIG],
    ]
    .concat()
}

fn pay_to_key_hash(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let secret_key = signer.secret_key();
    let public_key = signer.public_key(&secret_key);
    let script_pubkey = key_hash_script(&public_key);
    let mut spend = spend_of(signer.generator, "p2pkh", &script_pubkey);
    let signature = signature_for(
        &mut signer,
        &spend,
        &secret_key,
        &script_pubkey,
        SigningRule::Legacy,
    );
    spend.set_script_sig([pushed(&signature), pushed(&public_key)].concat());
    spend
}

/// `0 <signatures>`: the multisig's arguments, the dummy first.
fn multisig_arguments(
    signer: &mut Signer<'_>,
    spend: &GeneratedSpend,
    signing_keys: &[SecretKey],
    script_code: &[u8],
    rule: SigningRule,
) -> Vec<Vec<u8>> {
    let mut arguments = vec![Vec::new()];
    for secret_key in signing_keys {
        arguments.push(signature_for(signer, spend, secret_key, script_code, rule));
    }
    arguments
}

fn pushes_of(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut script = Vec::new();
    for element in elements {
        push_data(&mut script, element);
    }
    script
}

fn p2sh_output(redeem_script: &[u8]) -> Vec<u8> {
    [
        &[OP_HASH160][..],
        &pushed(&hash160_of(redeem_script)),
        &[OP_EQUAL],
    ]
    .concat()
}

fn p2wsh_output(witness_script: &[u8]) -> Vec<u8> {
    [&[OP_0][..], &pushed(&sha256_of(witness_script))].concat()
}

fn bare_or_p2sh_multisig(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let (multisig, signing_keys) = multisig_parts(&mut signer);
    let is_p2sh = signer.generator.one_in(2);
    let script_pubkey = if is_p2sh {
        p2sh_output(&multisig)
    } else {
        multisig.clone()
    };
    let shape = if is_p2sh {
        "p2sh multisig"
    } else {
        "bare multisig"
    };
    let mut spend = spend_of(signer.generator, shape, &script_pubkey);
    let mut arguments = multisig_arguments(
        &mut signer,
        &spend,
        &signing_keys,
        &multisig,
        SigningRule::Legacy,
    );
    if is_p2sh {
        arguments.push(multisig);
    }
    spend.set_script_sig(pushes_of(&arguments));
    spend
}

fn witness_key_hash(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let secret_key = signer.secret_key();
    let public_key = signer.public_key(&secret_key);
    let program_script = [&[OP_0][..], &pushed(&hash160_of(&public_key))].concat();
    let is_nested = signer.generator.one_in(2);
    let script_pubkey = if is_nested {
        p2sh_output(&program_script)
    } else {
        program_script.clone()
    };
    let shape = if is_nested { "p2sh-p2wpkh" } else { "p2wpkh" };
    let mut spend = spend_of(signer.generator, shape, &script_pubkey);
    let script_code = key_hash_script(&public_key);
    let signature = signature_for(
        &mut signer,
        &spend,
        &secret_key,
        &script_code,
        SigningRule::WitnessV0,
    );
    if is_nested {
        spend.set_script_sig(pushed(&program_script));
    }
    spend.set_witness(vec![signature, public_key]);
    spend
}

/// A P2WSH spend (or P2SH-P2WSH): the transaction is drawn first, then the witness
/// script (which may read its lock fields), then the arguments, signed.
fn witness_script_spend(
    signer: &mut Signer<'_>,
    shape: &'static str,
    witness_script_of: impl FnOnce(&GeneratedSpend) -> Vec<u8>,
    arguments_of: impl FnOnce(&mut Signer<'_>, &GeneratedSpend, &[u8]) -> Vec<Vec<u8>>,
) -> GeneratedSpend {
    let mut spend = spend_of(signer.generator, shape, &[]);
    let witness_script = witness_script_of(&spend);
    let program_script = p2wsh_output(&witness_script);
    let is_nested = signer.generator.one_in(3);
    let script_pubkey = if is_nested {
        p2sh_output(&program_script)
    } else {
        program_script.clone()
    };
    for spent_output in &mut spend.spent_outputs {
        spent_output.script_pubkey.clone_from(&script_pubkey);
    }
    let mut witness = arguments_of(signer, &spend, &witness_script);
    witness.push(witness_script);
    if is_nested {
        spend.set_script_sig(pushed(&program_script));
    }
    spend.set_witness(witness);
    spend
}

fn witness_multisig(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let (multisig, signing_keys) = multisig_parts(&mut signer);
    witness_script_spend(
        &mut signer,
        "p2wsh multisig",
        |_| multisig,
        |signer, spend, script| {
            multisig_arguments(signer, spend, &signing_keys, script, SigningRule::WitnessV0)
        },
    )
}

/// `<lock> CLTV|CSV DROP <key> CHECKSIG`, the lock set to what the transaction offers,
/// or one more.
fn witness_time_lock(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let secret_key = signer.secret_key();
    let public_key = compressed_key(&secret_key);
    let uses_sequence = signer.generator.one_in(2);
    let extra = i64::try_from(signer.generator.below(2)).unwrap();
    let shape = if uses_sequence {
        "p2wsh csv"
    } else {
        "p2wsh cltv"
    };
    let witness_script_of = |spend: &GeneratedSpend| {
        let input = &spend.transaction.inputs[spend.input_index];
        let (offered, lock_opcode) = if uses_sequence {
            (
                i64::from(input.sequence & 0x0040_ffff),
                OP_CHECKSEQUENCEVERIFY,
            )
        } else {
            (
                i64::from(spend.transaction.lock_time),
                OP_CHECKLOCKTIMEVERIFY,
            )
        };
        let mut witness_script = Vec::new();
        push_number(&mut witness_script, offered + extra);
        witness_script.extend([lock_opcode, OP_DROP]);
        witness_script.extend(pushed(&public_key));
        witness_script.push(OP_CHECKSIG);
        witness_script
    };
    witness_script_spend(
        &mut signer,
        shape,
        witness_script_of,
        |signer, spend, script| {
            vec![signature_for(
                signer,
                spend,
                &secret_key,
                script,
                SigningRule::WitnessV0,
            )]
        },
    )
}

/// `IF SHA256 <hash> EQUALVERIFY <key> ELSE <delay> CSV DROP <key> ENDIF CHECKSIG`.
fn witness_htlc(generator: &mut SeededGenerator) -> GeneratedSpend {
    let mut signer = Signer { generator };
    let claim_key = signer.secret_key();
    let refund_key = signer.secret_key();
    let preimage = signer.generator.bytes::<32>().to_vec();
    let delay = i64::try_from(signer.generator.below(100)).unwrap();
    let mut witness_script = vec![OP_IF, OP_SHA256];
    witness_script.extend(pushed(&sha256_of(&preimage)));
    witness_script.push(OP_EQUALVERIFY);
    witness_script.extend(pushed(&compressed_key(&claim_key)));
    witness_script.push(OP_ELSE);
    push_number(&mut witness_script, delay);
    witness_script.extend([OP_CHECKSEQUENCEVERIFY, OP_DROP]);
    witness_script.extend(pushed(&compressed_key(&refund_key)));
    witness_script.extend([OP_ENDIF, OP_CHECKSIG]);
    let claims = signer.generator.one_in(2);
    witness_script_spend(
        &mut signer,
        "p2wsh htlc",
        |_| witness_script,
        |signer, spend, script| {
            if claims {
                let signature =
                    signature_for(signer, spend, &claim_key, script, SigningRule::WitnessV0);
                return vec![signature, preimage.clone(), vec![1]];
            }
            let signature =
                signature_for(signer, spend, &refund_key, script, SigningRule::WitnessV0);
            vec![signature, Vec::new()]
        },
    )
}

/// A script of `length` operations drawn from [`RANDOM_SCRIPT_OPCODES`] and small
/// pushes.
fn random_script(generator: &mut SeededGenerator, length: usize) -> Vec<u8> {
    let mut script = Vec::new();
    for _ in 0..length {
        if generator.one_in(3) {
            let data_length = generator.index_below(6);
            let data: Vec<u8> = (0..data_length)
                .map(|_| generator.bytes::<1>()[0])
                .collect();
            push_data(&mut script, &data);
        } else {
            script.push(RANDOM_SCRIPT_OPCODES[generator.index_below(RANDOM_SCRIPT_OPCODES.len())]);
        }
    }
    script
}

fn random_scripts(generator: &mut SeededGenerator) -> GeneratedSpend {
    let script_pubkey_length = 1 + generator.index_below(12);
    let script_pubkey = random_script(generator, script_pubkey_length);
    let script_sig_length = generator.index_below(4);
    let script_sig = random_script(generator, script_sig_length);
    let in_witness = generator.one_in(3);
    if in_witness {
        let mut signer = Signer { generator };
        let arguments_script = script_sig.clone();
        return witness_script_spend(
            &mut signer,
            "p2wsh random",
            |_| script_pubkey,
            move |_, _, _| split_pushes(&arguments_script),
        );
    }
    let mut spend = spend_of(generator, "random", &script_pubkey);
    spend.set_script_sig(script_sig);
    spend
}

/// The pushed elements of a script (other opcodes become one-byte elements), to turn a
/// random scriptSig into a witness.
fn split_pushes(script: &[u8]) -> Vec<Vec<u8>> {
    let mut elements = Vec::new();
    let mut position = 0;
    while let Some(&opcode) = script.get(position) {
        let length = if opcode < OP_PUSHDATA1 {
            usize::from(opcode)
        } else {
            0
        };
        let data = script
            .get(position + 1..position + 1 + length)
            .unwrap_or_default();
        elements.push(if length == 0 {
            vec![opcode]
        } else {
            data.to_vec()
        });
        position += 1 + length;
    }
    elements
}

/// One spend of a shape drawn from the seed, signed.
pub(crate) fn generated_spend(generator: &mut SeededGenerator) -> GeneratedSpend {
    match generator.below(9) {
        0 => pay_to_key(generator),
        1 => pay_to_key_hash(generator),
        2 => bare_or_p2sh_multisig(generator),
        3 => witness_key_hash(generator),
        4 => witness_multisig(generator),
        5 => witness_time_lock(generator),
        6 => witness_htlc(generator),
        _ => random_scripts(generator),
    }
}

/// The spend, damaged or not: a byte flipped, an element dropped or added, a push made
/// non-minimal, a hash type changed, the lock fields redrawn. Half the spends are left
/// intact, so that both verdicts are compared often.
pub(crate) fn mutated(
    generator: &mut SeededGenerator,
    mut spend: GeneratedSpend,
) -> GeneratedSpend {
    if generator.one_in(2) {
        return spend;
    }
    let input_index = spend.input_index;
    let input = &mut spend.transaction.inputs[input_index];
    match generator.below(7) {
        0 => flip_a_byte(generator, &mut input.script_sig),
        1 => {
            if !input.witness.is_empty() {
                let position = generator.index_below(input.witness.item_count());
                input
                    .witness
                    .edit(|stack| flip_a_byte(generator, &mut stack[position]));
            }
        }
        2 => {
            input.witness.edit(Vec::pop);
        }
        3 => input
            .witness
            .edit(|items| items.insert(0, vec![generator.bytes::<1>()[0]])),
        4 => make_first_push_non_minimal(&mut input.script_sig),
        5 => flip_a_byte(
            generator,
            &mut spend.spent_outputs[input_index].script_pubkey,
        ),
        _ => {
            input.sequence = drawn_sequence(generator);
            spend.transaction.lock_time = drawn_lock_time(generator);
        }
    }
    spend
}

fn flip_a_byte(generator: &mut SeededGenerator, bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    let position = generator.index_below(bytes.len());
    bytes[position] ^= 1 << generator.below(8);
}

fn make_first_push_non_minimal(script: &mut Vec<u8>) {
    let Some(&opcode) = script.first() else {
        return;
    };
    if (1..OP_PUSHDATA1).contains(&opcode) {
        script.insert(0, OP_PUSHDATA1);
    }
}
