// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Taproot spends drawn from a seed: every shape, signed for real, then often damaged. A failure is
//! found again by its seed and its number.

#![allow(
    dead_code,
    reason = "each user of the support uses a different part of it"
)]

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use bitcoin2050_script::{
    SpentOutput,
    sighash::{TaprootExtension, TapscriptLeaf, TransactionDigests},
};
use secp256k1::{Keypair, Secp256k1, SecretKey};

use super::generator::SeededGenerator;
use super::script_text::{parse_script, pushed};
use super::taproot_spends::{
    ANNEX_TAG, Leaf, NO_CODE_SEPARATOR, SIGHASH_DEFAULT, TaprootOutput, schnorr_signature,
    tweaked_keypair, x_only_key,
};

/// A spend of input `input_index` of `transaction`, which spends `spent_outputs`.
#[derive(Debug, Clone)]
pub(crate) struct GeneratedTaprootSpend {
    pub(crate) shape: &'static str,
    pub(crate) transaction: Transaction,
    pub(crate) spent_outputs: Vec<SpentOutput>,
    pub(crate) input_index: usize,
}

/// The hash types a signature is drawn with: the seven defined, and two undefined.
const HASH_TYPES: [u8; 9] = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x04, 0x84];
/// Opcodes the random tapscripts draw from: pushes of numbers, flow control, stack and
/// arithmetic operations, the signature opcodes, `OP_SUCCESSx`, and the invalid ones.
const RANDOM_TAPSCRIPT_OPCODES: [u8; 32] = [
    0x00, 0x4f, 0x51, 0x52, 0x60, 0x61, 0x63, 0x64, 0x65, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x73,
    0x74, 0x75, 0x76, 0x7c, 0x87, 0x93, 0x9c, 0xa8, 0xab, 0xac, 0xad, 0xae, 0xba, 0x50, 0xbb, 0xff,
];
const LEAF_VERSION_TO_COME: u8 = 0xc2;
const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;
const OP_SUCCESS_80: u8 = 0x50;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKSIGADD: u8 = 0xba;

/// The draws of one spend: keys, hash types, sizes.
struct Draws<'generator> {
    generator: &'generator mut SeededGenerator,
}

impl Draws<'_> {
    fn keypair(&mut self) -> Keypair {
        loop {
            if let Ok(secret_key) = SecretKey::from_slice(&self.generator.bytes::<32>()) {
                return Keypair::from_secret_key(&Secp256k1::new(), &secret_key);
            }
        }
    }

    fn hash_type(&mut self) -> u8 {
        if self.generator.one_in(2) {
            return SIGHASH_DEFAULT;
        }
        HASH_TYPES[self.generator.index_below(HASH_TYPES.len())]
    }

    fn annex(&mut self) -> Option<Vec<u8>> {
        if !self.generator.one_in(6) {
            return None;
        }
        let size_bytes = 1 + self.generator.index_below(40);
        let mut annex = vec![0x5a; size_bytes];
        annex[0] = ANNEX_TAG;
        Some(annex)
    }

    fn path(&mut self) -> Vec<u8> {
        let mut path = Vec::new();
        for _ in 0..self.generator.index_below(4) {
            path.extend(self.generator.bytes::<32>());
        }
        path
    }

    fn random_tapscript(&mut self) -> Vec<u8> {
        let mut script = Vec::new();
        for _ in 0..self.generator.index_below(12) {
            let opcode = RANDOM_TAPSCRIPT_OPCODES
                [self.generator.index_below(RANDOM_TAPSCRIPT_OPCODES.len())];
            script.push(opcode);
        }
        script
    }
}

/// A transaction of one to three inputs and outputs, the spent one at a drawn position,
/// every input spending `script_pubkey` (taproot hashes sign every spent output).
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
            sequence: 0xffff_fffd,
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
            script_pubkey: vec![0x51].into(),
        });
    }
    let transaction = Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: 0,
    };
    (transaction, spent_outputs, input_index)
}

/// The BIP341 hash of the spent input, or `None` when the hash type is undefined or
/// `SIGHASH_SINGLE` lacks its output: the signature is then any 64 bytes.
fn digest_of(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    input_index: usize,
    hash_type: u8,
    extension: &TaprootExtension<'_>,
) -> Option<[u8; 32]> {
    let digests = TransactionDigests::new(transaction, spent_outputs).unwrap();
    let hash = digests.taproot(input_index, hash_type, extension).ok()?;
    Some(hash.digest)
}

/// A signature of the spent input by `signer`, made over its hash when one exists.
fn signature(signer: &Keypair, digest: Option<[u8; 32]>, hash_type: u8) -> Vec<u8> {
    let Some(digest) = digest else {
        let mut made_up = vec![0x42; 64];
        made_up.push(hash_type);
        return made_up;
    };
    schnorr_signature(signer, digest, hash_type)
}

/// A key path spend.
fn key_path(draws: &mut Draws<'_>) -> GeneratedTaprootSpend {
    let internal = draws.keypair();
    let output = TaprootOutput::new(&internal, None);
    let (mut transaction, spent_outputs, input_index) =
        unsigned_transaction(draws.generator, &output.script_pubkey());
    let hash_type = draws.hash_type();
    let annex = draws.annex();
    let extension = TaprootExtension {
        annex: annex.as_deref(),
        leaf: None,
    };
    let digest = digest_of(
        &transaction,
        &spent_outputs,
        input_index,
        hash_type,
        &extension,
    );
    let mut witness = vec![signature(&tweaked_keypair(&internal), digest, hash_type)];
    witness.extend(annex);
    transaction.inputs[input_index].witness = Witness::from_items(witness);
    GeneratedTaprootSpend {
        shape: "key path",
        transaction,
        spent_outputs,
        input_index,
    }
}

/// What a leaf shape needs signed: its script, its signers in the order the script
/// checks them (`None` for an empty signature), the stack above the signatures, and the
/// code separator position its signatures sign.
struct LeafShape {
    shape: &'static str,
    version: u8,
    script: Vec<u8>,
    signers: Vec<Option<Keypair>>,
    extra_stack: Vec<Vec<u8>>,
    code_separator_position: u32,
}

/// The three keys a leaf may check, drawn first for every shape.
struct LeafKeys {
    first: Keypair,
    second: Keypair,
    third: Keypair,
}

fn key_push(keypair: &Keypair) -> Vec<u8> {
    pushed(&x_only_key(keypair))
}

/// A tapscript leaf signed by `signers` and nothing else.
fn signed_leaf_shape(
    shape: &'static str,
    script: Vec<u8>,
    signers: Vec<Option<Keypair>>,
) -> LeafShape {
    LeafShape {
        shape,
        version: TAPSCRIPT_LEAF_VERSION,
        script,
        signers,
        extra_stack: Vec::new(),
        code_separator_position: NO_CODE_SEPARATOR,
    }
}

/// A leaf of `version` that no signature reads.
fn unsigned_leaf_shape(shape: &'static str, version: u8, script: Vec<u8>) -> LeafShape {
    LeafShape {
        version,
        ..signed_leaf_shape(shape, script, Vec::new())
    }
}

fn single_key_leaf(keys: &LeafKeys) -> LeafShape {
    let script = [key_push(&keys.first), vec![OP_CHECKSIG]].concat();
    signed_leaf_shape("single key", script, vec![Some(keys.first)])
}

fn all_keys_leaf(keys: &LeafKeys) -> LeafShape {
    let script = [
        key_push(&keys.first),
        vec![OP_CHECKSIGVERIFY],
        key_push(&keys.second),
        vec![OP_CHECKSIG],
    ]
    .concat();
    signed_leaf_shape(
        "all keys",
        script,
        vec![Some(keys.first), Some(keys.second)],
    )
}

fn two_of_three_leaf(keys: &LeafKeys) -> LeafShape {
    let script = [
        key_push(&keys.first),
        vec![OP_CHECKSIG],
        key_push(&keys.second),
        vec![OP_CHECKSIGADD],
        key_push(&keys.third),
        vec![OP_CHECKSIGADD],
        parse_script("2 NUMEQUAL"),
    ]
    .concat();
    signed_leaf_shape(
        "two of three",
        script,
        vec![Some(keys.first), None, Some(keys.third)],
    )
}

fn code_separator_leaf(keys: &LeafKeys) -> LeafShape {
    let script = [
        parse_script("CODESEPARATOR"),
        key_push(&keys.first),
        vec![OP_CHECKSIG],
    ]
    .concat();
    LeafShape {
        code_separator_position: 0,
        ..signed_leaf_shape("code separator", script, vec![Some(keys.first)])
    }
}

fn branches_leaf(keys: &LeafKeys) -> LeafShape {
    let script = [
        parse_script("IF"),
        key_push(&keys.first),
        parse_script("CHECKSIG ELSE"),
        key_push(&keys.second),
        parse_script("CHECKSIG ENDIF"),
    ]
    .concat();
    LeafShape {
        extra_stack: vec![vec![0x01]],
        ..signed_leaf_shape("branches", script, vec![Some(keys.first)])
    }
}

fn envelope_leaf(keys: &LeafKeys, data: &[u8]) -> LeafShape {
    let script = [
        key_push(&keys.first),
        vec![OP_CHECKSIG],
        parse_script("0 IF"),
        pushed(data),
        parse_script("ENDIF"),
    ]
    .concat();
    signed_leaf_shape("envelope", script, vec![Some(keys.first)])
}

fn random_leaf(draws: &mut Draws<'_>) -> LeafShape {
    let script = draws.random_tapscript();
    let element_count = draws.generator.index_below(4);
    LeafShape {
        extra_stack: (0..element_count).map(|_| vec![0x01]).collect(),
        ..unsigned_leaf_shape("random tapscript", TAPSCRIPT_LEAF_VERSION, script)
    }
}

/// A leaf of a drawn shape, its keys drawn first.
fn leaf_shape(draws: &mut Draws<'_>) -> LeafShape {
    let keys = LeafKeys {
        first: draws.keypair(),
        second: draws.keypair(),
        third: draws.keypair(),
    };
    match draws.generator.below(9) {
        0 => single_key_leaf(&keys),
        1 => all_keys_leaf(&keys),
        2 => two_of_three_leaf(&keys),
        3 => code_separator_leaf(&keys),
        4 => branches_leaf(&keys),
        5 => envelope_leaf(&keys, &draws.generator.bytes::<16>()),
        6 => {
            let script = [parse_script("RETURN"), vec![OP_SUCCESS_80]].concat();
            unsigned_leaf_shape("op success", TAPSCRIPT_LEAF_VERSION, script)
        }
        7 => {
            let script = draws.random_tapscript();
            unsigned_leaf_shape("leaf version to come", LEAF_VERSION_TO_COME, script)
        }
        _ => random_leaf(draws),
    }
}

/// A script path spend of a drawn leaf.
fn script_path(draws: &mut Draws<'_>) -> GeneratedTaprootSpend {
    let shape = leaf_shape(draws);
    let leaf = Leaf {
        version: shape.version,
        script: shape.script.clone(),
        path: draws.path(),
    };
    let internal = draws.keypair();
    let output = TaprootOutput::new(&internal, Some(&leaf));
    let (mut transaction, spent_outputs, input_index) =
        unsigned_transaction(draws.generator, &output.script_pubkey());
    let hash_type = draws.hash_type();
    let annex = draws.annex();
    let signed_leaf = TapscriptLeaf {
        tapleaf_hash: leaf.hash(),
        code_separator_position: shape.code_separator_position,
    };
    let extension = TaprootExtension {
        annex: annex.as_deref(),
        leaf: Some(signed_leaf),
    };
    let digest = digest_of(
        &transaction,
        &spent_outputs,
        input_index,
        hash_type,
        &extension,
    );
    // The first key checked takes the top element: the witness lists them reversed.
    let mut witness = Vec::new();
    for signer in shape.signers.iter().rev() {
        let element = signer
            .as_ref()
            .map_or_else(Vec::new, |keypair| signature(keypair, digest, hash_type));
        witness.push(element);
    }
    witness.extend(shape.extra_stack);
    witness.push(leaf.script.clone());
    witness.push(output.control_block(&leaf));
    witness.extend(annex);
    transaction.inputs[input_index].witness = Witness::from_items(witness);
    GeneratedTaprootSpend {
        shape: shape.shape,
        transaction,
        spent_outputs,
        input_index,
    }
}

/// One spend drawn from `generator`, damaged one time in two.
pub(crate) fn generated_taproot_spend(generator: &mut SeededGenerator) -> GeneratedTaprootSpend {
    let mut draws = Draws { generator };
    let mut spend = if draws.generator.one_in(3) {
        key_path(&mut draws)
    } else {
        script_path(&mut draws)
    };
    if draws.generator.one_in(2) {
        damage(draws.generator, &mut spend);
    }
    spend
}

/// One drawn damage to the spent input's witness or to the transaction.
fn damage(generator: &mut SeededGenerator, spend: &mut GeneratedTaprootSpend) {
    let mut witness = spend.transaction.inputs[spend.input_index]
        .witness
        .to_items();
    match generator.below(7) {
        0 if !witness.is_empty() => {
            let element = generator.index_below(witness.len());
            if !witness[element].is_empty() {
                let byte = generator.index_below(witness[element].len());
                witness[element][byte] ^= 1 << generator.below(8);
            }
        }
        1 if !witness.is_empty() => {
            witness.remove(generator.index_below(witness.len()));
        }
        2 => witness.insert(0, vec![0x01; generator.index_below(70)]),
        3 => {
            let mut annex = vec![ANNEX_TAG];
            annex.extend(generator.bytes::<4>());
            witness.push(annex);
        }
        4 if !witness.is_empty() => {
            let element = generator.index_below(witness.len());
            let new_length = generator.index_below(witness[element].len() + 2);
            witness[element].resize(new_length, 0x00);
        }
        5 => spend.transaction.outputs.truncate(1),
        _ => spend.transaction.lock_time = 1,
    }
    spend.transaction.inputs[spend.input_index].witness = Witness::from_items(witness);
}
