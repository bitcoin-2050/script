// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hostile spends drawn from a seed: real signatures over the script code of their place, among
//! operations drawn from all 256 opcodes, in every form an output can take. Half of them are then
//! damaged.
//!
//! With them, every set of rules a block of mainnet can have.

#![allow(
    dead_code,
    reason = "each user of the spends uses a different part of the support"
)]

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{BlockHash, Hash256, Witness};
use bitcoin2050_script::ScriptFlags;

use super::generator::SeededGenerator;
use super::script_text::pushed;
use super::taproot_spends::{Leaf, TaprootOutput};
use super::transactions::CreditAndSpend;
use super::{script_text, signing, spends, taproot_spends};

const OP_CODESEPARATOR: u8 = 0xab;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_DROP: u8 = 0x75;
const NO_SEPARATOR: u32 = 0xffff_ffff;
/// The most pieces of junk on each side of a signature check.
const MOST_PIECES: u64 = 6;
/// The two blocks of mainnet with rules of their own: their heights, and their hashes as they are
/// displayed.
const EXCEPTIONS: [(u32, &str); 2] = [
    (
        170_060,
        "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22",
    ),
    (
        692_261,
        "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad",
    ),
];
/// One block of each era: the last without BIP66, then the first of each deployment.
const HEIGHTS: [u32; 5] = [363_724, 363_725, 388_381, 419_328, 481_824];
/// The place, among [`HEIGHTS`], of the rules every recent block has.
pub(crate) const RECENT_BLOCKS: usize = 4;

/// Every set of rules a block of mainnet can have, and the block it comes from.
pub(crate) fn rules_of_every_block() -> Vec<(String, ScriptFlags)> {
    let mut sets = Vec::new();
    let ordinary_hash = BlockHash::from_hash(Hash256::from_bytes([0x42; 32]));
    for height in HEIGHTS {
        let rules =
            ScriptFlags::for_block(Network::Mainnet, BlockHeight::new(height), &ordinary_hash);
        sets.push((format!("height {height}"), rules));
    }
    for (height, display_hex) in EXCEPTIONS {
        let mut bytes = script_text::decode_hex(display_hex).unwrap();
        bytes.reverse();
        let hash = BlockHash::from_hash(Hash256::from_bytes(bytes.try_into().unwrap()));
        let rules = ScriptFlags::for_block(Network::Mainnet, BlockHeight::new(height), &hash);
        sets.push((format!("exception at {height}"), rules));
    }
    sets
}

/// The form of the output spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Form {
    Bare,
    P2sh,
    P2wsh,
    P2shP2wsh,
    Tapscript,
    /// Bytes drawn one by one, in the output, the scriptSig and the witness.
    Garbage,
}

const FORMS: [Form; 6] = [
    Form::Bare,
    Form::P2sh,
    Form::P2wsh,
    Form::P2shP2wsh,
    Form::Tapscript,
    Form::Garbage,
];

/// Some instructions that need little of the stack, or anything at all: one draw in four is
/// any byte.
fn junk(draws: &mut SeededGenerator) -> Vec<u8> {
    const HARMLESS: [&[u8]; 22] = [
        &[0x61],
        &[0x51, 0x75],
        &[0x74, 0x75],
        &[0x00, 0x63, 0xff, 0x68],
        &[0x51, 0x64, 0x7e, 0x67, 0x61, 0x68],
        &[0x51, 0x63, 0x68],
        &[0x52, 0x53, 0x93, 0x75],
        &[0x4f, 0x8f, 0x75],
        &[0x51, 0x6b, 0x6c, 0x75],
        &[0x52, 0x53, 0x54, 0x7b, 0x6d, 0x75],
        &[0x51, 0x82, 0x6d],
        &[0x51, 0xa9, 0x75],
        &[0x51, 0xa7, 0x75],
        &[0x02, 0x00, 0x80, 0x73, 0x75],
        &[0x51, 0x52, 0x7d, 0x6d, 0x75],
        &[0x04, 0xff, 0xff, 0xff, 0x7f, 0x8b, 0x75],
        &[0x51, 0x51, 0x87, 0x69],
        &[0x00, 0x91, 0x69],
        &[0xb0],
        &[0x00, 0xb1, 0x75],
        &[0x00, 0xb2, 0x75],
        &[0x4c, 0x01, 0x07, 0x75],
    ];
    let mut script = Vec::new();
    for _ in 0..draws.below(MOST_PIECES) {
        if draws.one_in(4) {
            script.push(draws.bytes::<1>()[0]);
        } else {
            script.extend_from_slice(HARMLESS[draws.index_below(HARMLESS.len())]);
        }
    }
    script
}

/// A script with one signature check among junk: what comes before the code it signs, that
/// code, and the kind of the check.
struct DrawnScript {
    before: Vec<u8>,
    signed_code: Vec<u8>,
    /// The position, counted in instructions, of the code separator; none without one.
    separator_position: u32,
    has_multisig: bool,
}

impl DrawnScript {
    fn whole(&self) -> Vec<u8> {
        [&self.before[..], &self.signed_code].concat()
    }
}

fn drawn_script(draws: &mut SeededGenerator, public_key: &[u8], form: Form) -> DrawnScript {
    let mut before = Vec::new();
    let mut separator_position = NO_SEPARATOR;
    if draws.one_in(3) {
        let nops = draws.below(4);
        before.extend(vec![0x61; usize::try_from(nops).unwrap()]);
        before.push(OP_CODESEPARATOR);
        separator_position = u32::try_from(nops).unwrap();
    }
    let mut signed_code = junk(draws);
    let has_multisig = form != Form::Tapscript && draws.one_in(3);
    if has_multisig {
        signed_code.push(OP_1);
        signed_code.extend(pushed(public_key));
        signed_code.extend([OP_1, OP_CHECKMULTISIG]);
    } else if form == Form::Tapscript && draws.one_in(3) {
        signed_code.push(OP_0);
        signed_code.extend(pushed(public_key));
        signed_code.push(OP_CHECKSIGADD);
    } else {
        signed_code.extend(pushed(public_key));
        if draws.one_in(3) {
            signed_code.extend([OP_CHECKSIGVERIFY, OP_1]);
        } else {
            signed_code.push(OP_CHECKSIG);
        }
    }
    signed_code.extend(junk(draws));
    if draws.one_in(8) {
        // A second check, of the same key: one more use of what is kept between two.
        signed_code.extend([OP_DROP, OP_0]);
        signed_code.extend(pushed(public_key));
        signed_code.extend([OP_CHECKSIG, OP_DROP, OP_1]);
    }
    DrawnScript {
        before,
        signed_code,
        separator_position,
        has_multisig,
    }
}

/// An ECDSA signature of `code`, any hash type, now and then high, padded or cut.
fn ecdsa_signature(
    draws: &mut SeededGenerator,
    pair: &CreditAndSpend,
    code: &[u8],
    is_witness: bool,
) -> Vec<u8> {
    let secret_key = signing::secret_key(7);
    let hash_type = if draws.one_in(2) {
        spends::SIGHASH_ALL
    } else {
        draws.bytes::<1>()[0]
    };
    let signature = if is_witness {
        spends::segwit_v0_signature(pair, &secret_key, code, hash_type)
    } else {
        spends::legacy_signature(pair, &secret_key, code, hash_type)
    };
    match draws.below(12) {
        0 => signing::with_high_s(&signature),
        1 => signing::with_padded_r(&signature),
        2 => Vec::new(),
        3 => signature[..signature.len() / 2].to_vec(),
        _ => signature,
    }
}

fn ecdsa_key(draws: &mut SeededGenerator) -> Vec<u8> {
    let secret_key = signing::secret_key(7);
    match draws.below(10) {
        0 => signing::uncompressed_key(&secret_key),
        1 => signing::hybrid_key(&secret_key),
        2 => vec![0x02; draws.index_below(70)],
        _ => signing::compressed_key(&secret_key),
    }
}

fn arguments_of(script: &DrawnScript, signature: Vec<u8>) -> Vec<Vec<u8>> {
    if script.has_multisig {
        vec![Vec::new(), signature]
    } else {
        vec![signature]
    }
}

fn pushes_of(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut script_sig = Vec::new();
    for element in elements {
        if element.is_empty() {
            script_sig.push(OP_0);
        } else {
            script_text::push_data(&mut script_sig, element);
        }
    }
    script_sig
}

fn spend_before_taproot(draws: &mut SeededGenerator, form: Form) -> CreditAndSpend {
    let key = ecdsa_key(draws);
    let script = drawn_script(draws, &key, form);
    let whole = script.whole();
    let witness_output = spends::p2wsh_output(&whole);
    let script_pubkey = match form {
        Form::P2sh => spends::p2sh_output(&whole),
        Form::P2wsh => witness_output.clone(),
        Form::P2shP2wsh => spends::p2sh_output(&witness_output),
        Form::Bare | Form::Tapscript | Form::Garbage => whole.clone(),
    };
    let mut pair = spends::unsigned_spend(&script_pubkey);
    let is_witness = matches!(form, Form::P2wsh | Form::P2shP2wsh);
    let signature = ecdsa_signature(draws, &pair, &script.signed_code, is_witness);
    let mut arguments = arguments_of(&script, signature);
    let input = &mut pair.spend.inputs[0];
    match form {
        Form::P2sh => {
            arguments.push(whole);
            input.script_sig = pushes_of(&arguments);
        }
        Form::P2wsh | Form::P2shP2wsh => {
            arguments.push(whole);
            input.witness = Witness::from_items(arguments);
            if form == Form::P2shP2wsh {
                input.script_sig = pushed(&witness_output);
            }
        }
        Form::Bare | Form::Tapscript | Form::Garbage => {
            input.script_sig = pushes_of(&arguments);
        }
    }
    pair
}

fn tapscript_spend(draws: &mut SeededGenerator) -> CreditAndSpend {
    let signer = taproot_spends::keypair(9);
    let key = match draws.below(8) {
        0 => vec![0x07; draws.index_below(40)],
        _ => taproot_spends::x_only_key(&signer).to_vec(),
    };
    let script = drawn_script(draws, &key, Form::Tapscript);
    let mut leaf = Leaf::tapscript(&script.whole());
    if draws.one_in(10) {
        leaf.version = draws.bytes::<1>()[0] & 0xfe;
    }
    for _ in 0..draws.below(3) {
        leaf.path.extend(draws.bytes::<32>());
    }
    let output = TaprootOutput::new(&taproot_spends::keypair(5), Some(&leaf));
    let annex = draws.one_in(4).then(|| {
        let mut annex = vec![taproot_spends::ANNEX_TAG];
        annex.extend(vec![0x33; draws.index_below(300)]);
        annex
    });
    let mut pair = taproot_spends::spend_of(&output, &[]);
    let hash_type = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83][draws.index_below(7)];
    let signed_leaf = taproot_spends::signed_leaf(&leaf, script.separator_position);
    let digest =
        taproot_spends::signature_hash(&pair, hash_type, annex.as_deref(), Some(signed_leaf));
    let mut signature = taproot_spends::schnorr_signature(&signer, digest, hash_type);
    if draws.one_in(8) {
        signature = if draws.one_in(2) {
            Vec::new()
        } else {
            vec![0x44; 65]
        };
    }
    let mut witness = vec![signature, leaf.script.clone(), output.control_block(&leaf)];
    witness.extend(annex);
    pair.spend.inputs[0].witness = Witness::from_items(witness);
    pair
}

fn drawn_bytes(draws: &mut SeededGenerator, most: usize) -> Vec<u8> {
    let length = draws.index_below(most);
    (0..length).map(|_| draws.bytes::<1>()[0]).collect()
}

fn garbage_spend(draws: &mut SeededGenerator) -> CreditAndSpend {
    let mut pair = spends::unsigned_spend(&drawn_bytes(draws, 60));
    let input = &mut pair.spend.inputs[0];
    input.script_sig = drawn_bytes(draws, 40);
    for _ in 0..draws.below(4) {
        input
            .witness
            .edit(|items| items.push(drawn_bytes(draws, 60)));
    }
    pair
}

fn flip_one_byte(draws: &mut SeededGenerator, bytes: &mut [u8]) {
    if !bytes.is_empty() {
        let position = draws.index_below(bytes.len());
        bytes[position] ^= 1 << draws.below(8);
    }
}

/// One byte, one witness element or one field of the transaction changed.
fn damage(draws: &mut SeededGenerator, pair: &mut CreditAndSpend) {
    let input = &mut pair.spend.inputs[0];
    let element_count = input.witness.item_count();
    match draws.below(7) {
        0 => flip_one_byte(draws, &mut input.script_sig),
        1 if element_count > 0 => {
            let position = draws.index_below(element_count);
            input
                .witness
                .edit(|items| flip_one_byte(draws, &mut items[position]));
        }
        2 if element_count > 0 => {
            input
                .witness
                .edit(|items| items.remove(draws.index_below(element_count)));
        }
        3 => input
            .witness
            .edit(|items| items.insert(0, draws.bytes::<2>().to_vec())),
        4 => input.sequence = u32::from_le_bytes(draws.bytes()),
        5 => pair.spend.lock_time = u32::from_le_bytes(draws.bytes()),
        _ => pair.spend.version = i32::from_le_bytes(draws.bytes()),
    }
}

pub(crate) fn hostile_spend(draws: &mut SeededGenerator) -> (Form, CreditAndSpend) {
    let form = FORMS[draws.index_below(FORMS.len())];
    let mut pair = match form {
        Form::Tapscript => tapscript_spend(draws),
        Form::Garbage => garbage_spend(draws),
        Form::Bare | Form::P2sh | Form::P2wsh | Form::P2shP2wsh => {
            spend_before_taproot(draws, form)
        }
    };
    if draws.one_in(2) {
        damage(draws, &mut pair);
    }
    (form, pair)
}
