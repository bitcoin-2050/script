// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Taproot spends, built for real: an internal key, one leaf under a Merkle path of sibling hashes,
//! the output key tweaked by the root (BIP341, "Constructing and spending Taproot outputs"), its
//! control block, and BIP340 signatures over the signature hashes of this crate.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

use bitcoin2050_primitives::{Witness, write_compact_size};
use bitcoin2050_script::{
    InputError, ScriptError, ScriptFlags, SignatureVerifier, SpentOutput, VerificationFlag,
    VerificationFlags,
    sighash::{TaprootExtension, TapscriptLeaf, TransactionDigests},
    taproot::{merkle_root, tap_tweak, tapleaf_hash},
};
use secp256k1::{Keypair, Message, Parity, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};

use super::transactions::{CreditAndSpend, credit_and_spend, verdict_on};

/// BIP342 tapscript leaf version.
pub(crate) const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;
/// The first byte of an annex (BIP341).
pub(crate) const ANNEX_TAG: u8 = 0x50;
/// BIP341: the low bit of the control block's first byte is the output key's parity.
const PARITY_BIT: u8 = 0x01;
/// BIP341 `SIGHASH_DEFAULT`: a 64-byte signature, no hash type byte.
pub(crate) const SIGHASH_DEFAULT: u8 = 0x00;
/// BIP342: the code separator position before any `OP_CODESEPARATOR`.
pub(crate) const NO_CODE_SEPARATOR: u32 = 0xffff_ffff;
/// The amount every test output holds.
const SPENT_AMOUNT_SATS: u64 = 50_000;

/// The rules of every block since taproot.
pub(crate) fn taproot_flags() -> VerificationFlags {
    VerificationFlags::from(ScriptFlags::POST_TAPROOT)
}

/// The taproot flags with `extra` added.
pub(crate) fn taproot_flags_with(extra: &[VerificationFlag]) -> VerificationFlags {
    let mut flags = taproot_flags();
    for flag in extra {
        flags = flags.with(*flag).unwrap();
    }
    flags
}

/// A key pair whose secret is one repeated byte.
pub(crate) fn keypair(repeated_byte: u8) -> Keypair {
    let secret_key = SecretKey::from_slice(&[repeated_byte; 32]).unwrap();
    Keypair::from_secret_key(&Secp256k1::new(), &secret_key)
}

pub(crate) fn x_only_key(keypair: &Keypair) -> [u8; 32] {
    keypair.x_only_public_key().0.serialize()
}

/// One leaf of a taproot output, and where it sits in the tree.
#[derive(Debug, Clone)]
pub(crate) struct Leaf {
    pub(crate) version: u8,
    pub(crate) script: Vec<u8>,
    /// The sibling hashes from the leaf up to the root, 32 bytes each.
    pub(crate) path: Vec<u8>,
}

impl Leaf {
    pub(crate) fn tapscript(script: &[u8]) -> Self {
        Self {
            version: TAPSCRIPT_LEAF_VERSION,
            script: script.to_vec(),
            path: Vec::new(),
        }
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        tapleaf_hash(self.version, &self.script)
    }
}

/// A taproot output: its key, the parity of its point, and the internal key tweaked.
#[derive(Debug, Clone)]
pub(crate) struct TaprootOutput {
    pub(crate) internal_key: [u8; 32],
    pub(crate) output_key: [u8; 32],
    pub(crate) has_odd_y: bool,
}

impl TaprootOutput {
    /// The output committing to `leaf` (or to no script at all, for a key path only).
    pub(crate) fn new(internal: &Keypair, leaf: Option<&Leaf>) -> Self {
        let internal_key = x_only_key(internal);
        let root = leaf.map_or([0; 32], |leaf| merkle_root(leaf.hash(), &leaf.path));
        let tweak_bytes = if leaf.is_some() {
            tap_tweak(&internal_key, &root)
        } else {
            key_path_only_tweak(&internal_key)
        };
        let tweak = Scalar::from_be_bytes(tweak_bytes).unwrap();
        let (output_key, parity) = internal
            .x_only_public_key()
            .0
            .add_tweak(&Secp256k1::new(), &tweak)
            .unwrap();
        Self {
            internal_key,
            output_key: output_key.serialize(),
            has_odd_y: parity == Parity::Odd,
        }
    }

    /// `OP_1 <output key>`.
    pub(crate) fn script_pubkey(&self) -> Vec<u8> {
        let mut script = vec![0x51, 0x20];
        script.extend(self.output_key);
        script
    }

    /// The control block of `leaf` under this output.
    pub(crate) fn control_block(&self, leaf: &Leaf) -> Vec<u8> {
        let parity = if self.has_odd_y { PARITY_BIT } else { 0 };
        let mut control_block = vec![leaf.version | parity];
        control_block.extend(self.internal_key);
        control_block.extend(&leaf.path);
        control_block
    }
}

/// The tweak of an output with a key path only is `TaggedHash("TapTweak", internal_key)`, without
/// a root (BIP341).
fn key_path_only_tweak(internal_key: &[u8; 32]) -> [u8; 32] {
    let tag_hash = bitcoin2050_primitives::Sha256::digest(b"TapTweak");
    let mut message = Vec::new();
    message.extend(tag_hash);
    message.extend(tag_hash);
    message.extend(internal_key);
    bitcoin2050_primitives::Sha256::digest(&message)
}

/// The tweaked key pair that signs a key path spend.
pub(crate) fn tweaked_keypair(internal: &Keypair) -> Keypair {
    let tweak = Scalar::from_be_bytes(key_path_only_tweak(&x_only_key(internal))).unwrap();
    internal.add_xonly_tweak(&Secp256k1::new(), &tweak).unwrap()
}

/// A spend of `output` whose witness is `witness`.
pub(crate) fn spend_of(output: &TaprootOutput, witness: &[Vec<u8>]) -> CreditAndSpend {
    credit_and_spend(&output.script_pubkey(), SPENT_AMOUNT_SATS, &[], witness)
}

/// A spend of any output script with `witness`.
pub(crate) fn spend_of_script(script_pubkey: &[u8], witness: &[Vec<u8>]) -> CreditAndSpend {
    credit_and_spend(script_pubkey, SPENT_AMOUNT_SATS, &[], witness)
}

/// The BIP341 hash `pair`'s input signs with `hash_type`, for the key path or a leaf.
pub(crate) fn signature_hash(
    pair: &CreditAndSpend,
    hash_type: u8,
    annex: Option<&[u8]>,
    leaf: Option<TapscriptLeaf>,
) -> [u8; 32] {
    let digests = TransactionDigests::new(&pair.spend, &pair.spent_outputs).unwrap();
    let extension = TaprootExtension { annex, leaf };
    digests.taproot(0, hash_type, &extension).unwrap().digest
}

/// A BIP340 signature of `digest`, with the hash type byte unless `SIGHASH_DEFAULT`.
pub(crate) fn schnorr_signature(signer: &Keypair, digest: [u8; 32], hash_type: u8) -> Vec<u8> {
    let message = Message::from_digest(digest);
    let signature = Secp256k1::new().sign_schnorr_no_aux_rand(&message, signer);
    let mut encoded = signature.serialize().to_vec();
    if hash_type != SIGHASH_DEFAULT {
        encoded.push(hash_type);
    }
    encoded
}

/// The leaf data a tapscript signature signs.
pub(crate) fn signed_leaf(leaf: &Leaf, code_separator_position: u32) -> TapscriptLeaf {
    TapscriptLeaf {
        tapleaf_hash: leaf.hash(),
        code_separator_position,
    }
}

/// What a script path spend puts in its witness, top of the stack last.
#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptPathWitness {
    pub(crate) stack: Vec<Vec<u8>>,
    pub(crate) annex: Option<Vec<u8>>,
}

/// The witness of a script path spend: the stack, the leaf script, the control block,
/// then the annex if any.
pub(crate) fn script_path_witness(
    output: &TaprootOutput,
    leaf: &Leaf,
    parts: &ScriptPathWitness,
) -> Vec<Vec<u8>> {
    let mut witness = parts.stack.clone();
    witness.push(leaf.script.clone());
    witness.push(output.control_block(leaf));
    if let Some(annex) = &parts.annex {
        witness.push(annex.clone());
    }
    witness
}

/// A script path spend signed by `signers` (each signature pushed in order, the first one
/// deepest) under `hash_type`, with `extra_stack` above the signatures.
pub(crate) struct SignedScriptPath<'spend> {
    pub(crate) internal: &'spend Keypair,
    pub(crate) leaf: &'spend Leaf,
    pub(crate) signers: &'spend [&'spend Keypair],
    pub(crate) hash_type: u8,
    pub(crate) code_separator_position: u32,
    pub(crate) extra_stack: &'spend [Vec<u8>],
    pub(crate) annex: Option<&'spend [u8]>,
}

impl SignedScriptPath<'_> {
    /// The spend, its witness complete.
    pub(crate) fn spend(&self) -> CreditAndSpend {
        let output = TaprootOutput::new(self.internal, Some(self.leaf));
        let mut pair = spend_of(&output, &[]);
        let leaf_data = signed_leaf(self.leaf, self.code_separator_position);
        let digest = signature_hash(&pair, self.hash_type, self.annex, Some(leaf_data));
        let mut stack = Vec::new();
        for signer in self.signers {
            stack.push(schnorr_signature(signer, digest, self.hash_type));
        }
        stack.extend_from_slice(self.extra_stack);
        let parts = ScriptPathWitness {
            stack,
            annex: self.annex.map(<[u8]>::to_vec),
        };
        let witness = script_path_witness(&output, self.leaf, &parts);
        pair.spend.inputs[0].witness = Witness::from_items(witness);
        pair
    }
}

/// A key path spend of `internal`'s key-path-only output, signed under `hash_type`, with
/// an optional annex.
pub(crate) fn key_path_spend(
    internal: &Keypair,
    hash_type: u8,
    annex: Option<&[u8]>,
) -> CreditAndSpend {
    let output = TaprootOutput::new(internal, None);
    let mut pair = spend_of(&output, &[]);
    let digest = signature_hash(&pair, hash_type, annex, None);
    let signature = schnorr_signature(&tweaked_keypair(internal), digest, hash_type);
    let mut witness = vec![signature];
    if let Some(annex) = annex {
        witness.push(annex.to_vec());
    }
    pair.spend.inputs[0].witness = Witness::from_items(witness);
    pair
}

/// The verdict on the pair's only input.
pub(crate) fn verdict(pair: &CreditAndSpend, flags: VerificationFlags) -> Result<(), InputError> {
    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&pair.spend, &pair.spent_outputs).unwrap();
    verdict_on(&verifier, &digests, 0, flags)
}

/// The same under the rules of every block since taproot.
pub(crate) fn verdict_now(pair: &CreditAndSpend) -> Result<(), InputError> {
    verdict(pair, taproot_flags())
}

pub(crate) fn fails_with(error: ScriptError) -> Result<(), InputError> {
    Err(InputError::Script(error))
}

/// Changes the elements of the pair's witness.
pub(crate) fn edit_witness<Outcome>(
    pair: &mut CreditAndSpend,
    change: impl FnOnce(&mut Vec<Vec<u8>>) -> Outcome,
) -> Outcome {
    pair.spend.inputs[0].witness.edit(change)
}

/// The bytes a witness takes in a block: its count, then each element with its length.
pub(crate) fn serialized_witness_size(witness: &[Vec<u8>]) -> usize {
    let mut encoded = Vec::new();
    write_compact_size(&mut encoded, u64::try_from(witness.len()).unwrap());
    for element in witness {
        write_compact_size(&mut encoded, u64::try_from(element.len()).unwrap());
        encoded.extend(element);
    }
    encoded.len()
}

/// The spent output of the pair (the taproot output), for tests that rebuild it.
pub(crate) fn spent_output(pair: &CreditAndSpend) -> SpentOutput {
    pair.spent_outputs[0].clone()
}

/// An annex of `size_bytes`, its first byte the annex tag.
pub(crate) fn annex_of_size(size_bytes: usize) -> Vec<u8> {
    let mut annex = vec![0x00; size_bytes];
    annex[0] = ANNEX_TAG;
    annex
}

/// A hash used as a Merkle sibling: any 32 bytes.
pub(crate) fn sibling(repeated_byte: u8) -> Vec<u8> {
    vec![repeated_byte; 32]
}

/// The key `bytes` are the x coordinate of, if any.
pub(crate) fn parse_x_only(bytes: &[u8; 32]) -> Option<XOnlyPublicKey> {
    XOnlyPublicKey::from_slice(bytes).ok()
}
