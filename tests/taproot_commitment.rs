// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a taproot output commits to, on the vectors of BIP341 (`bip341-wallet-test-vectors.json`):
//! the hashes of the leaves, the roots, the tweaks and the control blocks.

use bitcoin::hex::FromHex;
use bitcoin2050_script::{
    SignatureError, SignatureVerifier, TweakedKey,
    taproot::{
        CommitmentError, ControlBlock, merkle_root, tap_tweak, tapleaf_hash, verify_commitment,
    },
};
use serde_json::Value;

const BIP341_WALLET_VECTORS: &str = include_str!("data/bip341-wallet-test-vectors.json");

/// The script trees of the vectors, and their leaves.
const TREE_COUNT: usize = 6;
const LEAF_COUNT: usize = 12;

fn bytes(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

fn array32(hex: &str) -> [u8; 32] {
    bytes(hex).try_into().unwrap()
}

/// A leaf of a vector's script tree.
struct TreeLeaf {
    identifier: usize,
    script: Vec<u8>,
    version: u8,
}

fn collect_leaves(tree: &Value, leaves: &mut Vec<TreeLeaf>) {
    if let Some(branches) = tree.as_array() {
        for branch in branches {
            collect_leaves(branch, leaves);
        }
        return;
    }
    leaves.push(TreeLeaf {
        identifier: usize::try_from(tree["id"].as_u64().unwrap()).unwrap(),
        script: bytes(tree["script"].as_str().unwrap()),
        version: u8::try_from(tree["leafVersion"].as_u64().unwrap()).unwrap(),
    });
}

/// The vectors that have a script tree.
fn trees() -> Vec<Value> {
    let vectors: Value = serde_json::from_str(BIP341_WALLET_VECTORS).unwrap();
    vectors["scriptPubKey"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| !vector["given"]["scriptTree"].is_null())
        .cloned()
        .collect()
}

#[test]
fn passing_every_control_block_proves_its_leaf() {
    let verifier = SignatureVerifier::new();
    for vector in trees() {
        let mut leaves = Vec::new();
        collect_leaves(&vector["given"]["scriptTree"], &mut leaves);
        let output_key = array32(vector["intermediary"]["tweakedPubkey"].as_str().unwrap());
        let control_blocks = vector["expected"]["scriptPathControlBlocks"]
            .as_array()
            .unwrap();
        for leaf in &leaves {
            let control_block_bytes = bytes(control_blocks[leaf.identifier].as_str().unwrap());
            let control_block = ControlBlock::parse(&control_block_bytes).unwrap();

            let commitment =
                verify_commitment(&verifier, &control_block, &output_key, &leaf.script);

            assert!(commitment.is_ok(), "leaf {}", leaf.identifier);
        }
    }
}

#[test]
fn derived_leaf_hashes_roots_and_tweaks_equal_the_vectors() {
    let mut leaf_total = 0;
    for vector in trees() {
        let mut leaves = Vec::new();
        collect_leaves(&vector["given"]["scriptTree"], &mut leaves);
        let expected_leaf_hashes = vector["intermediary"]["leafHashes"].as_array().unwrap();
        for leaf in &leaves {
            let leaf_hash = tapleaf_hash(leaf.version, &leaf.script);
            assert_eq!(
                leaf_hash,
                array32(expected_leaf_hashes[leaf.identifier].as_str().unwrap())
            );
        }
        let internal_key = array32(vector["given"]["internalPubkey"].as_str().unwrap());
        let root = array32(vector["intermediary"]["merkleRoot"].as_str().unwrap());
        let tweak = tap_tweak(&internal_key, &root);
        assert_eq!(
            tweak,
            array32(vector["intermediary"]["tweak"].as_str().unwrap())
        );
        leaf_total += leaves.len();
    }
    assert_eq!(trees().len(), TREE_COUNT);
    assert_eq!(leaf_total, LEAF_COUNT);
}

#[test]
fn breaking_leaf_under_another_tree_does_not_commit() {
    let verifier = SignatureVerifier::new();
    let trees = trees();
    let mut leaves = Vec::new();
    collect_leaves(&trees[0]["given"]["scriptTree"], &mut leaves);
    let control_block_bytes = bytes(
        trees[0]["expected"]["scriptPathControlBlocks"][0]
            .as_str()
            .unwrap(),
    );
    let control_block = ControlBlock::parse(&control_block_bytes).unwrap();
    let other_output_key = array32(trees[1]["intermediary"]["tweakedPubkey"].as_str().unwrap());

    let commitment = verify_commitment(
        &verifier,
        &control_block,
        &other_output_key,
        &leaves[0].script,
    );

    assert_eq!(commitment, Err(CommitmentError::Mismatch));
}

#[test]
fn breaking_tweak_with_the_wrong_parity_is_a_tweak_mismatch() {
    let verifier = SignatureVerifier::new();
    let vector = &trees()[0];
    let internal_key = array32(vector["given"]["internalPubkey"].as_str().unwrap());
    let output_key = array32(vector["intermediary"]["tweakedPubkey"].as_str().unwrap());
    let tweak = array32(vector["intermediary"]["tweak"].as_str().unwrap());
    let parity_byte = bytes(
        vector["expected"]["scriptPathControlBlocks"][0]
            .as_str()
            .unwrap(),
    )[0];
    let has_odd_y = parity_byte & 1 == 1;

    let right = verifier.verify_taproot_tweak(
        &internal_key,
        TweakedKey {
            x_only_key: &output_key,
            has_odd_y,
        },
        tweak,
    );
    let wrong = verifier.verify_taproot_tweak(
        &internal_key,
        TweakedKey {
            x_only_key: &output_key,
            has_odd_y: !has_odd_y,
        },
        tweak,
    );

    assert_eq!(right, Ok(()));
    assert_eq!(wrong, Err(SignatureError::TweakMismatch));
}

/// The root computed from a leaf and its path equals the tree's root, whichever leaf.
#[test]
fn neutral_every_leaf_of_a_tree_reaches_the_same_root() {
    for vector in trees() {
        let mut leaves = Vec::new();
        collect_leaves(&vector["given"]["scriptTree"], &mut leaves);
        let expected_root = array32(vector["intermediary"]["merkleRoot"].as_str().unwrap());
        let control_blocks = vector["expected"]["scriptPathControlBlocks"]
            .as_array()
            .unwrap();
        for leaf in &leaves {
            let control_block_bytes = bytes(control_blocks[leaf.identifier].as_str().unwrap());
            let control_block = ControlBlock::parse(&control_block_bytes).unwrap();
            let leaf_hash = tapleaf_hash(leaf.version, &leaf.script);

            let root = merkle_root(leaf_hash, control_block.path);

            assert_eq!(root, expected_root);
        }
    }
}

/// Parsing a control block and reading its parts gives back its bytes.
#[test]
fn inverse_control_block_parts_rebuild_its_bytes() {
    let vector = &trees()[2];
    for control_block_hex in vector["expected"]["scriptPathControlBlocks"]
        .as_array()
        .unwrap()
    {
        let control_block_bytes = bytes(control_block_hex.as_str().unwrap());
        let control_block = ControlBlock::parse(&control_block_bytes).unwrap();

        let mut rebuilt = vec![control_block.leaf_version | u8::from(control_block.has_odd_y)];
        rebuilt.extend_from_slice(control_block.internal_key);
        rebuilt.extend_from_slice(control_block.path);

        assert_eq!(rebuilt, control_block_bytes);
    }
}
