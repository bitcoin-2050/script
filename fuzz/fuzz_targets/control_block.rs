// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The control block of a taproot spend, from any bytes: one that reads has 33 bytes and whole
//! nodes, at most 128 of them, and its parts give its bytes back.

#![no_main]

use bitcoin2050_script::taproot::{
    CONTROL_BLOCK_BASE_BYTES, CONTROL_BLOCK_MAX_BYTES, CONTROL_BLOCK_NODE_BYTES, ControlBlock,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(control_block) = ControlBlock::parse(bytes) else {
        return;
    };
    assert!(bytes.len() <= CONTROL_BLOCK_MAX_BYTES);
    assert_eq!(
        bytes.len(),
        CONTROL_BLOCK_BASE_BYTES + control_block.path.len()
    );
    assert_eq!(control_block.path.len() % CONTROL_BLOCK_NODE_BYTES, 0);

    let mut rebuilt = vec![control_block.leaf_version | u8::from(control_block.has_odd_y)];
    rebuilt.extend_from_slice(control_block.internal_key);
    rebuilt.extend_from_slice(control_block.path);
    assert_eq!(rebuilt, bytes);
});
