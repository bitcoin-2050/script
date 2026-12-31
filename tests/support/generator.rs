// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Draws for the tests, fixed by a seed: identical on every run and every machine,
//! never taken from the clock or the operating system.

#![allow(
    dead_code,
    reason = "each test file uses a different part of the support"
)]

/// `SplitMix64` (Steele, Lea and Flood, 2014): a small generator whose whole sequence is
/// fixed by its seed.
pub(crate) struct SeededGenerator {
    state: u64,
}

const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const FIRST_MIX_MULTIPLIER: u64 = 0xbf58_476d_1ce4_e5b9;
const SECOND_MIX_MULTIPLIER: u64 = 0x94d0_49bb_1331_11eb;

impl SeededGenerator {
    pub(crate) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(GOLDEN_GAMMA);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(FIRST_MIX_MULTIPLIER);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(SECOND_MIX_MULTIPLIER);
        mixed ^ (mixed >> 31)
    }

    /// A number in `0..bound`.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    /// An index in `0..length`.
    pub(crate) fn index_below(&mut self, length: usize) -> usize {
        let bound = u64::try_from(length).unwrap();
        usize::try_from(self.below(bound)).unwrap()
    }

    /// `COUNT` bytes.
    pub(crate) fn bytes<const COUNT: usize>(&mut self) -> [u8; COUNT] {
        let mut bytes = [0; COUNT];
        for byte in &mut bytes {
            *byte = self.next_u64().to_le_bytes()[0];
        }
        bytes
    }

    /// `length` bytes.
    pub(crate) fn byte_vector(&mut self, length: usize) -> Vec<u8> {
        (0..length)
            .map(|_| self.next_u64().to_le_bytes()[0])
            .collect()
    }

    /// True about one time in `one_in`.
    pub(crate) fn one_in(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}
