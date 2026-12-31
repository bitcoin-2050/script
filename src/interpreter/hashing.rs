// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hash opcodes.

use bitcoin2050_primitives::{Hash256, Sha256, ripemd160, sha1};

use super::Execution;
use crate::checker::SignatureChecker;
use crate::error::ScriptError;
use crate::hashing::hash160;
use crate::opcode::HashFunction;

fn digest_of(function: HashFunction, data: &[u8]) -> Vec<u8> {
    match function {
        HashFunction::Ripemd160 => ripemd160(data).to_vec(),
        HashFunction::Sha1 => sha1(data).to_vec(),
        HashFunction::Sha256 => Sha256::digest(data).to_vec(),
        HashFunction::Hash160 => hash160(data).to_vec(),
        HashFunction::Hash256 => Hash256::double_sha256(data).as_bytes().to_vec(),
    }
}

impl<Checker: SignatureChecker> Execution<'_, '_, Checker> {
    /// Replaces the top element by its hash.
    pub(super) fn hash_top(&mut self, function: HashFunction) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        let digest = digest_of(function, self.stack.top(1)?);
        self.stack.pop()?;
        self.stack.push(digest);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        for byte in bytes {
            write!(text, "{byte:02x}").unwrap();
        }
        text
    }

    #[test]
    fn passing_each_hash_of_the_empty_string_is_the_published_one() {
        let expected = [
            (
                HashFunction::Ripemd160,
                "9c1185a5c5e9fc54612808977ee8f548b2258d31",
            ),
            (
                HashFunction::Sha1,
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            ),
            (
                HashFunction::Sha256,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                HashFunction::Hash160,
                "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
            ),
            (
                HashFunction::Hash256,
                "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
            ),
        ];
        for (function, digest_hex) in expected {
            assert_eq!(
                hex_of(&digest_of(function, &[])),
                digest_hex,
                "{function:?}"
            );
        }
    }
}
