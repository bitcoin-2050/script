// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a script is, read from its bytes: the usual output scripts, the witness programs and the
//! `m`-of-`n` multisig script.

use crate::encoding::{COMPRESSED_KEY_BYTES, UNCOMPRESSED_KEY_BYTES};
use crate::hashing::{DIGEST_BYTES, HASH160_BYTES};
use crate::opcode::{
    OP_CHECKMULTISIG, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, small_number,
};
use crate::reader::{
    Instructions, WitnessProgram, pay_to_script_hash, push_encoding, witness_program,
};
use crate::signature::X_ONLY_PUBLIC_KEY_BYTES;

/// The witness version of taproot (BIP341), and of pay-to-anchor.
pub(crate) const TAPROOT_WITNESS_VERSION: u8 = 1;
/// The program of pay-to-anchor, which spells "fees" in an address.
pub(crate) const PAY_TO_ANCHOR_PROGRAM: [u8; 2] = [0x4e, 0x73];
/// The direct push of a 20-byte hash.
const HASH_PUSH: u8 = 0x14;

/// True for the program of pay-to-anchor: anyone can spend it, to pay for the transaction that
/// holds it.
pub(crate) fn is_pay_to_anchor(program: WitnessProgram<'_>) -> bool {
    program.version == TAPROOT_WITNESS_VERSION && program.program == PAY_TO_ANCHOR_PROGRAM
}

/// `OP_DUP OP_HASH160 <key hash> OP_EQUALVERIFY OP_CHECKSIG`: a P2PKH output, and what a P2WPKH
/// program runs and signs (BIP141, BIP143).
pub(crate) fn pay_to_key_hash_script(key_hash: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_DUP, OP_HASH160];
    script.extend(push_encoding(key_hash));
    script.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
    script
}

/// A standard `m`-of-`n` multisig script: `OP_m <key>... OP_n OP_CHECKMULTISIG`, with keys of
/// 33 or 65 bytes and `1 <= m <= n <= 16`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MultisigScript<'script> {
    pub(crate) required_signatures: usize,
    pub(crate) public_keys: Vec<&'script [u8]>,
}

/// What a script is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScriptForm<'script> {
    /// `<key> OP_CHECKSIG`.
    PublicKey(&'script [u8]),
    /// `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`.
    PublicKeyHash(&'script [u8; HASH160_BYTES]),
    /// `OP_HASH160 <20 bytes> OP_EQUAL` (BIP16).
    ScriptHash(&'script [u8; HASH160_BYTES]),
    /// Witness version 0 with a 20-byte program.
    WitnessKeyHash(&'script [u8; HASH160_BYTES]),
    /// Witness version 0 with a 32-byte program.
    WitnessScriptHash(&'script [u8; DIGEST_BYTES]),
    /// Witness version 1 with a 32-byte program (BIP341).
    Taproot(&'script [u8; X_ONLY_PUBLIC_KEY_BYTES]),
    /// Witness version 1 with the program `4e73`.
    PayToAnchor,
    /// A standard multisig script.
    Multisig(MultisigScript<'script>),
    /// Anything else, other witness programs included.
    Other,
}

/// Reads what `script` is.
pub(crate) fn classify_script(script: &[u8]) -> ScriptForm<'_> {
    if let Some(program) = witness_program(script) {
        return classify_program(program);
    }
    if let Some(script_hash) = pay_to_script_hash(script) {
        return ScriptForm::ScriptHash(script_hash);
    }
    if let Some(key_hash) = pay_to_key_hash(script) {
        return ScriptForm::PublicKeyHash(key_hash);
    }
    if let Some(public_key) = pay_to_public_key(script) {
        return ScriptForm::PublicKey(public_key);
    }
    if let Some(multisig) = parse_multisig(script) {
        return ScriptForm::Multisig(multisig);
    }
    ScriptForm::Other
}

fn classify_program(program: WitnessProgram<'_>) -> ScriptForm<'_> {
    if is_pay_to_anchor(program) {
        return ScriptForm::PayToAnchor;
    }
    if program.version == 0
        && let Ok(key_hash) = program.program.try_into()
    {
        return ScriptForm::WitnessKeyHash(key_hash);
    }
    let Ok(long_program) = <&[u8; DIGEST_BYTES]>::try_from(program.program) else {
        return ScriptForm::Other;
    };
    match program.version {
        0 => ScriptForm::WitnessScriptHash(long_program),
        TAPROOT_WITNESS_VERSION => ScriptForm::Taproot(long_program),
        _ => ScriptForm::Other,
    }
}

/// The key hash of `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`.
fn pay_to_key_hash(script: &[u8]) -> Option<&[u8; HASH160_BYTES]> {
    let [
        OP_DUP,
        OP_HASH160,
        HASH_PUSH,
        key_hash @ ..,
        OP_EQUALVERIFY,
        OP_CHECKSIG,
    ] = script
    else {
        return None;
    };
    key_hash.try_into().ok()
}

/// True for the two sizes a whole public key has.
fn has_key_size(public_key: &[u8]) -> bool {
    public_key.len() == COMPRESSED_KEY_BYTES || public_key.len() == UNCOMPRESSED_KEY_BYTES
}

/// The key of `<33 or 65 bytes> OP_CHECKSIG`.
fn pay_to_public_key(script: &[u8]) -> Option<&[u8]> {
    let [push_length, public_key @ .., OP_CHECKSIG] = script else {
        return None;
    };
    if !has_key_size(public_key) || usize::from(*push_length) != public_key.len() {
        return None;
    }
    Some(public_key)
}

/// `OP_m <key>... OP_n OP_CHECKMULTISIG`, read instruction by instruction.
fn parse_multisig(script: &[u8]) -> Option<MultisigScript<'_>> {
    let mut instructions = Instructions::new(script);
    let first = instructions.next()?.ok()?;
    let required_signatures = usize::from(small_number(first.opcode)?);
    let mut public_keys = Vec::new();
    loop {
        let instruction = instructions.next()?.ok()?;
        if let Some(key_count) = small_number(instruction.opcode) {
            let is_last = instructions.unread() == [OP_CHECKMULTISIG];
            let is_consistent = usize::from(key_count) == public_keys.len()
                && required_signatures <= public_keys.len();
            if !is_last || !is_consistent {
                return None;
            }
            return Some(MultisigScript {
                required_signatures,
                public_keys,
            });
        }
        let public_key = instruction.push_data;
        // A direct push only: its opcode is the size of the key.
        if !has_key_size(public_key) || usize::from(instruction.opcode) != public_key.len() {
            return None;
        }
        public_keys.push(public_key);
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;

    use super::*;
    use crate::limits::{MAX_COUNTED_OPERATIONS, MAX_MULTISIG_KEYS};
    use crate::opcode::{OP_0, OP_1, OP_16, OP_PUSHDATA1};

    fn multisig_script(required: u8, keys: &[[u8; 33]]) -> Vec<u8> {
        let mut script = vec![OP_1 + required - 1];
        for key in keys {
            script.push(33);
            script.extend_from_slice(key);
        }
        script.push(OP_1 + u8::try_from(keys.len()).unwrap() - 1);
        script.push(OP_CHECKMULTISIG);
        script
    }

    #[test]
    fn passing_standard_outputs_are_recognised() {
        let mut taproot = vec![OP_1, 0x20];
        taproot.extend_from_slice(&[0x07; 32]);
        let mut witness_key_hash = vec![OP_0, 0x14];
        witness_key_hash.extend_from_slice(&[0x07; 20]);
        let mut witness_script_hash = vec![OP_0, 0x20];
        witness_script_hash.extend_from_slice(&[0x07; 32]);

        assert_eq!(classify_script(&taproot), ScriptForm::Taproot(&[0x07; 32]));
        assert_eq!(
            classify_script(&witness_key_hash),
            ScriptForm::WitnessKeyHash(&[0x07; 20])
        );
        assert_eq!(
            classify_script(&witness_script_hash),
            ScriptForm::WitnessScriptHash(&[0x07; 32])
        );
        assert_eq!(
            classify_script(&[OP_1, 0x02, 0x4e, 0x73]),
            ScriptForm::PayToAnchor
        );
    }

    #[test]
    fn passing_a_two_of_three_multisig_is_read() {
        let keys = [[0x02; 33], [0x03; 33], [0x02; 33]];
        let script = multisig_script(2, &keys);

        let multisig = parse_multisig(&script).unwrap();

        assert_eq!(multisig.required_signatures, 2);
        assert_eq!(
            multisig.public_keys,
            [&[0x02; 33][..], &[0x03; 33], &[0x02; 33]]
        );
    }

    #[test]
    fn breaking_a_multisig_that_needs_more_signatures_than_keys_is_not_standard() {
        assert_eq!(parse_multisig(&multisig_script(2, &[[0x02; 33]])), None);
    }

    #[test]
    fn breaking_a_witness_program_with_a_trailing_byte_is_not_a_program() {
        let mut script = vec![OP_0, 0x14];
        script.extend_from_slice(&[0x07; 20]);
        script.push(0x00);
        assert_eq!(classify_script(&script), ScriptForm::Other);
    }

    /// The size alone never says what a program is: the version does.
    #[test]
    fn neutral_a_known_size_under_another_version_is_nothing_known() {
        for version_opcode in [OP_1 + 1, OP_16] {
            for program_bytes in [2_u8, 20, 32] {
                let mut script = vec![version_opcode, program_bytes];
                script.resize(usize::from(program_bytes) + 2, 0x07);
                assert_eq!(classify_script(&script), ScriptForm::Other);
            }
        }
        let mut twenty_bytes_of_version_one = vec![OP_1, 0x14];
        twenty_bytes_of_version_one.extend_from_slice(&[0x07; 20]);
        let read = classify_script(&twenty_bytes_of_version_one);
        assert_eq!(read, ScriptForm::Other);
    }

    #[test]
    fn inverse_a_key_hash_script_is_read_back_as_its_hash() {
        let key_hash = [0x5c; 20];
        assert_eq!(
            classify_script(&pay_to_key_hash_script(&key_hash)),
            ScriptForm::PublicKeyHash(&key_hash)
        );
    }

    /// The largest multisig read here, 16 uncompressed keys, stays far within the limits of a
    /// script: no spend of one can break a limit that the direct verification does not check.
    #[test]
    fn derived_the_largest_standard_multisig_is_within_the_limits_of_scripts() {
        let mut script = vec![OP_16];
        for _ in 0..16 {
            script.push(65);
            script.extend_from_slice(&[0x04; 65]);
        }
        script.extend_from_slice(&[OP_16, OP_CHECKMULTISIG]);

        let multisig = parse_multisig(&script).unwrap();
        // `OP_CHECKMULTISIG` counts for itself and for each of its keys.
        let counted_operations = 1 + multisig.public_keys.len();

        assert_eq!(multisig.public_keys.len(), 16);
        assert!(script.len() <= MAX_SCRIPT_SIZE_BYTES);
        assert!(counted_operations <= MAX_COUNTED_OPERATIONS);
        assert!(multisig.public_keys.len() <= MAX_MULTISIG_KEYS);
    }

    /// Two ways to be no multisig, each alone enough: a count that is not that of the keys, and
    /// something after the count that is not the opcode.
    #[test]
    fn breaking_a_wrong_count_or_a_wrong_end_alone_is_no_multisig() {
        let good = multisig_script(1, &[[0x02; 33], [0x03; 33]]);
        let count_position = good.len() - 2;
        let mut wrong_count = good.clone();
        wrong_count[count_position] = OP_1 + 2;
        let mut wrong_end = good.clone();
        wrong_end.push(OP_CHECKMULTISIG);

        assert!(parse_multisig(&good).is_some());
        assert!(parse_multisig(&wrong_count).is_none());
        assert!(parse_multisig(&wrong_end).is_none());
    }

    /// A key is of a size that keys have, and pushed directly: each fault alone is enough.
    #[test]
    fn breaking_a_key_of_another_size_or_pushed_another_way_is_no_multisig() {
        let with_key_push =
            |key_push: &[u8]| [&[OP_1][..], key_push, &[OP_1, OP_CHECKMULTISIG]].concat();
        let direct = [&[33][..], &[0x02; 33]].concat();
        let of_another_size = [&[20][..], &[0x02; 20]].concat();
        let pushed_with_its_length = [&[OP_PUSHDATA1, 33][..], &[0x02; 33]].concat();

        assert!(parse_multisig(&with_key_push(&direct)).is_some());
        assert!(parse_multisig(&with_key_push(&of_another_size)).is_none());
        assert!(parse_multisig(&with_key_push(&pushed_with_its_length)).is_none());
    }
}
