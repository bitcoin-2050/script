// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reading a script one instruction at a time: an opcode and, for a push, its data. The data is
//! borrowed from the script, never copied, and nothing is reserved for the length a push
//! announces before the bytes are known to be there.

use crate::opcode::{
    OP_0, OP_16, OP_EQUAL, OP_HASH160, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, small_number,
};

/// One instruction of a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Instruction<'script> {
    /// The opcode byte.
    pub(crate) opcode: u8,
    /// The data a push opcode carries; empty for any other opcode.
    pub(crate) push_data: &'script [u8],
    /// Where the next instruction starts.
    pub(crate) next_position: usize,
}

impl Instruction<'_> {
    /// True for the opcodes that carry data: `OP_0`, the direct pushes and `OP_PUSHDATA1` to
    /// `OP_PUSHDATA4`.
    pub(crate) fn is_data_push(&self) -> bool {
        self.opcode <= OP_PUSHDATA4
    }
}

/// A push that announces more data than the script still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CutPush {
    /// Where reading stops: after the length of the push, or after its opcode when the length
    /// itself is cut. A legacy signature signs the script up to there.
    pub(crate) stop_position: usize,
}

/// The instruction at `position`, `None` at the end of the script.
fn read_instruction(script: &[u8], position: usize) -> Option<Result<Instruction<'_>, CutPush>> {
    let opcode = *script.get(position)?;
    let after_opcode = position.checked_add(1)?;
    if opcode > OP_PUSHDATA4 {
        return Some(Ok(Instruction {
            opcode,
            push_data: &[],
            next_position: after_opcode,
        }));
    }
    let Some((data_length, data_start)) = read_push_length(script, opcode, after_opcode) else {
        return Some(Err(CutPush {
            stop_position: after_opcode,
        }));
    };
    let data_end = data_start.saturating_add(data_length);
    let Some(push_data) = script.get(data_start..data_end) else {
        return Some(Err(CutPush {
            stop_position: data_start,
        }));
    };
    Some(Ok(Instruction {
        opcode,
        push_data,
        next_position: data_end,
    }))
}

/// The length a push opcode announces and where its data starts, `None` when the bytes of the
/// length are cut.
fn read_push_length(script: &[u8], opcode: u8, after_opcode: usize) -> Option<(usize, usize)> {
    let length_field_bytes = match opcode {
        OP_PUSHDATA1 => 1,
        OP_PUSHDATA2 => 2,
        OP_PUSHDATA4 => 4,
        _ => return Some((usize::from(opcode), after_opcode)),
    };
    let data_start = after_opcode.checked_add(length_field_bytes)?;
    let length_field = script.get(after_opcode..data_start)?;
    let mut little_endian = [0; 4];
    little_endian
        .get_mut(..length_field_bytes)?
        .copy_from_slice(length_field);
    let data_length = usize::try_from(u32::from_le_bytes(little_endian)).ok()?;
    Some((data_length, data_start))
}

/// The instructions of a script, up to its end or to the first push that is cut.
#[derive(Debug, Clone)]
pub(crate) struct Instructions<'script> {
    script: &'script [u8],
    position: usize,
}

impl<'script> Instructions<'script> {
    pub(crate) fn new(script: &'script [u8]) -> Self {
        Self::starting_at(script, 0)
    }

    /// The instructions from `position` on.
    pub(crate) fn starting_at(script: &'script [u8], position: usize) -> Self {
        Self { script, position }
    }

    /// Where the next instruction would start.
    pub(crate) fn position(&self) -> usize {
        self.position
    }

    /// The bytes not read yet.
    pub(crate) fn unread(&self) -> &'script [u8] {
        self.script.get(self.position..).unwrap_or_default()
    }
}

impl<'script> Iterator for Instructions<'script> {
    type Item = Result<Instruction<'script>, CutPush>;

    fn next(&mut self) -> Option<Self::Item> {
        let read = read_instruction(self.script, self.position)?;
        self.position = match read {
            Ok(instruction) => instruction.next_position,
            // Nothing can be read after a cut push.
            Err(_) => self.script.len(),
        };
        Some(read)
    }
}

/// True when every instruction of `script` reads, and pushes data or a small number.
///
/// `OP_RESERVED` counts as a push, although running it fails: the rule only looks at the value
/// of each opcode (BIP16).
#[must_use]
pub fn is_push_only(script: &[u8]) -> bool {
    for instruction in Instructions::new(script) {
        let Ok(instruction) = instruction else {
            return false;
        };
        if instruction.opcode > OP_16 {
            return false;
        }
    }
    true
}

/// A witness program (BIP141): the version, 0 to 16, and the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessProgram<'script> {
    pub(crate) version: u8,
    pub(crate) program: &'script [u8],
}

/// The sizes a witness program may have (BIP141).
const MIN_WITNESS_PROGRAM_BYTES: usize = 2;
const MAX_WITNESS_PROGRAM_BYTES: usize = 40;

/// The witness program `script` is, when it is exactly a version opcode and one direct push of 2
/// to 40 bytes (BIP141).
pub(crate) fn witness_program(script: &[u8]) -> Option<WitnessProgram<'_>> {
    let [version_opcode, push_length, program @ ..] = script else {
        return None;
    };
    let has_program_size =
        (MIN_WITNESS_PROGRAM_BYTES..=MAX_WITNESS_PROGRAM_BYTES).contains(&program.len());
    if !has_program_size || usize::from(*push_length) != program.len() {
        return None;
    }
    let version = if *version_opcode == OP_0 {
        0
    } else {
        small_number(*version_opcode)?
    };
    Some(WitnessProgram { version, program })
}

/// The size of the hash in a P2SH script, and the opcode that pushes it.
const SCRIPT_HASH_BYTES: usize = 20;
const SCRIPT_HASH_PUSH: u8 = 0x14;

/// The hash `script` asks for, when it is exactly `OP_HASH160 <20 bytes> OP_EQUAL` (BIP16).
pub(crate) fn pay_to_script_hash(script: &[u8]) -> Option<&[u8; SCRIPT_HASH_BYTES]> {
    let [OP_HASH160, SCRIPT_HASH_PUSH, script_hash @ .., OP_EQUAL] = script else {
        return None;
    };
    script_hash.try_into().ok()
}

/// The most bytes a push takes before its data: the opcode and a length of four bytes.
const MAX_PUSH_HEADER_BYTES: usize = 5;

/// `data` pushed with the shortest push opcode for its length: `OP_0` for no data at all.
pub(crate) fn push_encoding(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(data.len().saturating_add(MAX_PUSH_HEADER_BYTES));
    match u8::try_from(data.len()) {
        // Below 76, the opcode is the length.
        Ok(direct_length) if direct_length < OP_PUSHDATA1 => encoded.push(direct_length),
        Ok(length) => encoded.extend([OP_PUSHDATA1, length]),
        Err(_) => encode_long_push_header(data.len(), &mut encoded),
    }
    encoded.extend_from_slice(data);
    encoded
}

/// The opcode and the length of a push of 256 bytes or more.
fn encode_long_push_header(length: usize, encoded: &mut Vec<u8>) {
    if let Ok(length) = u16::try_from(length) {
        encoded.push(OP_PUSHDATA2);
        encoded.extend(length.to_le_bytes());
        return;
    }
    // No script comes near 4 GiB: a length that did not fit would be saturated, so that it never
    // passes for a shorter one.
    let length = u32::try_from(length).unwrap_or(u32::MAX);
    encoded.push(OP_PUSHDATA4);
    encoded.extend(length.to_le_bytes());
}

/// True when `opcode` is the shortest way to push `data` (BIP62, rule 3).
pub(crate) fn is_minimal_push(data: &[u8], opcode: u8) -> bool {
    // One byte of 1 to 16, or 0x81 for minus one, has an opcode of its own.
    if let [1..=16 | 0x81] = data {
        return false;
    }
    push_encoding(data).first() == Some(&opcode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_instruction(script: &[u8]) -> Result<Instruction<'_>, CutPush> {
        read_instruction(script, 0).unwrap()
    }

    #[test]
    fn passing_each_push_form_gives_its_data() {
        let script = [
            0x02,
            0xaa,
            0xbb,
            OP_PUSHDATA1,
            0x01,
            0xcc,
            OP_PUSHDATA2,
            0x01,
            0x00,
            0xdd,
        ];
        let data: Vec<&[u8]> = Instructions::new(&script)
            .map(|instruction| instruction.unwrap().push_data)
            .collect();
        assert_eq!(data, [&[0xaa, 0xbb][..], &[0xcc], &[0xdd]]);
    }

    #[test]
    fn breaking_a_cut_push_stops_after_the_part_of_its_length_that_reads() {
        for (script, stop_position) in [
            (&[0x02, 0xaa][..], 1),
            (&[OP_PUSHDATA1], 1),
            (&[OP_PUSHDATA1, 0x02, 0xaa], 2),
            (&[OP_PUSHDATA2, 0x01], 1),
            (&[OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff], 5),
        ] {
            assert_eq!(
                first_instruction(script),
                Err(CutPush { stop_position }),
                "{script:?}"
            );
        }
    }

    #[test]
    fn breaking_nothing_is_read_after_a_cut_push() {
        let mut instructions = Instructions::new(&[0x76, 0x05, 0xaa]);
        assert!(instructions.next().unwrap().is_ok());
        assert_eq!(instructions.next(), Some(Err(CutPush { stop_position: 2 })));
        assert_eq!(instructions.next(), None);
        assert_eq!(instructions.unread(), &[] as &[u8]);
    }

    #[test]
    fn neutral_a_non_push_opcode_carries_no_data() {
        let instruction = first_instruction(&[0x76, 0x02]).unwrap();
        assert_eq!(instruction.push_data, &[] as &[u8]);
        assert_eq!(instruction.next_position, 1);
        assert!(!instruction.is_data_push());
    }

    #[test]
    fn inverse_push_encoding_reads_back_as_the_same_data() {
        for length in [0, 1, 75, 76, 255, 256, 520, 70_000] {
            let data = vec![0x42; length];
            let encoded = push_encoding(&data);
            let instruction = first_instruction(&encoded).unwrap();
            assert_eq!(instruction.push_data, &data[..], "{length}");
            assert_eq!(instruction.next_position, encoded.len());
            assert!(is_minimal_push(&data, instruction.opcode), "{length}");
        }
    }

    #[test]
    fn derived_push_encoding_uses_the_shortest_opcode() {
        assert_eq!(push_encoding(&[]), [OP_0]);
        assert_eq!(push_encoding(&[0x07; 75]).first(), Some(&75));
        assert_eq!(
            push_encoding(&[0x07; 76]).get(..2),
            Some(&[OP_PUSHDATA1, 76][..])
        );
        assert_eq!(
            push_encoding(&[0x07; 256]).get(..3),
            Some(&[OP_PUSHDATA2, 0, 1][..])
        );
    }

    /// The last byte of a script belongs to its last instruction, and nothing comes after it.
    #[test]
    fn derived_reading_a_whole_script_ends_cleanly() {
        let mut instructions = Instructions::new(&[0x51, 0x01, 0xaa, 0xac]);

        let read = instructions.by_ref().flatten().count();

        assert_eq!(read, 3);
        assert_eq!(instructions.position(), 4);
        assert_eq!(instructions.unread(), &[] as &[u8]);
        assert_eq!(instructions.next(), None);
    }

    #[test]
    fn derived_only_the_shortest_push_is_minimal() {
        assert!(is_minimal_push(&[], OP_0));
        assert!(!is_minimal_push(&[], OP_PUSHDATA1));
        assert!(!is_minimal_push(&[0x05], 0x01));
        assert!(!is_minimal_push(&[0x81], 0x01));
        assert!(is_minimal_push(&[0x11], 0x01));
        assert!(!is_minimal_push(&[0x42; 10], OP_PUSHDATA1));
        assert!(is_minimal_push(&[0x42; 76], OP_PUSHDATA1));
        assert!(is_minimal_push(&[0x42; 256], OP_PUSHDATA2));
    }

    #[test]
    fn derived_a_witness_program_is_a_version_and_one_push_of_2_to_40_bytes() {
        let mut version_zero = vec![OP_0, 20];
        version_zero.extend([0x42; 20]);
        let program = witness_program(&version_zero).unwrap();
        assert_eq!((program.version, program.program.len()), (0, 20));
        version_zero.push(0x00);
        assert_eq!(witness_program(&version_zero), None, "a byte too many");

        let mut version_sixteen = vec![OP_16, 2, 0x4e, 0x73];
        assert_eq!(witness_program(&version_sixteen).unwrap().version, 16);
        version_sixteen[1] = 3;
        assert_eq!(witness_program(&version_sixteen), None);
        assert_eq!(witness_program(&[0x4f, 2, 0, 0]), None);

        for (program_bytes, is_program) in [(1, false), (2, true), (40, true), (41, false)] {
            let mut script = vec![OP_16, u8::try_from(program_bytes).unwrap()];
            script.resize(program_bytes + 2, 0x42);
            assert_eq!(
                witness_program(&script).is_some(),
                is_program,
                "{program_bytes}"
            );
        }
    }

    /// Scripts that nodes check themselves against: how each starts, how many zeros follow, and the version of the program, if it is one.
    const KNOWN_PROGRAMS: [(&[u8], usize, Option<u8>); 14] = [
        (&[OP_0, 2, 42, 18], 0, Some(0)),
        (&[OP_0, 20], 20, Some(0)),
        (&[OP_0, 32], 32, Some(0)),
        (&[0x51, 32], 32, Some(1)),
        (&[0x55, 32], 32, Some(5)),
        (&[OP_16, 40], 40, Some(16)),
        // No script at all, a negative version, a program too short or too long.
        (&[], 0, None),
        (&[0x4f, 10], 10, None),
        (&[OP_0, 1], 1, None),
        (&[OP_0, 41], 41, None),
        // An operation between the version and the program.
        (&[OP_0, 0x61, 10], 10, None),
        // A program pushed the long way.
        (&[OP_0, OP_PUSHDATA1, 32], 32, None),
        (&[OP_0, OP_PUSHDATA2, 32, 0], 32, None),
        (&[OP_0, 0x4e, 32, 0, 0, 0], 32, None),
    ];

    #[test]
    fn breaking_every_known_script_is_a_witness_program_or_is_none() {
        for (start, zero_count, version) in KNOWN_PROGRAMS {
            let mut script = start.to_vec();
            script.resize(start.len() + zero_count, 0);
            let read = witness_program(&script);
            assert_eq!(read.map(|program| program.version), version, "{start:?}");
            if let Some(program) = read {
                assert_eq!(program.program, &script[2..]);
            }
        }
    }

    /// The longest item that two bytes of length can say.
    #[test]
    fn derived_an_item_of_65535_bytes_is_pushed_with_two_bytes_of_length() {
        let item = vec![0x42; 65_535];
        assert!(is_minimal_push(&item, OP_PUSHDATA2));
        assert!(!is_minimal_push(&item, 0x4e));
    }

    #[test]
    fn derived_a_pay_to_script_hash_script_is_exactly_23_bytes() {
        let mut script = vec![OP_HASH160, SCRIPT_HASH_PUSH];
        script.extend([0x42; 20]);
        script.push(OP_EQUAL);
        assert_eq!(pay_to_script_hash(&script), Some(&[0x42; 20]));
        script.insert(2, 0x42);
        assert_eq!(pay_to_script_hash(&script), None);
    }
}
