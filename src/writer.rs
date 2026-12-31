// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Writing a script: each number and each item in the one form that nodes relay, the shortest.

use std::error::Error;
use std::fmt;

use crate::limits::MAX_ELEMENT_BYTES;
use crate::number::encode_number;
use crate::opcode::{OP_0, OP_1, OP_1NEGATE, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use crate::operation_names::operation_named;

/// The longest item whose length is its opcode.
const MAX_DIRECT_PUSH_BYTES: u8 = 75;
/// What `OP_1NEGATE` pushes: minus one, as a script writes it.
const MINUS_ONE: u8 = 0x81;

/// Writes a script, one operation after the other.
///
/// ```
/// use bitcoin2050_script::{ScriptWriter, WriteScriptError};
///
/// /// Pays a key once the block 1,000,000 is there.
/// fn locked_until(public_key: &[u8; 33]) -> Result<Vec<u8>, WriteScriptError> {
///     let mut script = ScriptWriter::new();
///     script.number(1_000_000).operation("OP_CHECKLOCKTIMEVERIFY")?.operation("OP_DROP")?;
///     script.push(public_key)?.operation("OP_CHECKSIG")?;
///     Ok(script.into_script())
/// }
///
/// assert_eq!(locked_until(&[2; 33])?[..6], [0x03, 0x40, 0x42, 0x0f, 0xb1, 0x75]);
/// # Ok::<(), WriteScriptError>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptWriter {
    script: Vec<u8>,
}

impl ScriptWriter {
    /// An empty script.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The operation of this name, see [`operation_named`].
    ///
    /// # Errors
    ///
    /// [`WriteScriptError::UnknownOperation`], for `OP_PUSHDATA1` to `OP_PUSHDATA4` too: [`ScriptWriter::push`] writes them.
    pub fn operation(&mut self, name: &str) -> Result<&mut Self, WriteScriptError> {
        let opcode = operation_named(name);
        let opcode = opcode.filter(|opcode| !(OP_PUSHDATA1..=OP_PUSHDATA4).contains(opcode));
        self.script
            .push(opcode.ok_or_else(|| WriteScriptError::UnknownOperation {
                name: name.to_owned(),
            })?);
        Ok(self)
    }

    /// A number. Most operations read those of four bytes at most, up to 2,147,483,647 on both sides of zero; the two
    /// about time read five.
    pub fn number(&mut self, number: i64) -> &mut Self {
        // Nine bytes at most.
        self.push_short(&encode_number(number));
        self
    }

    /// Bytes to put on the stack: a key, a hash, a signature, a text.
    ///
    /// # Errors
    ///
    /// [`WriteScriptError::ItemTooLong`] above 520 bytes: no script could run it.
    pub fn push(&mut self, item: &[u8]) -> Result<&mut Self, WriteScriptError> {
        let too_long = || WriteScriptError::ItemTooLong {
            size_bytes: item.len(),
        };
        if item.len() > MAX_ELEMENT_BYTES {
            return Err(too_long());
        }
        if self.push_short(item) {
            return Ok(self);
        }
        let size_bytes = u16::try_from(item.len()).map_err(|_| too_long())?;
        if let Ok(size_byte) = u8::try_from(size_bytes) {
            self.script.extend([OP_PUSHDATA1, size_byte]);
        } else {
            self.script.push(OP_PUSHDATA2);
            self.script.extend(size_bytes.to_le_bytes());
        }
        self.script.extend_from_slice(item);
        Ok(self)
    }

    /// Writes an item of 75 bytes at most, and says whether it is one.
    fn push_short(&mut self, item: &[u8]) -> bool {
        match (item, u8::try_from(item.len())) {
            ([], _) => self.script.push(OP_0),
            ([small @ 1..=16], _) => self.script.push(OP_1.saturating_add(small - 1)),
            ([MINUS_ONE], _) => self.script.push(OP_1NEGATE),
            (_, Ok(size_byte @ ..=MAX_DIRECT_PUSH_BYTES)) => {
                self.script.push(size_byte);
                self.script.extend_from_slice(item);
            }
            _ => return false,
        }
        true
    }

    /// The script.
    #[must_use]
    pub fn into_script(self) -> Vec<u8> {
        self.script
    }
}

/// Why a script cannot be written so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteScriptError {
    /// No operation has this name.
    UnknownOperation {
        /// The name given.
        name: String,
    },
    /// An item is longer than 520 bytes.
    ItemTooLong {
        /// Its length.
        size_bytes: usize,
    },
}

impl fmt::Display for WriteScriptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteScriptError::UnknownOperation { name } => {
                write!(formatter, "no operation is called {name:?}")
            }
            WriteScriptError::ItemTooLong { size_bytes } => write!(
                formatter,
                "an item of {size_bytes} bytes: a script holds {MAX_ELEMENT_BYTES} at most"
            ),
        }
    }
}

impl Error for WriteScriptError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::number::{Minimality, OPERAND_MAX_BYTES, decode_number};
    use crate::opcode::OP_16;
    use crate::reader::{Instructions, is_minimal_push};

    fn pushed(item: &[u8]) -> Vec<u8> {
        let mut writer = ScriptWriter::new();
        writer.push(item).unwrap();
        writer.into_script()
    }

    #[test]
    fn passing_the_usual_scripts_are_written() {
        let mut to_key_hash = ScriptWriter::new();
        to_key_hash.operation("OP_DUP").unwrap();
        to_key_hash.operation("HASH160").unwrap();
        to_key_hash.push(&[7; 20]).unwrap();
        to_key_hash.operation("OP_EQUALVERIFY").unwrap();
        to_key_hash.operation("OP_CHECKSIG").unwrap();
        let by_hand = [&[0x76, 0xa9, 20][..], &[7; 20], &[0x88, 0xac]].concat();
        assert_eq!(to_key_hash.into_script(), by_hand);

        let mut numbers = ScriptWriter::new();
        numbers.number(0).number(1).number(16).number(17).number(-1);
        numbers.number(-2).number(128).number(1_000_000);
        let expected = [
            0x00, 0x51, 0x60, 1, 17, 0x4f, 1, 0x82, 2, 0x80, 0, 3, 0x40, 0x42, 0x0f,
        ];
        assert_eq!(numbers.into_script(), expected);
    }

    #[test]
    fn breaking_an_unknown_name_and_a_long_item_are_refused_and_write_nothing() {
        let mut writer = ScriptWriter::new();
        writer.number(2);
        for name in [
            "CHEKSIG",
            "checksig",
            "",
            "OP_",
            "OP_OP_DUP",
            "OP_PUSHDATA1",
            "PUSHDATA4",
        ] {
            let refused = WriteScriptError::UnknownOperation {
                name: name.to_owned(),
            };
            assert_eq!(writer.operation(name), Err(refused));
        }
        let too_long = WriteScriptError::ItemTooLong { size_bytes: 521 };
        assert_eq!(writer.push(&[0; 521]), Err(too_long));
        assert_eq!(writer.into_script(), [0x52]);
    }

    #[test]
    fn neutral_a_number_and_its_bytes_are_written_the_same() {
        for number in [
            0,
            1,
            16,
            17,
            -1,
            -127,
            -128,
            255,
            32_768,
            i64::MAX,
            i64::MIN,
        ] {
            let mut writer = ScriptWriter::new();
            writer.number(number);
            assert_eq!(
                writer.into_script(),
                pushed(&encode_number(number)),
                "{number}"
            );
        }
    }

    #[test]
    fn derived_a_refusal_is_said_in_words() {
        let unknown = WriteScriptError::UnknownOperation {
            name: "CHEKSIG".to_owned(),
        };
        assert_eq!(unknown.to_string(), "no operation is called \"CHEKSIG\"");
        let too_long = WriteScriptError::ItemTooLong { size_bytes: 600 };
        assert_eq!(
            too_long.to_string(),
            "an item of 600 bytes: a script holds 520 at most"
        );
    }

    /// Every length, on both sides of each change of form.
    #[test]
    fn inverse_every_item_is_read_back_from_its_shortest_push() {
        for size_bytes in 0..=MAX_ELEMENT_BYTES {
            let item = vec![0xa5; size_bytes];
            let script = pushed(&item);
            let instruction = Instructions::new(&script).next().unwrap().unwrap();
            assert_eq!(instruction.push_data, item);
            assert_eq!(instruction.next_position, script.len());
            assert!(is_minimal_push(&item, instruction.opcode), "{size_bytes}");
        }
    }

    /// The numbers on both sides of each change of length, and what is between them.
    #[test]
    fn inverse_every_number_is_read_back() {
        let edges = [
            0,
            1,
            16,
            17,
            127,
            128,
            255,
            256,
            32_767,
            32_768,
            8_388_607,
            8_388_608,
            i32::MAX,
        ];
        for edge in edges {
            for number in [edge, edge / 3, edge - edge / 7] {
                let number = i64::from(number);
                assert_eq!(number_read_from(&written(number)), number);
                assert_eq!(number_read_from(&written(-number)), -number);
            }
        }
    }

    fn written(number: i64) -> Vec<u8> {
        let mut writer = ScriptWriter::new();
        writer.number(number);
        writer.into_script()
    }

    fn number_read_from(script: &[u8]) -> i64 {
        match script {
            [OP_0] => 0,
            [OP_1NEGATE] => -1,
            [opcode @ OP_1..=OP_16] => i64::from(opcode - OP_1 + 1),
            [_, bytes @ ..] => {
                decode_number(bytes, Minimality::Required, OPERAND_MAX_BYTES).unwrap()
            }
            [] => panic!("nothing was written"),
        }
    }
}
