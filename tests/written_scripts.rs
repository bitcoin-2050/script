// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What `ScriptWriter` writes is what the test vectors of every node mean by the same words: the vectors are read with
//! a table of names of their own.

#[path = "support/script_text.rs"]
mod script_text;

use bitcoin2050_script::{ScriptWriter, WriteScriptError, operation_name};
use script_text::parse_script;

/// `OP_NOP` to `OP_CHECKSIGADD`: every operation that the vectors call by its name.
const NAMED_OPERATIONS: std::ops::RangeInclusive<u8> = 0x61..=0xba;

#[test]
fn derived_every_operation_has_the_name_of_the_vectors() {
    for opcode in NAMED_OPERATIONS {
        let name = operation_name(opcode).unwrap();
        assert_eq!(parse_script(name), [opcode], "{name}");
    }
}

#[test]
fn derived_a_script_is_the_same_from_the_writer_and_from_the_vectors()
-> Result<(), WriteScriptError> {
    let quoted =
        "a-text-of-more-than-seventy-five-bytes-whose-length-is-then-written-apart-on-one-byte";
    let mut writer = ScriptWriter::new();
    writer.number(100).operation("CHECKLOCKTIMEVERIFY")?;
    writer.operation("OP_DROP")?.push(quoted.as_bytes())?;
    writer.operation("SHA256")?.number(-1).operation("EQUAL")?;
    writer.number(16).number(17).number(-32_768);
    let words = format!("100 CHECKLOCKTIMEVERIFY DROP '{quoted}' SHA256 -1 EQUAL 16 17 -32768");
    assert_eq!(writer.into_script(), parse_script(&words));
    Ok(())
}
