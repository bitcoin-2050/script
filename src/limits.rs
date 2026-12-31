// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sizes and counts a script may not exceed. BIP342 lists them, to say which ones tapscript
//! keeps ("Resource limits").

/// The largest element a script may push, or a witness may hold.
pub(crate) const MAX_ELEMENT_BYTES: usize = 520;
/// The most elements on the stack and the alternate stack together, after any instruction.
pub(crate) const MAX_STACK_ELEMENTS: usize = 1_000;
/// The most instructions above `OP_16` in a script, before tapscript; each key of an
/// `OP_CHECKMULTISIG` counts as one more.
pub(crate) const MAX_COUNTED_OPERATIONS: usize = 201;
/// The most keys of an `OP_CHECKMULTISIG`.
pub(crate) const MAX_MULTISIG_KEYS: usize = 20;
