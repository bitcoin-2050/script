// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! May this input spend that coin? Every Bitcoin script of every block, from P2PK to tapscript,
//! judged as the network judges it.
//!
//! Start with [`verify_input`]: it takes a transaction, the outputs it spends, and the rules of
//! the block that holds it ([`ScriptFlags::for_block`]). A mempool adds the rules of policy with
//! [`verify_input_with_flags`]. A wallet asks [`sighash`] what to sign, a miner [`sigops`] how many
//! signatures a transaction may check.
//!
//! The usual inputs are verified directly, the others by running their scripts: the verdict and
//! the error are the same either way. The curve itself is libsecp256k1's.
//!
//! No input or output, no clock, no randomness, no global state but tables made once. A script is
//! written by a stranger: nothing in one can make this crate panic, or reserve more memory than the
//! rules allow.

#![warn(missing_debug_implementations)]

mod checker;
mod common_form;
mod encoding;
mod error;
mod flags;
mod hashing;
mod input;
mod interpreter;
mod limits;
mod number;
mod opcode;
mod operation_names;
mod reader;
mod recent_keys;
mod rules;
pub mod sighash;
mod signature;
pub mod sigops;
mod spend;
mod stack;
mod standard_scripts;
pub mod taproot;
mod writer;

pub use checker::{
    NoTransactionChecker, SignatureChecker, SignatureVersion, TaprootSpendData,
    TransactionSignatureChecker, VerificationWork,
};
pub use common_form::{CommonFormVerdict, Coverage, Template, verify_common_form};
pub use error::{InputError, ScriptError};
pub use flags::{FlagCombinationError, VerificationFlag, VerificationFlags};
pub use input::{verify_input, verify_input_with_flags};
pub use operation_names::{operation_name, operation_named};
pub use reader::is_push_only;
pub use rules::{ScriptFlags, ScriptFlagsError, ScriptRule};
pub use sighash::{
    NegativeAmount, SpentOutput, SpentOutputRef, SpentOutputSource, SpentOutputs,
    TransactionDigests,
};
pub use signature::{
    SCHNORR_SIGNATURE_BYTES, SIGNATURE_HASH_BYTES, SignatureError, SignatureVerifier,
    TAP_TWEAK_BYTES, TweakedKey, X_ONLY_PUBLIC_KEY_BYTES,
};
pub use spend::{InputScripts, verify_script};
pub use writer::{ScriptWriter, WriteScriptError};

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
