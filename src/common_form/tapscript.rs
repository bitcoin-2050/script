// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The tapscript leaves verified directly (BIP342), five of them.
//!
//! What a tapscript must respect, and why each leaf does:
//!
//! - before it runs: no leaf holds an `OP_SUCCESSx`, and each reads to its end; the witness stack
//!   holds at most 1,000 elements of 520 bytes, which the caller checks;
//! - while it runs: every push has at most 520 bytes, executed or not ([`match_leaf`]); the input
//!   of `OP_IF` is empty or `0x01`, since `OP_FALSE` or `OP_CHECKSIG` made it; the stack never
//!   holds more than [`LeafForm::peak_stack_height`] elements, which the caller checks; the
//!   numbers compared come from earlier opcodes, in their shortest form;
//! - its signatures: an empty one is false and free; any other spends 50 units of the validation
//!   weight budget, which never runs out here: each adds at least 65 bytes to the witness, and
//!   the budget is the size of the witness plus 50; every key has 32 bytes, so none is a kind of
//!   key to come;
//! - after it ran: exactly one element is left, and it is true ([`CommonSpend::run_leaf`]).

use super::{CommonSpend, Coverage, Outcome, Template};
use crate::checker::{SignatureChecker, TaprootSpendData};
use crate::error::ScriptError;
use crate::limits::MAX_ELEMENT_BYTES;
use crate::number::cast_to_bool;
use crate::opcode::{
    OP_0, OP_1NEGATE, OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_ENDIF,
    OP_GREATERTHANOREQUAL, OP_IF, OP_NUMEQUAL, small_number,
};
use crate::reader::{Instruction, Instructions};
use crate::signature::X_ONLY_PUBLIC_KEY_BYTES;

/// The direct push of a 32-byte key.
const KEY_PUSH: u8 = 0x20;

/// A 32-byte tapscript key.
type LeafKey<'script> = &'script [u8; X_ONLY_PUBLIC_KEY_BYTES];

/// How a threshold leaf compares the number of valid signatures with its threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ThresholdComparison {
    /// `OP_NUMEQUAL`: exactly the threshold.
    Equal,
    /// `OP_GREATERTHANOREQUAL`: at least the threshold.
    AtLeast,
}

/// The leaves verified here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LeafForm<'script> {
    /// `<key> OP_CHECKSIG`.
    SingleKey(LeafKey<'script>),
    /// `<key> OP_CHECKSIG OP_FALSE OP_IF <pushes> OP_ENDIF`: the envelope never runs.
    Envelope(LeafKey<'script>),
    /// `<key> OP_CHECKSIG OP_IF <data> OP_ENDIF`: the data is left on the stack.
    Commitment {
        key: LeafKey<'script>,
        committed: &'script [u8],
    },
    /// `<key> OP_CHECKSIGVERIFY ... <key> OP_CHECKSIG`: every key signs.
    AllKeys(Vec<LeafKey<'script>>),
    /// `<key> OP_CHECKSIG <key> OP_CHECKSIGADD ... <m> OP_NUMEQUAL` (or
    /// `OP_GREATERTHANOREQUAL`).
    Threshold {
        keys: Vec<LeafKey<'script>>,
        threshold: u8,
        comparison: ThresholdComparison,
    },
}

impl LeafForm<'_> {
    /// The template name reported for this leaf.
    pub(super) fn template(&self) -> Template {
        match self {
            LeafForm::SingleKey(_) => Template::TapscriptSingleKey,
            LeafForm::Envelope(_) => Template::TapscriptEnvelope,
            LeafForm::Commitment { .. } => Template::TapscriptCommitment,
            LeafForm::AllKeys(_) => Template::TapscriptAllKeys,
            LeafForm::Threshold { .. } => Template::TapscriptThreshold,
        }
    }

    /// How many elements the leaf takes from the witness stack.
    pub(super) fn signature_count(&self) -> usize {
        match self {
            LeafForm::SingleKey(_) | LeafForm::Envelope(_) | LeafForm::Commitment { .. } => 1,
            LeafForm::AllKeys(keys) | LeafForm::Threshold { keys, .. } => keys.len(),
        }
    }

    /// The most elements the stack holds while the leaf runs on its signatures: every
    /// form starts by pushing its first key on top of all of them, and never climbs
    /// higher afterwards.
    ///
    /// - single key, envelope, commitment: one signature and the key make two;
    ///   `OP_CHECKSIG` leaves one, and the envelope's `OP_FALSE` or the committed data
    ///   climbs back to two at most;
    /// - all keys: each `OP_CHECKSIGVERIFY` takes a signature and a key off before the
    ///   next key is pushed;
    /// - threshold: `OP_CHECKSIG` leaves its result in place of the first signature and
    ///   key, then each `OP_CHECKSIGADD` takes three elements off and pushes one.
    pub(super) fn peak_stack_height(&self) -> usize {
        const FIRST_KEY_ELEMENT: usize = 1;
        self.signature_count() + FIRST_KEY_ELEMENT
    }
}

/// The next instruction, when it pushes a key.
fn next_key<'script>(instructions: &mut Instructions<'script>) -> Option<LeafKey<'script>> {
    let instruction = instructions.next()?.ok()?;
    if instruction.opcode != KEY_PUSH {
        return None;
    }
    instruction.push_data.try_into().ok()
}

/// The opcode of the next instruction.
fn next_opcode(instructions: &mut Instructions<'_>) -> Option<u8> {
    let instruction = instructions.next()?.ok()?;
    Some(instruction.opcode)
}

/// The leaf `script` is, `None` when it is none of the five.
pub(super) fn match_leaf(script: &[u8]) -> Option<LeafForm<'_>> {
    let mut instructions = Instructions::new(script);
    let first_key = next_key(&mut instructions)?;
    match next_opcode(&mut instructions)? {
        OP_CHECKSIG => match_after_checksig(first_key, instructions),
        OP_CHECKSIGVERIFY => match_all_keys(first_key, instructions),
        _ => None,
    }
}

/// The leaves that start with `<key> OP_CHECKSIG`, from what follows.
fn match_after_checksig<'script>(
    key: LeafKey<'script>,
    instructions: Instructions<'script>,
) -> Option<LeafForm<'script>> {
    match instructions.unread() {
        [] => Some(LeafForm::SingleKey(key)),
        [OP_0, OP_IF, pushes @ .., OP_ENDIF] => {
            is_unexecuted_push_sequence(pushes).then_some(LeafForm::Envelope(key))
        }
        [OP_IF, push @ .., OP_ENDIF] => {
            let committed = single_data_push(push)?;
            Some(LeafForm::Commitment { key, committed })
        }
        _ => match_threshold(key, instructions),
    }
}

/// The data of exactly one push of data, within the element size limit.
fn single_data_push(script: &[u8]) -> Option<&[u8]> {
    let mut instructions = Instructions::new(script);
    let push = instructions.next()?.ok()?;
    if !instructions.unread().is_empty() || !is_bounded_data_push(&push) {
        return None;
    }
    Some(push.push_data)
}

fn is_bounded_data_push(instruction: &Instruction<'_>) -> bool {
    instruction.is_data_push() && instruction.push_data.len() <= MAX_ELEMENT_BYTES
}

/// `(<key> OP_CHECKSIGVERIFY)* <key> OP_CHECKSIG`, after the first key and its opcode.
fn match_all_keys<'script>(
    first_key: LeafKey<'script>,
    mut instructions: Instructions<'script>,
) -> Option<LeafForm<'script>> {
    let mut keys = vec![first_key];
    loop {
        keys.push(next_key(&mut instructions)?);
        match next_opcode(&mut instructions)? {
            OP_CHECKSIGVERIFY => {}
            OP_CHECKSIG if instructions.unread().is_empty() => {
                return Some(LeafForm::AllKeys(keys));
            }
            _ => return None,
        }
    }
}

/// `(<key> OP_CHECKSIGADD)+ <m> OP_NUMEQUAL`, or `OP_GREATERTHANOREQUAL`, after the first
/// `<key> OP_CHECKSIG`.
fn match_threshold<'script>(
    first_key: LeafKey<'script>,
    mut instructions: Instructions<'script>,
) -> Option<LeafForm<'script>> {
    let mut keys = vec![first_key];
    while instructions.unread().first() == Some(&KEY_PUSH) {
        keys.push(next_key(&mut instructions)?);
        if next_opcode(&mut instructions)? != OP_CHECKSIGADD {
            return None;
        }
    }
    let [threshold_opcode, comparison_opcode] = instructions.unread() else {
        return None;
    };
    let threshold = small_number(*threshold_opcode)?;
    let comparison = match *comparison_opcode {
        OP_NUMEQUAL => ThresholdComparison::Equal,
        OP_GREATERTHANOREQUAL => ThresholdComparison::AtLeast,
        _ => return None,
    };
    if keys.len() < 2 {
        return None;
    }
    Some(LeafForm::Threshold {
        keys,
        threshold,
        comparison,
    })
}

/// Pushes only, each within the element size limit: it holds for every push, even in a branch
/// that does not run.
fn is_unexecuted_push_sequence(script: &[u8]) -> bool {
    Instructions::new(script).all(|instruction| {
        instruction.is_ok_and(|instruction| {
            let pushes_a_number =
                instruction.opcode == OP_1NEGATE || small_number(instruction.opcode).is_some();
            pushes_a_number || is_bounded_data_push(&instruction)
        })
    })
}

impl CommonSpend<'_> {
    /// Runs `form` on `stack`, the witness elements below the script, the first one pushed
    /// first: exactly one per key, or the leaf is the interpreter's.
    pub(super) fn run_leaf(
        &self,
        form: &LeafForm<'_>,
        stack: &[&[u8]],
        spend: &TaprootSpendData,
    ) -> Outcome {
        if stack.len() != form.signature_count() {
            return Ok(Coverage::NotCovered);
        }
        let checks = LeafChecks {
            checker: &self.checker,
            spend,
            stack,
        };
        match form {
            LeafForm::SingleKey(key) | LeafForm::Envelope(key) => checks.run_single_key(key)?,
            LeafForm::Commitment { key, committed } => checks.run_commitment(key, committed)?,
            LeafForm::AllKeys(keys) => checks.run_all_keys(keys)?,
            LeafForm::Threshold {
                keys,
                threshold,
                comparison,
            } => checks.run_threshold(keys, *threshold, *comparison)?,
        }
        Ok(Coverage::Verified(form.template()))
    }
}

/// What every signature check of one leaf shares.
struct LeafChecks<'check, Checker: SignatureChecker> {
    checker: &'check Checker,
    spend: &'check TaprootSpendData,
    /// One signature per key. The first key takes the top element, the last one pushed.
    stack: &'check [&'check [u8]],
}

impl<Checker: SignatureChecker> LeafChecks<'_, Checker> {
    /// One signature check (BIP342): an empty signature is false, any other must verify.
    fn has_signed(&self, signature: &[u8], key: LeafKey<'_>) -> Result<bool, ScriptError> {
        if signature.is_empty() {
            return Ok(false);
        }
        self.checker
            .check_schnorr_signature(signature, key, self.spend)?;
        Ok(true)
    }

    /// `<key> OP_CHECKSIG`: a check that fails leaves false.
    fn run_single_key(&self, key: LeafKey<'_>) -> Result<(), ScriptError> {
        self.run_all_keys(&[key])
    }

    /// `<key> OP_CHECKSIG OP_IF <data> OP_ENDIF`: a check that fails skips the push, and leaves
    /// nothing; one that succeeds leaves the data, which must read as true.
    fn run_commitment(&self, key: LeafKey<'_>, committed: &[u8]) -> Result<(), ScriptError> {
        // One element, as `run_leaf` made sure.
        let [signature] = self.stack else {
            return Err(ScriptError::CleanStack);
        };
        if !self.has_signed(signature, key)? {
            return Err(ScriptError::CleanStack);
        }
        if !cast_to_bool(committed) {
            return Err(ScriptError::EvalFalse);
        }
        Ok(())
    }

    /// Every key signs: `OP_CHECKSIGVERIFY` for all but the last, `OP_CHECKSIG` for the last,
    /// which leaves false when it fails.
    fn run_all_keys(&self, keys: &[LeafKey<'_>]) -> Result<(), ScriptError> {
        let last_position = keys.len().saturating_sub(1);
        for (position, (key, signature)) in keys.iter().zip(self.stack.iter().rev()).enumerate() {
            if self.has_signed(signature, key)? {
                continue;
            }
            if position == last_position {
                return Err(ScriptError::EvalFalse);
            }
            return Err(ScriptError::CheckSigVerify);
        }
        Ok(())
    }

    /// `OP_CHECKSIG`, then each `OP_CHECKSIGADD`, count the valid signatures; the count is then
    /// compared with the threshold.
    fn run_threshold(
        &self,
        keys: &[LeafKey<'_>],
        threshold: u8,
        comparison: ThresholdComparison,
    ) -> Result<(), ScriptError> {
        let mut valid_count = 0_usize;
        for (key, signature) in keys.iter().zip(self.stack.iter().rev()) {
            if self.has_signed(signature, key)? {
                valid_count += 1;
            }
        }
        let threshold = usize::from(threshold);
        let is_met = match comparison {
            ThresholdComparison::Equal => valid_count == threshold,
            ThresholdComparison::AtLeast => valid_count >= threshold,
        };
        if !is_met {
            return Err(ScriptError::EvalFalse);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{OP_1, OP_EQUAL, OP_PUSHDATA2, OP_RESERVED};

    const KEY: [u8; 32] = [0x79; 32];

    fn key_push() -> Vec<u8> {
        let mut script = vec![KEY_PUSH];
        script.extend_from_slice(&KEY);
        script
    }

    fn with_opcodes(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn passing_every_form_is_read() {
        let key = key_push();
        let single = with_opcodes(&[&key, &[OP_CHECKSIG]]);
        let envelope = with_opcodes(&[&key, &[OP_CHECKSIG, OP_0, OP_IF, 0x01, 0xaa, OP_ENDIF]]);
        let commitment = with_opcodes(&[&key, &[OP_CHECKSIG, OP_IF, 0x01, 0xaa, OP_ENDIF]]);
        let all_keys = with_opcodes(&[&key, &[OP_CHECKSIGVERIFY], &key, &[OP_CHECKSIG]]);
        let threshold = with_opcodes(&[
            &key,
            &[OP_CHECKSIG],
            &key,
            &[OP_CHECKSIGADD],
            &key,
            &[OP_CHECKSIGADD, OP_1 + 1, OP_NUMEQUAL],
        ]);

        let templates: Vec<Option<Template>> = [single, envelope, commitment, all_keys, threshold]
            .iter()
            .map(|script| match_leaf(script).map(|form| form.template()))
            .collect();

        assert_eq!(
            templates,
            [
                Some(Template::TapscriptSingleKey),
                Some(Template::TapscriptEnvelope),
                Some(Template::TapscriptCommitment),
                Some(Template::TapscriptAllKeys),
                Some(Template::TapscriptThreshold),
            ]
        );
    }

    #[test]
    fn breaking_push_above_the_element_limit_leaves_the_envelope_to_the_interpreter() {
        let mut pushes = vec![OP_PUSHDATA2];
        pushes.extend_from_slice(&521_u16.to_le_bytes());
        pushes.resize(pushes.len() + 521, 0x00);
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG, OP_0, OP_IF],
            &pushes,
            &[OP_ENDIF],
        ]);

        assert_eq!(match_leaf(&script), None);
    }

    #[test]
    fn breaking_op_success_inside_the_envelope_is_not_read() {
        // `OP_RESERVED` is an `OP_SUCCESSx` in tapscript.
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG, OP_0, OP_IF, OP_RESERVED, OP_ENDIF],
        ]);

        assert_eq!(match_leaf(&script), None);
    }

    #[test]
    fn breaking_a_threshold_with_another_comparison_is_not_read() {
        // `OP_EQUAL` would compare bytes, not numbers.
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG],
            &key_push(),
            &[OP_CHECKSIGADD, OP_1, OP_EQUAL],
        ]);

        assert_eq!(match_leaf(&script), None);
    }

    #[test]
    fn neutral_trailing_opcode_after_the_last_checksig_is_not_read() {
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIGVERIFY],
            &key_push(),
            &[OP_CHECKSIG, OP_1],
        ]);

        assert_eq!(match_leaf(&script), None);
    }

    #[test]
    fn inverse_signature_count_follows_the_number_of_keys() {
        let mut script = key_push();
        script.push(OP_CHECKSIG);
        for _ in 0..4 {
            script.extend(key_push());
            script.push(OP_CHECKSIGADD);
        }
        script.extend_from_slice(&[OP_1 + 2, OP_GREATERTHANOREQUAL]);

        let form = match_leaf(&script).unwrap();

        assert_eq!(form.signature_count(), 5);
    }

    /// The first key goes on top of every signature: the stack never climbs higher.
    #[test]
    fn derived_peak_stack_height_is_the_signatures_and_the_first_key() {
        let single = with_opcodes(&[&key_push(), &[OP_CHECKSIG]]);
        let envelope = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG, OP_0, OP_IF, 0x01, 0xaa, OP_ENDIF],
        ]);
        let mut five_keys = key_push();
        five_keys.push(OP_CHECKSIG);
        for _ in 0..4 {
            five_keys.extend(key_push());
            five_keys.push(OP_CHECKSIGADD);
        }
        five_keys.extend_from_slice(&[OP_1, OP_NUMEQUAL]);

        let peaks: Vec<usize> = [single, envelope, five_keys]
            .iter()
            .map(|script| match_leaf(script).unwrap().peak_stack_height())
            .collect();

        assert_eq!(peaks, [2, 2, 6]);
    }

    #[test]
    fn derived_commitment_keeps_the_committed_data() {
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG, OP_IF, 0x02, 0xbe, 0xef, OP_ENDIF],
        ]);

        let form = match_leaf(&script).unwrap();

        assert_eq!(
            form,
            LeafForm::Commitment {
                key: &KEY,
                committed: &[0xbe, 0xef],
            }
        );
    }

    /// Two keys are the fewest of a threshold.
    #[test]
    fn passing_a_threshold_of_two_keys_is_a_form() {
        let script = with_opcodes(&[
            &key_push(),
            &[OP_CHECKSIG],
            &key_push(),
            &[OP_CHECKSIGADD, OP_1, OP_NUMEQUAL],
        ]);

        let Some(LeafForm::Threshold {
            keys, threshold, ..
        }) = match_leaf(&script)
        else {
            panic!("not a threshold");
        };
        assert_eq!((keys.len(), threshold), (2, 1));
    }

    /// A commitment holds one push of data: two are none, and an opcode that pushes no data neither.
    #[test]
    fn breaking_a_commitment_of_two_pushes_or_of_no_data_is_no_form() {
        let leaf = |committed: &[u8]| {
            let head = [&key_push()[..], &[OP_CHECKSIG, OP_IF]].concat();
            with_opcodes(&[&head, committed, &[OP_ENDIF]])
        };
        let one_push = leaf(&[2, 0xaa, 0xbb]);
        let two_pushes = leaf(&[1, 0xaa, 1, 0xbb]);
        let no_data = leaf(&[OP_RESERVED]);

        assert!(matches!(
            match_leaf(&one_push),
            Some(LeafForm::Commitment {
                committed: [0xaa, 0xbb],
                ..
            })
        ));
        assert!(match_leaf(&two_pushes).is_none());
        assert!(match_leaf(&no_data).is_none());
    }
}
