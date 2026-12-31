// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Taproot spends (BIP341): the key path, and the script path down to its leaf, which is read in
//! `tapscript.rs`.

use super::tapscript::match_leaf;
use super::{CommonSpend, Coverage, Outcome, Template};
use crate::checker::{SignatureChecker, TaprootSpendData};
use crate::error::ScriptError;
use crate::limits::{MAX_ELEMENT_BYTES, MAX_STACK_ELEMENTS};
use crate::sighash::{TapscriptLeaf, annex_hash};
use crate::signature::X_ONLY_PUBLIC_KEY_BYTES;
use crate::taproot::{ControlBlock, TAPSCRIPT_LEAF_VERSION, annex_at_the_end, verify_commitment};

/// The parts of a script path spend.
struct ScriptPathSpend<'witness> {
    output_key: &'witness [u8; X_ONLY_PUBLIC_KEY_BYTES],
    script: &'witness [u8],
    control_block: &'witness [u8],
    stack: &'witness [&'witness [u8]],
    annex_hash: Option<[u8; 32]>,
}

impl CommonSpend<'_> {
    /// The annex set apart, one element is the key path, more a script path.
    pub(super) fn verify_taproot(&self, output_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES]) -> Outcome {
        let witness_items: Vec<&[u8]> = self.input.witness.items().collect();
        let annex = annex_at_the_end(witness_items.len(), witness_items.last().copied());
        let annex_hash = annex.map(annex_hash);
        let stack = match witness_items.as_slice() {
            [stack @ .., _annex] if annex.is_some() => stack,
            stack => stack,
        };
        match stack {
            [] => Ok(Coverage::NotCovered),
            [signature] => {
                let key_path = TaprootSpendData {
                    annex_hash,
                    leaf: None,
                };
                self.checker
                    .check_schnorr_signature(signature, output_key, &key_path)?;
                Ok(Coverage::Verified(Template::SchnorrKeyPath))
            }
            [stack @ .., script, control_block] => self.verify_script_path(&ScriptPathSpend {
                output_key,
                script,
                control_block,
                stack,
                annex_hash,
            }),
        }
    }

    fn verify_script_path(&self, spend: &ScriptPathSpend<'_>) -> Outcome {
        let control_block = ControlBlock::parse(spend.control_block)?;
        let tapleaf_hash = verify_commitment(
            self.verifier,
            &control_block,
            spend.output_key,
            spend.script,
        )?;
        if control_block.leaf_version != TAPSCRIPT_LEAF_VERSION {
            return Ok(Coverage::NotCovered);
        }
        let Some(form) = match_leaf(spend.script) else {
            return Ok(Coverage::NotCovered);
        };
        // The height of the stack is checked before the size of its elements, and again after
        // every instruction: a leaf of 1,000 keys fails as soon as its first key is pushed,
        // before any signature.
        if spend.stack.len() > MAX_STACK_ELEMENTS {
            return Err(ScriptError::StackSize);
        }
        let has_one_element_per_signature = spend.stack.len() == form.signature_count();
        let has_bounded_elements = spend
            .stack
            .iter()
            .all(|element| element.len() <= MAX_ELEMENT_BYTES);
        if !has_one_element_per_signature || !has_bounded_elements {
            return Ok(Coverage::NotCovered);
        }
        if form.peak_stack_height() > MAX_STACK_ELEMENTS {
            return Err(ScriptError::StackSize);
        }
        let leaf_spend = TaprootSpendData {
            annex_hash: spend.annex_hash,
            leaf: Some(TapscriptLeaf {
                tapleaf_hash,
                code_separator_position: TapscriptLeaf::NO_CODE_SEPARATOR,
            }),
        };
        self.run_leaf(&form, spend.stack, &leaf_spend)
    }
}
