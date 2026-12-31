// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The main stack, read by depth from its top, and the conditionals of `OP_IF`. Every access is
//! checked: an element missing is [`ScriptError::InvalidStackOperation`], never a panic.

use crate::error::ScriptError;

/// One stack element.
pub(crate) type Element = Vec<u8>;

/// The main stack. Depth 1 is the top.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Stack {
    elements: Vec<Element>,
}

impl Stack {
    pub(crate) fn from_elements(elements: Vec<Element>) -> Self {
        Self { elements }
    }

    pub(crate) fn len(&self) -> usize {
        self.elements.len()
    }

    pub(crate) fn elements(&self) -> &[Element] {
        &self.elements
    }

    pub(crate) fn push(&mut self, element: Element) {
        self.elements.push(element);
    }

    /// Fails unless the stack holds at least `count` elements.
    pub(crate) fn require(&self, count: usize) -> Result<(), ScriptError> {
        if self.elements.len() < count {
            return Err(ScriptError::InvalidStackOperation);
        }
        Ok(())
    }

    /// The position of the element at `depth`, counted from the bottom.
    fn index_of(&self, depth: usize) -> Result<usize, ScriptError> {
        let index = self.elements.len().checked_sub(depth);
        match index {
            Some(index) if depth > 0 => Ok(index),
            _ => Err(ScriptError::InvalidStackOperation),
        }
    }

    pub(crate) fn top(&self, depth: usize) -> Result<&Element, ScriptError> {
        let index = self.index_of(depth)?;
        self.elements
            .get(index)
            .ok_or(ScriptError::InvalidStackOperation)
    }

    pub(crate) fn pop(&mut self) -> Result<Element, ScriptError> {
        self.elements
            .pop()
            .ok_or(ScriptError::InvalidStackOperation)
    }

    /// Removes and returns the element at `depth`.
    pub(crate) fn remove(&mut self, depth: usize) -> Result<Element, ScriptError> {
        let index = self.index_of(depth)?;
        Ok(self.elements.remove(index))
    }

    /// Inserts `element` so that it ends at `depth`.
    pub(crate) fn insert(&mut self, depth: usize, element: Element) -> Result<(), ScriptError> {
        let index = self
            .elements
            .len()
            .checked_add(1)
            .and_then(|length_after| length_after.checked_sub(depth))
            .ok_or(ScriptError::InvalidStackOperation)?;
        self.elements.insert(index, element);
        Ok(())
    }

    /// Swaps the elements at two depths.
    pub(crate) fn swap(
        &mut self,
        first_depth: usize,
        second_depth: usize,
    ) -> Result<(), ScriptError> {
        let first_index = self.index_of(first_depth)?;
        let second_index = self.index_of(second_depth)?;
        self.elements.swap(first_index, second_index);
        Ok(())
    }

    /// Keeps the `length` deepest elements only.
    pub(crate) fn truncate(&mut self, length: usize) {
        self.elements.truncate(length);
    }
}

/// Whether the branch an `OP_IF` opens runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Branch {
    Executed,
    Skipped,
}

/// The branches open around the current instruction.
///
/// They are counted, not listed: once a branch is skipped, everything inside it is skipped too,
/// so two counts say all there is to know. A list would grow with the depth, and a script can
/// open thousands of branches.
#[derive(Debug, Clone, Default)]
pub(crate) struct Conditionals {
    /// The branches that run, from the outermost in, up to the first one skipped.
    executed: usize,
    /// The first branch skipped and those opened inside it.
    skipped: usize,
}

impl Conditionals {
    /// True when no branch is open.
    pub(crate) fn are_all_closed(&self) -> bool {
        self.executed == 0 && self.skipped == 0
    }

    /// True when the current instruction runs: no branch around it is skipped.
    pub(crate) fn are_all_executed(&self) -> bool {
        self.skipped == 0
    }

    /// Opens a branch (`OP_IF`, `OP_NOTIF`). Inside a skipped one, it is skipped whatever it is.
    pub(crate) fn open(&mut self, branch: Branch) {
        if self.are_all_executed() && branch == Branch::Executed {
            self.executed += 1;
        } else {
            self.skipped += 1;
        }
    }

    /// Closes the innermost branch (`OP_ENDIF`).
    pub(crate) fn close(&mut self) -> Result<(), ScriptError> {
        let innermost = if self.are_all_executed() {
            &mut self.executed
        } else {
            &mut self.skipped
        };
        *innermost = innermost
            .checked_sub(1)
            .ok_or(ScriptError::UnbalancedConditional)?;
        Ok(())
    }

    /// Turns the innermost branch over (`OP_ELSE`), unless a branch around it is skipped: it
    /// stays skipped then.
    pub(crate) fn switch(&mut self) -> Result<(), ScriptError> {
        let is_inside_a_skipped_branch = self.skipped > 1;
        if is_inside_a_skipped_branch {
            return Ok(());
        }
        let switched = if self.are_all_executed() {
            Branch::Skipped
        } else {
            Branch::Executed
        };
        self.close()?;
        self.open(switched);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack_of(values: &[u8]) -> Stack {
        Stack::from_elements(values.iter().map(|value| vec![*value]).collect())
    }

    #[test]
    fn passing_depth_one_is_the_top() {
        let stack = stack_of(&[1, 2, 3]);
        assert_eq!(stack.top(1), Ok(&vec![3]));
        assert_eq!(stack.top(3), Ok(&vec![1]));
    }

    #[test]
    fn breaking_a_depth_beyond_the_stack_or_zero_is_an_invalid_operation() {
        let mut stack = stack_of(&[1]);
        assert_eq!(stack.top(2), Err(ScriptError::InvalidStackOperation));
        assert_eq!(stack.top(0), Err(ScriptError::InvalidStackOperation));
        assert_eq!(stack.remove(2), Err(ScriptError::InvalidStackOperation));
        assert_eq!(stack.require(2), Err(ScriptError::InvalidStackOperation));
        assert_eq!(stack.remove(0), Err(ScriptError::InvalidStackOperation));
        assert_eq!(stack.swap(0, 1), Err(ScriptError::InvalidStackOperation));
        stack.pop().unwrap();
        assert_eq!(stack.pop(), Err(ScriptError::InvalidStackOperation));
    }

    #[test]
    fn neutral_an_else_inside_a_skipped_branch_changes_nothing() {
        let mut conditionals = Conditionals::default();
        conditionals.open(Branch::Skipped);
        conditionals.open(Branch::Executed);
        for _ in 0..3 {
            conditionals.switch().unwrap();
            assert!(!conditionals.are_all_executed());
        }
        conditionals.close().unwrap();
        conditionals.switch().unwrap();
        assert!(conditionals.are_all_executed());
    }

    #[test]
    fn inverse_insert_then_remove_at_the_same_depth_restores_the_stack() {
        let mut stack = stack_of(&[1, 2, 3]);
        stack.insert(3, vec![9]).unwrap();
        assert_eq!(stack.top(3), Ok(&vec![9]));
        assert_eq!(stack.remove(3), Ok(vec![9]));
        assert_eq!(stack, stack_of(&[1, 2, 3]));
    }

    #[test]
    fn breaking_an_else_or_an_endif_without_an_if_is_unbalanced() {
        let mut conditionals = Conditionals::default();
        let unbalanced = Err(ScriptError::UnbalancedConditional);
        assert_eq!(conditionals.close(), unbalanced);
        assert_eq!(conditionals.switch(), unbalanced);
        assert!(conditionals.are_all_closed(), "a refusal changes nothing");
    }

    /// Every sequence of eight steps, against a list of the open branches: the plain way to
    /// write the rule.
    #[test]
    fn derived_two_counts_say_as_much_as_the_list_of_the_branches() {
        const STEP_COUNT: u32 = 8;
        for sequence in 0..4_u32.pow(STEP_COUNT) {
            let mut conditionals = Conditionals::default();
            let mut listed_branches: Vec<bool> = Vec::new();
            for step in 0..STEP_COUNT {
                match (sequence >> (2 * step)) & 3 {
                    0 => {
                        conditionals.open(Branch::Executed);
                        listed_branches.push(true);
                    }
                    1 => {
                        conditionals.open(Branch::Skipped);
                        listed_branches.push(false);
                    }
                    2 => {
                        let is_closed = conditionals.close().is_ok();
                        assert_eq!(is_closed, listed_branches.pop().is_some());
                    }
                    _ => {
                        let is_switched = conditionals.switch().is_ok();
                        let innermost = listed_branches.last_mut();
                        assert_eq!(is_switched, innermost.is_some());
                        if let Some(is_executed) = innermost {
                            *is_executed = !*is_executed;
                        }
                    }
                }
                let are_all_executed = listed_branches.iter().all(|is_executed| *is_executed);
                assert_eq!(conditionals.are_all_executed(), are_all_executed);
                assert_eq!(conditionals.are_all_closed(), listed_branches.is_empty());
            }
        }
    }
}
