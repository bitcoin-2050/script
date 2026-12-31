// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Running a script, one instruction after the other: legacy, witness version 0 or tapscript.
//!
//! The rules on each instruction are checked in this order, which decides the error a failing
//! script reports:
//!
//! 1. the instruction reads (`BAD_OPCODE` for a push cut by the end);
//! 2. its push has at most 520 bytes (`PUSH_SIZE`), executed or not;
//! 3. before tapscript, above `OP_16` it counts towards the 201 operations (`OP_COUNT`),
//!    executed or not;
//! 4. it is not disabled (`DISABLED_OPCODE`), executed or not;
//! 5. it is no `OP_CODESEPARATOR` in a legacy script under `CONST_SCRIPTCODE`, executed or not;
//! 6. it runs if its branch runs, or if it is one of `OP_IF` to `OP_ENDIF`;
//! 7. the stack and the alternate stack hold at most 1,000 elements (`STACK_SIZE`).
//!
//! Before tapscript, a script has at most 10,000 bytes (`SCRIPT_SIZE`). Tapscript (BIP342) has
//! neither that limit nor the count of operations. No `OP_SUCCESSx` ever gets here: the script
//! that holds one is valid without running ([`find_op_success`]). All fifteen disabled opcodes
//! are among them.

mod arithmetic;
mod hashing;
mod locks;
mod signatures;
mod stack_operations;
mod tapscript;

pub(crate) use tapscript::{
    OpSuccessScan, TapscriptLeafContext, ValidationBudget, find_op_success,
};

use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;

use crate::checker::SignatureChecker;
use crate::error::ScriptError;
use crate::flags::{VerificationFlag, VerificationFlags};
use crate::limits::{MAX_COUNTED_OPERATIONS, MAX_ELEMENT_BYTES, MAX_STACK_ELEMENTS};
use crate::number::{Minimality, boolean_element, cast_to_bool, encode_number};
use crate::opcode::{OP_16, OP_CODESEPARATOR, Operation, Outcome};
use crate::reader::{Instruction, Instructions, is_minimal_push};
use crate::sighash::TapscriptLeaf;
use crate::stack::{Branch, Conditionals, Element, Stack};

/// The kind of script that runs. A tapscript comes with what its signatures sign beyond the
/// transaction, and with its validation weight budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptVersion {
    /// Scripts before segwit and P2SH redeem scripts.
    Legacy,
    /// Witness version 0 scripts (BIP141, BIP143).
    WitnessV0,
    /// Tapscript leaves (BIP342).
    Tapscript(TapscriptLeafContext),
}

impl ScriptVersion {
    /// Before tapscript, scripts are bounded in size and operations.
    fn has_size_and_operation_limits(self) -> bool {
        match self {
            ScriptVersion::Legacy | ScriptVersion::WitnessV0 => true,
            ScriptVersion::Tapscript(_) => false,
        }
    }
}

/// What a script runs under: its flags, the transaction's checker, its version.
pub(crate) struct EvaluationContext<'context, Checker: SignatureChecker> {
    pub(crate) flags: VerificationFlags,
    pub(crate) checker: &'context Checker,
    pub(crate) version: ScriptVersion,
}

/// Runs `script` on `stack`.
///
/// # Errors
///
/// The first [`ScriptError`] met.
pub(crate) fn eval_script<Checker: SignatureChecker>(
    stack: &mut Stack,
    script: &[u8],
    context: &EvaluationContext<'_, Checker>,
) -> Result<(), ScriptError> {
    let has_limits = context.version.has_size_and_operation_limits();
    if has_limits && script.len() > MAX_SCRIPT_SIZE_BYTES {
        return Err(ScriptError::ScriptSize);
    }
    let mut execution = Execution::new(stack, script, context);
    for instruction in Instructions::new(script) {
        let instruction = instruction.map_err(|_cut_push| ScriptError::BadOpcode)?;
        execution.step(&instruction)?;
        execution.opcode_position = execution.opcode_position.saturating_add(1);
    }
    if !execution.conditionals.are_all_closed() {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

/// The state of one run of a script.
struct Execution<'run, 'context, Checker: SignatureChecker> {
    stack: &'run mut Stack,
    script: &'run [u8],
    context: &'run EvaluationContext<'context, Checker>,
    alternate_stack: Vec<Element>,
    conditionals: Conditionals,
    counted_operations: usize,
    /// Where the script code signed by a signature starts: after the last executed
    /// `OP_CODESEPARATOR`.
    script_code_start: usize,
    /// The position of the current instruction, counted from 0.
    opcode_position: u32,
    /// The position of the last executed `OP_CODESEPARATOR`, which BIP342 signatures sign.
    code_separator_position: u32,
    /// What is left of the tapscript's validation weight budget; spent by tapscript
    /// signature checks only.
    validation_budget: ValidationBudget,
}

impl<'run, 'context, Checker: SignatureChecker> Execution<'run, 'context, Checker> {
    fn new(
        stack: &'run mut Stack,
        script: &'run [u8],
        context: &'run EvaluationContext<'context, Checker>,
    ) -> Self {
        Self {
            stack,
            script,
            context,
            alternate_stack: Vec::new(),
            conditionals: Conditionals::default(),
            counted_operations: 0,
            script_code_start: 0,
            opcode_position: 0,
            code_separator_position: TapscriptLeaf::NO_CODE_SEPARATOR,
            validation_budget: ValidationBudget::starting_for(context.version),
        }
    }

    fn has_flag(&self, flag: VerificationFlag) -> bool {
        self.context.flags.contains(flag)
    }

    /// Whether numbers and pushes must be minimal (MINIMALDATA).
    fn minimality(&self) -> Minimality {
        if self.has_flag(VerificationFlag::MinimalData) {
            Minimality::Required
        } else {
            Minimality::NotRequired
        }
    }

    /// One instruction, with every check of the module's list in order.
    fn step(&mut self, instruction: &Instruction<'_>) -> Result<(), ScriptError> {
        if instruction.push_data.len() > MAX_ELEMENT_BYTES {
            return Err(ScriptError::PushSize);
        }
        let has_limits = self.context.version.has_size_and_operation_limits();
        if has_limits && instruction.opcode > OP_16 {
            self.count_operations(1)?;
        }
        let operation = self.decode(instruction.opcode);
        if operation == Operation::Disabled {
            return Err(ScriptError::DisabledOpcode);
        }
        let is_legacy = self.context.version == ScriptVersion::Legacy;
        if instruction.opcode == OP_CODESEPARATOR
            && is_legacy
            && self.has_flag(VerificationFlag::ConstScriptCode)
        {
            return Err(ScriptError::OpCodeSeparator);
        }
        let is_executing = self.conditionals.are_all_executed();
        if is_executing || operation.runs_when_unexecuted() {
            self.execute(operation, instruction, is_executing)?;
        }
        let element_count = self.stack.len() + self.alternate_stack.len();
        if element_count > MAX_STACK_ELEMENTS {
            return Err(ScriptError::StackSize);
        }
        Ok(())
    }

    /// The operation of `opcode` under the script's version.
    fn decode(&self, opcode: u8) -> Operation {
        match self.context.version {
            ScriptVersion::Legacy | ScriptVersion::WitnessV0 => Operation::decode(opcode),
            ScriptVersion::Tapscript(_) => Operation::decode_in_tapscript(opcode),
        }
    }

    /// Adds `count` to the counted operations (a multisig adds its keys).
    fn count_operations(&mut self, count: usize) -> Result<(), ScriptError> {
        self.counted_operations = self.counted_operations.saturating_add(count);
        if self.counted_operations > MAX_COUNTED_OPERATIONS {
            return Err(ScriptError::OpCount);
        }
        Ok(())
    }

    fn execute(
        &mut self,
        operation: Operation,
        instruction: &Instruction<'_>,
        is_executing: bool,
    ) -> Result<(), ScriptError> {
        match operation {
            Operation::PushData => self.push_data(instruction),
            Operation::PushNumber(number) => {
                self.stack.push(encode_number(number));
                Ok(())
            }
            Operation::Nop => Ok(()),
            Operation::UpgradableNop => self.upgradable_nop(),
            Operation::CheckLockTimeVerify => self.check_lock_time_verify(),
            Operation::CheckSequenceVerify => self.check_sequence_verify(),
            Operation::BeginIf => self.open_conditional(is_executing, Branch::Executed),
            Operation::BeginNotIf => self.open_conditional(is_executing, Branch::Skipped),
            Operation::Else => self.conditionals.switch(),
            Operation::EndIf => self.conditionals.close(),
            Operation::Verify => self.verify_top(ScriptError::Verify),
            Operation::Return => Err(ScriptError::OpReturn),
            Operation::Stack(stack_operation) => self.execute_stack_operation(stack_operation),
            Operation::Equal(outcome) => self.equal(outcome),
            Operation::Unary(unary_operation) => self.execute_unary(unary_operation),
            Operation::Binary(binary_operation) => self.execute_binary(binary_operation),
            Operation::Within => self.within(),
            Operation::Hash(function) => self.hash_top(function),
            Operation::CodeSeparator => {
                self.script_code_start = instruction.next_position;
                self.code_separator_position = self.opcode_position;
                Ok(())
            }
            Operation::CheckSignature(outcome) => self.check_signature(outcome),
            Operation::CheckSignatureAdd => self.check_signature_add(),
            Operation::CheckMultiSignature(outcome) => self.check_multi_signature(outcome),
            Operation::Disabled | Operation::InvalidEvenUnexecuted | Operation::Invalid => {
                Err(ScriptError::BadOpcode)
            }
        }
    }

    fn push_data(&mut self, instruction: &Instruction<'_>) -> Result<(), ScriptError> {
        let requires_minimal = self.minimality() == Minimality::Required;
        if requires_minimal && !is_minimal_push(instruction.push_data, instruction.opcode) {
            return Err(ScriptError::MinimalData);
        }
        self.stack.push(instruction.push_data.to_vec());
        Ok(())
    }

    fn upgradable_nop(&self) -> Result<(), ScriptError> {
        if self.has_flag(VerificationFlag::DiscourageUpgradableNops) {
            return Err(ScriptError::DiscourageUpgradableNops);
        }
        Ok(())
    }

    /// `OP_IF` (`branch_when_true` executed) or `OP_NOTIF` (skipped): in a running
    /// branch, pops the condition; in a skipped one, opens a skipped branch.
    fn open_conditional(
        &mut self,
        is_executing: bool,
        branch_when_true: Branch,
    ) -> Result<(), ScriptError> {
        if !is_executing {
            self.conditionals.open(Branch::Skipped);
            return Ok(());
        }
        self.stack.require(1)?;
        let condition = self.stack.top(1)?;
        self.check_minimal_if(condition)?;
        let is_true = cast_to_bool(condition);
        let branch = match (is_true, branch_when_true) {
            (true, branch) => branch,
            (false, Branch::Executed) => Branch::Skipped,
            (false, Branch::Skipped) => Branch::Executed,
        };
        self.stack.pop()?;
        self.conditionals.open(branch);
        Ok(())
    }

    /// The condition is empty or `[1]`: a consensus rule in tapscript (BIP342,
    /// `TAPSCRIPT_MINIMALIF`), the MINIMALIF policy rule in witness version 0, no rule in
    /// legacy scripts.
    fn check_minimal_if(&self, condition: &[u8]) -> Result<(), ScriptError> {
        let error = match self.context.version {
            ScriptVersion::Tapscript(_) => ScriptError::TapscriptMinimalIf,
            ScriptVersion::WitnessV0 if self.has_flag(VerificationFlag::MinimalIf) => {
                ScriptError::MinimalIf
            }
            ScriptVersion::WitnessV0 | ScriptVersion::Legacy => return Ok(()),
        };
        match condition {
            [] | [1] => Ok(()),
            _ => Err(error),
        }
    }

    /// `OP_VERIFY` and the opcodes that end in `VERIFY`: drops a true top, fails with `error` on false.
    fn verify_top(&mut self, error: ScriptError) -> Result<(), ScriptError> {
        self.stack.require(1)?;
        if !cast_to_bool(self.stack.top(1)?) {
            return Err(error);
        }
        self.stack.pop()?;
        Ok(())
    }

    /// Pushes `value`, then applies `outcome`: an opcode that ends in `VERIFY` requires it true.
    fn push_outcome(
        &mut self,
        value: bool,
        outcome: Outcome,
        error: ScriptError,
    ) -> Result<(), ScriptError> {
        self.stack.push(boolean_element(value));
        match outcome {
            Outcome::Push => Ok(()),
            Outcome::Verify => self.verify_top(error),
        }
    }

    fn equal(&mut self, outcome: Outcome) -> Result<(), ScriptError> {
        self.stack.require(2)?;
        let is_equal = self.stack.top(2)? == self.stack.top(1)?;
        self.stack.pop()?;
        self.stack.pop()?;
        self.push_outcome(is_equal, outcome, ScriptError::EqualVerify)
    }
}
