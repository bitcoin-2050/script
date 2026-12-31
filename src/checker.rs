// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a script asks of the transaction that spends its coin: a signature check, a lock time, a
//! relative lock.

use std::cell::{Cell, OnceCell, RefCell};

use bitcoin2050_consensus::{LOCKTIME_THRESHOLD, SEQUENCE_FINAL};
use bitcoin2050_primitives::{Transaction, TransactionInput};

use crate::encoding::has_valid_key_size;
use crate::error::{InputError, ScriptError};
use crate::sighash::{
    CachedSignatureHash, SIGHASH_DEFAULT, SignatureHash, SignatureHashError, SignatureMessageCache,
    TaprootInputDigests, TapscriptLeaf, TransactionDigests,
};
use crate::signature::{
    SCHNORR_SIGNATURE_BYTES, SignatureError, SignatureVerifier, X_ONLY_PUBLIC_KEY_BYTES,
};

/// Which signature hash an ECDSA signature signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVersion {
    /// Scripts before segwit and P2SH redeem scripts: the legacy hash, the signature itself
    /// taken out of the script first.
    Legacy,
    /// Witness version 0 scripts: the BIP143 hash, which signs the amount.
    WitnessV0,
}

/// What a script asks of the transaction that spends its coin.
///
/// [`TransactionSignatureChecker`] answers for a real transaction. Write your own to judge a
/// script on something else. **The two locks are asked about only with their flags**: without them, a lock
/// is an operation that does nothing, as before BIP65 and BIP112, and a rule with a date lets everyone
/// through on any day.
pub trait SignatureChecker {
    /// True if `signature` (DER, then the hash type byte) signs the transaction for
    /// `public_key` with `script_code`. False for any malformed key or signature.
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool;

    /// True if the transaction satisfies the absolute lock `required_lock_time`
    /// (BIP65), already known not to be negative. Asked only with
    /// [`VerificationFlag::CheckLockTimeVerify`](crate::VerificationFlag::CheckLockTimeVerify).
    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool;

    /// True if the input satisfies the relative lock `required_sequence` (BIP112),
    /// already known not to be negative nor disabled. Asked only with
    /// [`VerificationFlag::CheckSequenceVerify`](crate::VerificationFlag::CheckSequenceVerify).
    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool;

    /// Succeeds when `signature` (64 bytes, or 65 with an explicit hash type other than
    /// `SIGHASH_DEFAULT`) signs the transaction's BIP341 hash for the
    /// x-only `public_key`, with what `spend` adds to the message.
    ///
    /// # Errors
    ///
    /// [`ScriptError::SchnorrSignatureSize`], [`ScriptError::SchnorrSignatureHashType`]
    /// or [`ScriptError::SchnorrSignature`], in that order.
    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError>;
}

/// What a BIP341 signature signs beyond the transaction and the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaprootSpendData {
    /// BIP341 `sha_annex`, when the witness carries an annex
    /// ([`annex_hash`](crate::sighash::annex_hash)).
    pub annex_hash: Option<[u8; 32]>,
    /// The executed leaf, with the position of the last executed `OP_CODESEPARATOR`;
    /// `None` for a key path spend.
    pub leaf: Option<TapscriptLeaf>,
}

/// A checker without a transaction: every signature and every lock fails. For scripts judged on
/// their own.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTransactionChecker;

impl SignatureChecker for NoTransactionChecker {
    fn is_valid_ecdsa_signature(
        &self,
        _signature: &[u8],
        _public_key: &[u8],
        _script_code: &[u8],
        _version: SignatureVersion,
    ) -> bool {
        false
    }

    fn is_lock_time_satisfied(&self, _required_lock_time: i64) -> bool {
        false
    }

    fn is_sequence_satisfied(&self, _required_sequence: i64) -> bool {
        false
    }

    fn check_schnorr_signature(
        &self,
        _signature: &[u8],
        _public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        _spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        Err(ScriptError::SchnorrSignature)
    }
}

/// A BIP340 signature with its explicit hash type byte.
const SCHNORR_SIGNATURE_WITH_HASH_TYPE_BYTES: usize = SCHNORR_SIGNATURE_BYTES + 1;

/// The 64 bytes and the hash type of a BIP340 signature: 64 bytes sign as `SIGHASH_DEFAULT`; 65
/// bytes carry their hash type, which may not be `SIGHASH_DEFAULT` written out (BIP341).
fn split_schnorr_signature(
    signature: &[u8],
) -> Result<(&[u8; SCHNORR_SIGNATURE_BYTES], u8), ScriptError> {
    if let Ok(bytes) = <&[u8; SCHNORR_SIGNATURE_BYTES]>::try_from(signature) {
        return Ok((bytes, SIGHASH_DEFAULT));
    }
    if signature.len() != SCHNORR_SIGNATURE_WITH_HASH_TYPE_BYTES {
        return Err(ScriptError::SchnorrSignatureSize);
    }
    let Some((&hash_type, bytes)) = signature.split_last() else {
        return Err(ScriptError::SchnorrSignatureSize);
    };
    if hash_type == SIGHASH_DEFAULT {
        return Err(ScriptError::SchnorrSignatureHashType);
    }
    let bytes = <&[u8; SCHNORR_SIGNATURE_BYTES]>::try_from(bytes)
        .map_err(|_| ScriptError::SchnorrSignatureSize)?;
    Ok((bytes, hash_type))
}

/// The script error of a BIP341 hash that cannot be computed. The two errors of the caller cannot
/// happen, the input and the spent outputs being checked when the checker is made; a check that
/// fails is the safe answer.
fn schnorr_hash_error(error: SignatureHashError) -> ScriptError {
    match error {
        SignatureHashError::UndefinedTaprootHashType { .. }
        | SignatureHashError::TaprootSingleWithoutOutput { .. } => {
            ScriptError::SchnorrSignatureHashType
        }
        SignatureHashError::InputIndexOutOfRange { .. }
        | SignatureHashError::SpentOutputCountMismatch { .. } => ScriptError::SchnorrSignature,
    }
}

/// BIP68: the sequence bit that disables the relative lock.
pub(crate) const SEQUENCE_DISABLE_BIT: i64 = 1 << 31;
/// BIP68: the sequence bit that makes the relative lock a time.
const SEQUENCE_TYPE_BIT: i64 = 1 << 22;
/// BIP68: the bits that hold the relative lock's value.
const SEQUENCE_VALUE_MASK: i64 = 0x0000_ffff;
/// BIP68: the bits of a sequence that carry a relative lock (type and value).
const SEQUENCE_LOCK_BITS: i64 = SEQUENCE_TYPE_BIT | SEQUENCE_VALUE_MASK;
/// BIP68 applies from version 2 on.
const RELATIVE_LOCK_MIN_VERSION: u32 = 2;

/// What the signatures of an input cost, counted: the same on every machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerificationWork {
    /// ECDSA verifications, those that failed included. A key or a signature that does not read
    /// is refused before, and not counted.
    pub ecdsa_verifications: u64,
    /// BIP340 verifications, counted in the same way.
    pub schnorr_verifications: u64,
    /// Signature hashes made; those kept from an earlier signature are not made again.
    pub signature_hashes: u64,
    /// SHA-256 compressions of those hashes. The hashes the whole transaction shares and that of
    /// the annex are left out.
    pub signature_hash_compressions: u64,
}

/// The input of a real transaction, checked against the scripts it runs.
///
/// It keeps the last signature message of each kind of hash type: a legacy message costs the
/// size of the whole transaction, and hashing it again for each signature of a script would cost
/// its square. Not `Sync`: make one per input and per thread, over the [`TransactionDigests`]
/// they share.
#[derive(Debug)]
pub struct TransactionSignatureChecker<'checker, 'transaction> {
    verifier: &'checker SignatureVerifier,
    digests: &'checker TransactionDigests<'transaction>,
    transaction: &'transaction Transaction,
    input: &'transaction TransactionInput,
    input_index: usize,
    /// One cache per signature version, whose messages differ.
    legacy_messages: RefCell<SignatureMessageCache>,
    segwit_v0_messages: RefCell<SignatureMessageCache>,
    /// The hashes the BIP341 signatures of the input share, with the annex hash they were made
    /// for: made for the first signature, kept for the others.
    taproot_digests: OnceCell<(
        Option<[u8; 32]>,
        TaprootInputDigests<'checker, 'transaction>,
    )>,
    work: Cell<VerificationWork>,
}

impl<'checker, 'transaction> TransactionSignatureChecker<'checker, 'transaction> {
    /// The checker of input `input_index` of the transaction `digests` hashes.
    ///
    /// # Errors
    ///
    /// [`InputError::InputIndexOutOfRange`].
    pub fn new(
        verifier: &'checker SignatureVerifier,
        digests: &'checker TransactionDigests<'transaction>,
        input_index: usize,
    ) -> Result<Self, InputError> {
        let transaction = digests.transaction();
        let input =
            transaction
                .inputs
                .get(input_index)
                .ok_or(InputError::InputIndexOutOfRange {
                    input_index,
                    input_count: transaction.inputs.len(),
                })?;
        Ok(Self {
            verifier,
            digests,
            transaction,
            input,
            input_index,
            legacy_messages: RefCell::default(),
            segwit_v0_messages: RefCell::default(),
            taproot_digests: OnceCell::new(),
            work: Cell::default(),
        })
    }

    /// The input checked.
    #[must_use]
    pub fn input(&self) -> &'transaction TransactionInput {
        self.input
    }

    /// What the signatures checked so far have cost.
    #[must_use]
    pub fn work(&self) -> VerificationWork {
        let mut work = self.work.get();
        let single_output_compressions = self
            .taproot_digests
            .get()
            .map_or(0, |(_, digests)| digests.precomputation_compressions());
        work.signature_hash_compressions = work
            .signature_hash_compressions
            .saturating_add(single_output_compressions);
        work
    }

    fn count_signature_hash(&self, hash: &SignatureHash) {
        let mut work = self.work.get();
        work.signature_hashes = work.signature_hashes.saturating_add(1);
        work.signature_hash_compressions = work
            .signature_hash_compressions
            .saturating_add(hash.compressions);
        self.work.set(work);
    }

    /// Counts a verification that reached the curve, valid or not.
    fn count_verification(
        &self,
        verification: Result<(), SignatureError>,
        counter_of: impl FnOnce(&mut VerificationWork) -> &mut u64,
    ) {
        if !matches!(verification, Ok(()) | Err(SignatureError::Mismatch)) {
            return;
        }
        let mut work = self.work.get();
        let counter = counter_of(&mut work);
        *counter = counter.saturating_add(1);
        self.work.set(work);
    }

    /// The hash a signature of this input signs with `script_code` and `hash_type`: the
    /// legacy hash for [`SignatureVersion::Legacy`], the BIP143 hash otherwise.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::InputIndexOutOfRange`], which the constructor already rules
    /// out.
    pub fn signature_hash(
        &self,
        script_code: &[u8],
        hash_type: i32,
        version: SignatureVersion,
    ) -> Result<[u8; 32], SignatureHashError> {
        let hash = match version {
            SignatureVersion::Legacy => self.digests.legacy_cached(
                &mut self.legacy_messages.borrow_mut(),
                self.input_index,
                script_code,
                hash_type,
            ),
            SignatureVersion::WitnessV0 => self.digests.segwit_v0_cached(
                &mut self.segwit_v0_messages.borrow_mut(),
                self.input_index,
                script_code,
                hash_type,
            ),
        }?;
        if let CachedSignatureHash::Computed(computed) = hash {
            self.count_signature_hash(&computed);
        }
        Ok(hash.digest())
    }

    /// The BIP341 hash a signature of this input signs with `hash_type` and `spend`.
    ///
    /// # Errors
    ///
    /// [`SignatureHashError::UndefinedTaprootHashType`] or
    /// [`SignatureHashError::TaprootSingleWithoutOutput`].
    pub fn taproot_signature_hash(
        &self,
        hash_type: u8,
        spend: &TaprootSpendData,
    ) -> Result<[u8; 32], SignatureHashError> {
        let hash = self.with_taproot_digests(spend.annex_hash, |input_digests| {
            input_digests.signature_hash(hash_type, spend.leaf)
        })??;
        self.count_signature_hash(&hash);
        Ok(hash.digest)
    }

    /// Runs `use_digests` on the input's shared BIP341 hashes for `annex_hash`: the kept
    /// ones, or, for an annex other than the one they were made for (a caller judging
    /// several witnesses with one checker), fresh ones.
    fn with_taproot_digests<Output>(
        &self,
        annex_hash: Option<[u8; 32]>,
        use_digests: impl FnOnce(&TaprootInputDigests<'checker, 'transaction>) -> Output,
    ) -> Result<Output, SignatureHashError> {
        let (kept_annex_hash, kept_digests) = if let Some(kept) = self.taproot_digests.get() {
            kept
        } else {
            let input_digests =
                TaprootInputDigests::new(self.digests, self.input_index, annex_hash)?;
            self.taproot_digests
                .get_or_init(move || (annex_hash, input_digests))
        };
        if *kept_annex_hash == annex_hash {
            return Ok(use_digests(kept_digests));
        }
        let fresh_digests = TaprootInputDigests::new(self.digests, self.input_index, annex_hash)?;
        Ok(use_digests(&fresh_digests))
    }
}

impl SignatureChecker for TransactionSignatureChecker<'_, '_> {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool {
        // Before any hash: a key of a wrong size would otherwise cost the hash of the whole
        // transaction for nothing.
        if !has_valid_key_size(public_key) {
            return false;
        }
        let Some((&hash_type, der_signature)) = signature.split_last() else {
            return false;
        };
        let Ok(digest) = self.signature_hash(script_code, i32::from(hash_type), version) else {
            // Unreachable: the input index was checked at construction. A failed check is the
            // safe answer.
            return false;
        };
        let verification = self
            .verifier
            .verify_ecdsa(&digest, der_signature, public_key);
        self.count_verification(verification, |work| &mut work.ecdsa_verifications);
        verification.is_ok()
    }

    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool {
        let transaction_lock_time = i64::from(self.transaction.lock_time);
        // Below the threshold, a lock time is a block height; from it on, a time.
        let threshold = i64::from(LOCKTIME_THRESHOLD);
        let is_same_kind = (transaction_lock_time < threshold) == (required_lock_time < threshold);
        if !is_same_kind || required_lock_time > transaction_lock_time {
            return false;
        }
        // A final input would let the transaction in whatever its lock time (BIP65).
        self.input.sequence != SEQUENCE_FINAL
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        let (signature_bytes, hash_type) = split_schnorr_signature(signature)?;
        let digest = self
            .taproot_signature_hash(hash_type, spend)
            .map_err(schnorr_hash_error)?;
        let verification = self
            .verifier
            .verify_schnorr(&digest, signature_bytes, public_key);
        self.count_verification(verification, |work| &mut work.schnorr_verifications);
        // Whatever the reason, a key off the curve included.
        verification.map_err(|_| ScriptError::SchnorrSignature)
    }

    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool {
        // The version is signed in a transaction and unsigned for BIP68.
        let version = u32::from_le_bytes(self.transaction.version.to_le_bytes());
        if version < RELATIVE_LOCK_MIN_VERSION {
            return false;
        }
        let input_sequence = i64::from(self.input.sequence);
        if input_sequence & SEQUENCE_DISABLE_BIT != 0 {
            return false;
        }
        let input_lock = input_sequence & SEQUENCE_LOCK_BITS;
        let required_lock = required_sequence & SEQUENCE_LOCK_BITS;
        let is_same_kind = (input_lock < SEQUENCE_TYPE_BIT) == (required_lock < SEQUENCE_TYPE_BIT);
        is_same_kind && required_lock <= input_lock
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput,
        Txid, Witness,
    };

    use super::*;
    use crate::sighash::SpentOutput;

    const SCRIPT_CODE: [u8; 3] = [0x51, 0x75, 0x51];
    const OTHER_SCRIPT_CODE: [u8; 2] = [0x52, 0x75];

    fn two_input_transaction() -> Transaction {
        let input = |index: u8| TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
                output_index: u32::from(index),
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Witness::default(),
        };
        Transaction {
            version: 2,
            inputs: vec![input(1), input(2)],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(1_000),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    fn spent_outputs() -> Vec<SpentOutput> {
        let spent = SpentOutput {
            amount_sats: 5_000,
            script_pubkey: vec![0x51],
        };
        vec![spent.clone(), spent]
    }

    /// The hash made without any cache.
    fn uncached(digests: &TransactionDigests<'_>, script_code: &[u8], hash_type: i32) -> [u8; 32] {
        digests.legacy(0, script_code, hash_type).unwrap().digest
    }

    #[test]
    fn passing_a_repeated_request_gives_the_hash_made_without_a_cache() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let expected = uncached(&digests, &SCRIPT_CODE, 1);
        for _ in 0..3 {
            let digest = checker.signature_hash(&SCRIPT_CODE, 1, SignatureVersion::Legacy);
            assert_eq!(digest, Ok(expected));
        }
        assert_eq!(checker.work().signature_hashes, 1, "made once, then kept");
    }

    #[test]
    fn breaking_a_hash_type_of_the_same_slot_never_reuses_the_kept_hash() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let plain = checker.signature_hash(&SCRIPT_CODE, 0x01, SignatureVersion::Legacy);
        let with_stray_bit = checker.signature_hash(&SCRIPT_CODE, 0x21, SignatureVersion::Legacy);
        assert_eq!(with_stray_bit, Ok(uncached(&digests, &SCRIPT_CODE, 0x21)));
        assert_ne!(plain, with_stray_bit);
    }

    #[test]
    fn neutral_another_script_code_or_version_replaces_the_kept_hash_correctly() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let first = checker.signature_hash(&SCRIPT_CODE, 1, SignatureVersion::Legacy);
        let other = checker.signature_hash(&OTHER_SCRIPT_CODE, 1, SignatureVersion::Legacy);
        assert_eq!(other, Ok(uncached(&digests, &OTHER_SCRIPT_CODE, 1)));
        let witness = checker.signature_hash(&SCRIPT_CODE, 1, SignatureVersion::WitnessV0);
        let expected_witness = digests.segwit_v0(0, &SCRIPT_CODE, 1).unwrap().digest;
        assert_eq!(witness, Ok(expected_witness));
        assert_eq!(
            checker.signature_hash(&SCRIPT_CODE, 1, SignatureVersion::Legacy),
            first
        );
    }

    #[test]
    fn inverse_single_without_output_is_kept_as_one_and_given_back_as_one() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 1).unwrap();
        let mut one = [0; 32];
        one[0] = 1;
        for _ in 0..2 {
            let digest = checker.signature_hash(&SCRIPT_CODE, 0x03, SignatureVersion::Legacy);
            assert_eq!(digest, Ok(one));
        }
    }

    #[test]
    fn breaking_without_a_transaction_every_signature_and_every_lock_fails() {
        let checker = NoTransactionChecker;
        let any_signature = [0x30, 0x01];
        let any_key = [0x02; 33];
        let checks_signature = checker.is_valid_ecdsa_signature(
            &any_signature,
            &any_key,
            &[],
            SignatureVersion::Legacy,
        );
        assert!(!checks_signature);
        assert!(!checker.is_lock_time_satisfied(0));
        assert!(!checker.is_sequence_satisfied(0));
    }

    #[test]
    fn breaking_without_a_transaction_a_schnorr_signature_fails_as_one_that_does_not_verify() {
        let checker = NoTransactionChecker;
        let key_path = TaprootSpendData {
            annex_hash: None,
            leaf: None,
        };
        let verification = checker.check_schnorr_signature(&[0x01; 64], &[0x02; 32], &key_path);
        assert_eq!(verification, Err(ScriptError::SchnorrSignature));
    }

    /// The end of a message: its last block or two, then the second SHA-256.
    const MOST_COMPRESSIONS_TO_END_A_MESSAGE: u64 = 3;

    /// The hash types that sign the same bytes but for their own four: 120 of 256.
    fn hash_types_signing_everything() -> impl Iterator<Item = u8> {
        (0..0x80_u8).filter(|hash_type| !matches!(hash_type & 0x1f, 0x02 | 0x03))
    }

    /// A signature per hash type costs one pass over the transaction, then the end of the message
    /// each time.
    #[test]
    fn derived_a_hundred_hash_types_hash_the_transaction_once() {
        let mut transaction = two_input_transaction();
        transaction.outputs[0].script_pubkey = vec![0x51; 100_000].into();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let one_pass = digests.legacy(0, &SCRIPT_CODE, 1).unwrap().compressions;

        for hash_type in hash_types_signing_everything() {
            let hash_type = i32::from(hash_type);
            let digest = checker.signature_hash(&SCRIPT_CODE, hash_type, SignatureVersion::Legacy);
            assert_eq!(digest, Ok(uncached(&digests, &SCRIPT_CODE, hash_type)));
        }

        let work = checker.work();
        let bound = one_pass + work.signature_hashes * MOST_COMPRESSIONS_TO_END_A_MESSAGE;
        assert_eq!(work.signature_hashes, 120);
        assert!(work.signature_hash_compressions <= bound);
    }

    /// A key of a size its first byte does not announce is refused before any hash; a key of the
    /// right size, on the curve or not, comes after the hash.
    #[test]
    fn breaking_a_key_of_a_wrong_size_costs_no_hash() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let signature = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
        let is_valid = |key: &[u8]| {
            checker.is_valid_ecdsa_signature(
                &signature,
                key,
                &SCRIPT_CODE,
                SignatureVersion::Legacy,
            )
        };

        let wrong_sizes: [&[u8]; 6] = [&[], &[2], &[2; 32], &[4; 33], &[5; 33], &[6; 64]];
        for wrong_key in wrong_sizes {
            assert!(!is_valid(wrong_key));
        }
        assert_eq!(checker.work(), VerificationWork::default());

        assert!(!is_valid(&[2; 33]));
        assert_eq!(checker.work().signature_hashes, 1);
    }
    #[test]
    fn breaking_a_schnorr_signature_of_a_wrong_size_or_hash_type_is_named_before_any_hash() {
        let transaction = two_input_transaction();
        let spent_outputs = spent_outputs();
        let digests = TransactionDigests::new(&transaction, &spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let checker = TransactionSignatureChecker::new(&verifier, &digests, 0).unwrap();
        let key_path = TaprootSpendData {
            annex_hash: None,
            leaf: None,
        };
        let check =
            |signature: &[u8]| checker.check_schnorr_signature(signature, &[0x02; 32], &key_path);
        for wrong_size in [0, 63, 66] {
            // A last byte of zero is no hash type to refuse either: the size is named first.
            for last_byte in [0x01, SIGHASH_DEFAULT] {
                let mut signature = vec![0x01; wrong_size];
                if let Some(last) = signature.last_mut() {
                    *last = last_byte;
                }
                assert_eq!(check(&signature), Err(ScriptError::SchnorrSignatureSize));
            }
        }
        let mut explicit_default = [0x01; 65];
        explicit_default[64] = SIGHASH_DEFAULT;
        assert_eq!(
            check(&explicit_default),
            Err(ScriptError::SchnorrSignatureHashType)
        );
        assert_eq!(checker.work(), VerificationWork::default());
    }
}
