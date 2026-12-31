// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The outputs a transaction spends, read where the caller holds them.
//!
//! A signature check reads the amount and the script of the coin it spends, and a taproot
//! signature those of every coin of the transaction. They are lent, never copied: an input
//! of 41 bytes may spend a script of ten thousand, and a large transaction is judged by
//! several threads at once, each of which would hold its own copy.

use std::fmt;

use bitcoin2050_primitives::TransactionOutput;

/// The output a transaction spends, as the signature hashes need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentOutput {
    /// Its value, in satoshis: signed by BIP143 and BIP341.
    pub amount_sats: u64,
    /// Its locking script: runs, and is signed by BIP341.
    pub script_pubkey: Vec<u8>,
}

impl TryFrom<&TransactionOutput> for SpentOutput {
    type Error = NegativeAmount;

    /// The output of a transaction, as the one that spends it needs it.
    fn try_from(output: &TransactionOutput) -> Result<SpentOutput, NegativeAmount> {
        let amount_sats = output.value.0;
        Ok(SpentOutput {
            amount_sats: u64::try_from(amount_sats).map_err(|_| NegativeAmount { amount_sats })?,
            script_pubkey: output.script_pubkey.to_vec(),
        })
    }
}

/// An output of a transaction that no block can hold: bytes can write an amount below zero, and no coin has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegativeAmount {
    /// The amount written.
    pub amount_sats: i64,
}

impl fmt::Display for NegativeAmount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "an output of {} satoshis", self.amount_sats)
    }
}

impl std::error::Error for NegativeAmount {}

/// A [`SpentOutput`] lent by whoever holds the coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpentOutputRef<'spend> {
    /// Its value, in satoshis.
    pub amount_sats: u64,
    /// Its locking script.
    pub script_pubkey: &'spend [u8],
}

impl<'spend> From<&'spend SpentOutput> for SpentOutputRef<'spend> {
    fn from(output: &'spend SpentOutput) -> SpentOutputRef<'spend> {
        SpentOutputRef {
            amount_sats: output.amount_sats,
            script_pubkey: &output.script_pubkey,
        }
    }
}

/// Whatever holds the outputs a transaction spends, one per input, in input order.
pub trait SpentOutputSource: fmt::Debug + Sync {
    /// How many outputs it holds.
    fn output_count(&self) -> usize;

    /// The output input `input_index` spends; `None` past the last one.
    fn output_at(&self, input_index: usize) -> Option<SpentOutputRef<'_>>;
}

/// The outputs a transaction spends, wherever they are.
#[derive(Debug, Clone, Copy)]
pub struct SpentOutputs<'spend> {
    place: Place<'spend>,
}

#[derive(Debug, Clone, Copy)]
enum Place<'spend> {
    List(&'spend [SpentOutput]),
    Source(&'spend dyn SpentOutputSource),
}

impl<'spend> SpentOutputs<'spend> {
    /// The outputs `source` holds.
    #[must_use]
    pub fn from_source(source: &'spend dyn SpentOutputSource) -> SpentOutputs<'spend> {
        SpentOutputs {
            place: Place::Source(source),
        }
    }

    /// How many there are.
    #[must_use]
    pub fn count(&self) -> usize {
        match self.place {
            Place::List(outputs) => outputs.len(),
            Place::Source(source) => source.output_count(),
        }
    }

    /// The output input `input_index` spends; `None` past the last one.
    #[must_use]
    pub fn get(&self, input_index: usize) -> Option<SpentOutputRef<'spend>> {
        match self.place {
            Place::List(outputs) => outputs.get(input_index).map(SpentOutputRef::from),
            Place::Source(source) => source.output_at(input_index),
        }
    }

    /// Every output, in input order.
    pub fn iter(&self) -> impl Iterator<Item = SpentOutputRef<'spend>> + use<'spend> {
        let outputs = *self;
        (0..outputs.count()).filter_map(move |input_index| outputs.get(input_index))
    }
}

impl<'spend> From<&'spend [SpentOutput]> for SpentOutputs<'spend> {
    fn from(outputs: &'spend [SpentOutput]) -> SpentOutputs<'spend> {
        SpentOutputs {
            place: Place::List(outputs),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput,
        Txid, Witness,
    };

    use super::*;
    use crate::sighash::{
        SIGHASH_SINGLE, SignatureHashError, TaprootExtension, TransactionDigests, TransactionHashes,
    };

    /// Coins held as a caller may hold them: amounts here, scripts there.
    #[derive(Debug)]
    struct SplitCoins {
        amounts_sats: Vec<u64>,
        scripts: Vec<Vec<u8>>,
    }

    impl SpentOutputSource for SplitCoins {
        fn output_count(&self) -> usize {
            self.scripts.len()
        }

        fn output_at(&self, input_index: usize) -> Option<SpentOutputRef<'_>> {
            Some(SpentOutputRef {
                amount_sats: *self.amounts_sats.get(input_index)?,
                script_pubkey: self.scripts.get(input_index)?,
            })
        }
    }

    const INPUT_COUNT: u8 = 3;

    fn output_of(amount_sats: i64) -> TransactionOutput {
        TransactionOutput {
            value: SerializedAmount(amount_sats),
            script_pubkey: vec![0x51].into(),
        }
    }

    #[test]
    fn passing_an_output_of_a_transaction_is_a_coin_to_spend() {
        let coin = SpentOutput::try_from(&output_of(1_000));

        let expected = SpentOutput {
            amount_sats: 1_000,
            script_pubkey: vec![0x51],
        };
        assert_eq!(coin, Ok(expected));
    }

    #[test]
    fn breaking_an_amount_below_zero_is_no_coin() {
        let refused = SpentOutput::try_from(&output_of(-1)).unwrap_err();

        assert_eq!(refused, NegativeAmount { amount_sats: -1 });
        assert_eq!(refused.to_string(), "an output of -1 satoshis");
    }

    fn split_coins() -> SplitCoins {
        SplitCoins {
            amounts_sats: vec![1_000, 2_000, 3_000],
            scripts: vec![vec![0x51], vec![0x52; 40], Vec::new()],
        }
    }

    fn listed_coins() -> Vec<SpentOutput> {
        let coins = split_coins();
        let mut listed = Vec::new();
        for (amount_sats, script_pubkey) in coins.amounts_sats.into_iter().zip(coins.scripts) {
            listed.push(SpentOutput {
                amount_sats,
                script_pubkey,
            });
        }
        listed
    }

    fn transaction() -> Transaction {
        let mut inputs = Vec::new();
        for index in 0..INPUT_COUNT {
            inputs.push(TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
                    output_index: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: Witness::default(),
            });
        }
        Transaction {
            version: 2,
            inputs,
            outputs: vec![TransactionOutput {
                value: SerializedAmount(500),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    #[test]
    fn passing_lent_outputs_sign_as_listed_ones() {
        let (transaction, listed, split) = (transaction(), listed_coins(), split_coins());
        let from_list = TransactionDigests::new(&transaction, &listed).unwrap();
        let lent_outputs = SpentOutputs::from_source(&split);
        let from_source = TransactionDigests::with_spent(&transaction, lent_outputs).unwrap();
        let key_path = TaprootExtension::default();

        for input_index in 0..usize::from(INPUT_COUNT) {
            assert_eq!(
                from_source.taproot(input_index, 0, &key_path),
                from_list.taproot(input_index, 0, &key_path)
            );
            assert_eq!(
                from_source.segwit_v0(input_index, &[0x51], 1),
                from_list.segwit_v0(input_index, &[0x51], 1)
            );
        }
    }

    #[test]
    fn breaking_a_source_of_another_count_is_refused() {
        let (transaction, mut split) = (transaction(), split_coins());
        split.scripts.pop();

        let refused =
            TransactionDigests::with_spent(&transaction, SpentOutputs::from_source(&split));

        assert_eq!(
            refused.err(),
            Some(SignatureHashError::SpentOutputCountMismatch {
                input_count: 3,
                spent_output_count: 2,
            })
        );
    }

    /// Lent means lent: the script read is the very one the caller holds.
    #[test]
    fn neutral_no_script_is_copied() {
        let (listed, split) = (listed_coins(), split_coins());

        let from_list = SpentOutputs::from(listed.as_slice()).get(1).unwrap();
        let from_source = SpentOutputs::from_source(&split).get(1).unwrap();

        assert_eq!(
            from_list.script_pubkey.as_ptr(),
            listed[1].script_pubkey.as_ptr()
        );
        assert_eq!(
            from_source.script_pubkey.as_ptr(),
            split.scripts[1].as_ptr()
        );
    }

    /// Whoever comes second finds the hashes made, whatever they ask for; digests that are lent
    /// none make their own.
    #[test]
    fn derived_lent_hashes_are_made_once_for_every_digests() {
        let (transaction, listed) = (transaction(), listed_coins());
        let hashes = TransactionHashes::default();
        let digests_on = |lent| {
            let digests = TransactionDigests::new(&transaction, &listed).unwrap();
            digests.sharing(lent)
        };
        let (first, second, alone) = (
            digests_on(Some(&hashes)),
            digests_on(Some(&hashes)),
            digests_on(None),
        );
        let key_path = TaprootExtension::default();

        let first_hash = first.taproot(0, 0, &key_path);
        let made_by_the_first = hashes.compressions();
        let second_hash = second.taproot(0, 0, &key_path);
        let hash_alone = alone.taproot(0, 0, &key_path);

        assert!(made_by_the_first > 0);
        assert_eq!(hashes.compressions(), made_by_the_first);
        assert_eq!(alone.precomputation_compressions(), made_by_the_first);
        assert_eq!(first_hash, hash_alone);
        assert_eq!(second_hash, hash_alone);
    }

    #[test]
    fn inverse_reading_every_output_gives_the_list_back() {
        let split = split_coins();
        let mut read_back = Vec::new();
        for output in SpentOutputs::from_source(&split).iter() {
            read_back.push(SpentOutput {
                amount_sats: output.amount_sats,
                script_pubkey: output.script_pubkey.to_vec(),
            });
        }
        assert_eq!(read_back, listed_coins());
    }

    #[test]
    fn derived_nothing_is_read_past_the_last_output() {
        let (listed, split) = (listed_coins(), split_coins());
        for outputs in [
            SpentOutputs::from(listed.as_slice()),
            SpentOutputs::from_source(&split),
        ] {
            assert_eq!(outputs.count(), usize::from(INPUT_COUNT));
            assert_eq!(outputs.get(outputs.count()), None);
        }
    }

    /// Each hash made is counted once, as many compressions as its bytes take: 4 for the outpoints, the
    /// sequences and the outputs, 2 more for the coins of BIP341, 3 for the second passes of BIP143.
    #[test]
    fn derived_the_compressions_are_those_of_each_hash_made() {
        let (transaction, listed) = (transaction(), listed_coins());
        let hashes = TransactionHashes::default();
        let digests = TransactionDigests::new(&transaction, &listed)
            .unwrap()
            .sharing(Some(&hashes));

        assert_eq!(hashes.compressions(), 0);
        digests.taproot(0, 0, &TaprootExtension::default()).unwrap();
        assert_eq!(hashes.compressions(), 4 + 2);
        digests.segwit_v0(0, &[0x51], 1).unwrap();
        assert_eq!(hashes.compressions(), 4 + 2 + 3);
    }

    /// An output signed alone is hashed for this signature: its bytes are counted with it.
    #[test]
    fn derived_the_output_signed_alone_is_counted() {
        const LARGE_SCRIPT_BYTES: usize = 10_000;
        let mut transaction = transaction();
        transaction.outputs[0].script_pubkey = vec![0x51; LARGE_SCRIPT_BYTES].into();
        let listed = listed_coins();
        let digests = TransactionDigests::new(&transaction, &listed).unwrap();
        let least_compressions = u64::try_from(LARGE_SCRIPT_BYTES / 64).unwrap();

        let signed = digests
            .taproot(0, SIGHASH_SINGLE, &TaprootExtension::default())
            .unwrap();

        assert!(signed.compressions > least_compressions);
    }
}
