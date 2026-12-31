// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The compressed public keys read last.
//!
//! The same addresses come back all the time: in the blocks of mainnet around height 971,200, more than
//! half of the keys were read just before, and ten of them sign a third of the inputs. Reading a
//! compressed key takes a square root, a tenth of the check of its signature.
//!
//! No verdict depends on it: a key is given back for the very bytes it was read from, and bytes that are
//! no key are never kept.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use curve::PublicKey;

/// The size of a compressed public key: the parity of y, then x.
pub(crate) const COMPRESSED_KEY_BYTES: usize = 33;

/// One place for each value of a key's last byte. Sixteen times as many would give back 56 keys out of a
/// hundred instead of 54, measured on the same blocks.
const PLACE_COUNT: usize = 256;

/// A key, and the bytes it was read from.
#[derive(Clone, Copy)]
struct KeptKey {
    encoded: [u8; COMPRESSED_KEY_BYTES],
    public_key: PublicKey,
}

/// The last key read of each place, shared by the threads that verify.
pub(crate) struct RecentKeys {
    places: [Mutex<Option<KeptKey>>; PLACE_COUNT],
}

impl fmt::Debug for RecentKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("RecentKeys").finish_non_exhaustive()
    }
}

impl RecentKeys {
    pub(crate) fn new() -> RecentKeys {
        RecentKeys {
            places: std::array::from_fn(|_| Mutex::new(None)),
        }
    }

    /// The key that `encoded` writes: the one kept if it was read last in its place, otherwise the one
    /// that `read` gives, kept from then on.
    ///
    /// # Errors
    ///
    /// That of `read`.
    pub(crate) fn key_of<Refusal>(
        &self,
        encoded: &[u8; COMPRESSED_KEY_BYTES],
        read: impl FnOnce(&[u8]) -> Result<PublicKey, Refusal>,
    ) -> Result<PublicKey, Refusal> {
        let [.., last_byte] = *encoded;
        // There is a place for every byte: without one, the key would only be read each time.
        let Some(place) = self.places.get(usize::from(last_byte)) else {
            return read(encoded);
        };
        // A key is put in its place whole: a thread that panicked left it so.
        let kept = *place.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = kept
            && kept.encoded == *encoded
        {
            return Ok(kept.public_key);
        }
        let public_key = read(encoded)?;
        *place.lock().unwrap_or_else(PoisonError::into_inner) = Some(KeptKey {
            encoded: *encoded,
            public_key,
        });
        Ok(public_key)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use curve::SecretKey;

    use super::*;

    /// Keys of small secrets, in their order.
    fn keys(count: u16) -> Vec<PublicKey> {
        let mut keys = Vec::new();
        for number in 1..=count {
            let mut secret = [0_u8; 32];
            secret[30..].copy_from_slice(&number.to_be_bytes());
            let secret_key = SecretKey::from_secret_bytes(secret).unwrap();
            keys.push(PublicKey::from_secret_key(&secret_key));
        }
        keys
    }

    /// The key of `encoded` in `recent`, and whether it had to be read.
    fn key_and_reading(recent: &RecentKeys, encoded: &[u8; 33]) -> (Option<PublicKey>, bool) {
        let was_read = Cell::new(false);
        let key = recent.key_of(encoded, |bytes| {
            was_read.set(true);
            PublicKey::from_slice(bytes)
        });
        (key.ok(), was_read.get())
    }

    /// Two different keys of the same place.
    fn keys_of_one_place() -> [PublicKey; 2] {
        let keys = keys(400);
        for (position, first) in keys.iter().enumerate() {
            for second in &keys[position + 1..] {
                if first.serialize()[32] == second.serialize()[32] {
                    return [*first, *second];
                }
            }
        }
        panic!("400 keys take 400 different places out of 256");
    }

    #[test]
    fn passing_a_key_met_again_is_not_read_again() {
        let recent = RecentKeys::new();
        for key in keys(20) {
            let encoded = key.serialize();

            assert_eq!(key_and_reading(&recent, &encoded), (Some(key), true));
            assert_eq!(key_and_reading(&recent, &encoded), (Some(key), false));
        }
    }

    /// An x coordinate that no point has: refused every time, and nothing takes the place of the key kept.
    #[test]
    fn breaking_bytes_that_are_no_key_are_refused_each_time_and_never_kept() {
        let recent = RecentKeys::new();
        let mut no_point = [0xff; 33];
        no_point[0] = 0x02;
        for _ in 0..2 {
            assert_eq!(key_and_reading(&recent, &no_point), (None, true));
        }

        let [first, _] = keys_of_one_place();
        let encoded = first.serialize();
        assert_eq!(key_and_reading(&recent, &encoded), (Some(first), true));
        no_point[32] = encoded[32];
        assert_eq!(key_and_reading(&recent, &no_point), (None, true));
        assert_eq!(key_and_reading(&recent, &encoded), (Some(first), false));
    }

    /// The two points of one x share their place, and all their bytes but the first: neither passes for
    /// the other.
    #[test]
    fn breaking_the_opposite_point_never_passes_for_the_key_kept() {
        let recent = RecentKeys::new();
        let key = keys(1)[0];
        let opposite = key.negate();
        assert_eq!(key.serialize()[1..], opposite.serialize()[1..]);
        for _ in 0..2 {
            for expected in [key, opposite] {
                let (given, _) = key_and_reading(&recent, &expected.serialize());

                assert_eq!(given, Some(expected));
            }
        }
    }

    /// A key put out of its place by another is read again, and comes back the same.
    #[test]
    fn inverse_a_key_that_lost_its_place_takes_it_back() {
        let recent = RecentKeys::new();
        let [first, second] = keys_of_one_place();
        for key in [first, second, first] {
            let encoded = key.serialize();

            assert_eq!(key_and_reading(&recent, &encoded), (Some(key), true));
        }
    }

    #[test]
    fn neutral_the_keys_of_other_places_stay_kept() {
        let recent = RecentKeys::new();
        let keys = keys(2);
        assert_ne!(keys[0].serialize()[32], keys[1].serialize()[32]);
        for key in &keys {
            key_and_reading(&recent, &key.serialize());
        }

        for key in &keys {
            let given = key_and_reading(&recent, &key.serialize());
            assert_eq!(given, (Some(*key), false));
        }
    }

    /// Threads that read many more keys than there are places, all at once: each gets its own.
    #[test]
    fn derived_threads_sharing_the_places_each_get_the_key_asked() {
        let recent = RecentKeys::new();
        let keys = keys(700);
        std::thread::scope(|scope| {
            for thread_number in 0..4 {
                let (recent, keys) = (&recent, &keys);
                scope.spawn(move || {
                    for step in 0..3 * keys.len() {
                        let expected = keys[(step * 13 + thread_number * 101) % keys.len()];
                        let (given, _) = key_and_reading(recent, &expected.serialize());
                        assert_eq!(given, Some(expected));
                    }
                });
            }
        });
    }
}
