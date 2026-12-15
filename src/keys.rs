//! Key epochs and the event hash.
//!
//! The event hash input (v1) is the UTF-8 string
//!
//! ```text
//! prev_hash | payload_hash | event_type | actor_type | action | event_time | chain_id
//! ```
//!
//! joined with `|`, where a missing `prev_hash` is the empty string. Validation
//! forbids `|` inside every field, so the join is unambiguous.
//!
//! - **Epoch 0**: `event_hash = hex(SHA-256(input))`. Anyone can recompute it,
//!   so epoch 0 only detects accidental or partial tampering. It exists for
//!   compatibility with existing v1 chains.
//! - **Epoch n >= 1**: `event_hash = hex(HMAC-SHA256(key_n, input))`. Only a
//!   holder of `key_n` can produce a valid row.
//!
//! Each row stores its `key_epoch`, so keys rotate by starting a new epoch;
//! old rows keep verifying with their old key.

use crate::error::Error;
use hmac::{Hmac, Mac};
use reliakit_secret::{ExposeSecret, Secret};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Minimum key length accepted for an HMAC epoch, in bytes.
pub(crate) const MIN_KEY_BYTES: usize = 32;

/// The set of HMAC keys, one per epoch (epoch 0 needs no key).
///
/// Keys are held in [`reliakit_secret::Secret`], so `Debug` never prints
/// them, around [`zeroize::Zeroizing`], so key bytes are overwritten with
/// zeros when the ring (or a clone of it) is dropped. Rejected keys and the
/// bytes decoded by [`parse`](Self::parse) are wiped too. Not covered: copies
/// the caller keeps, and the HMAC state derived from a key while hashing.
///
/// ```
/// use tamperlog::KeyRing;
///
/// let ring = KeyRing::new().with_key(1, vec![7; 32])?;
/// assert_eq!(ring.current_epoch(), 1);
/// assert!(format!("{ring:?}").contains("REDACTED"));
/// # Ok::<(), tamperlog::Error>(())
/// ```
#[derive(Clone, Default)]
pub struct KeyRing {
    keys: BTreeMap<u32, Secret<Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.keys.iter()).finish()
    }
}

impl KeyRing {
    /// An empty ring: only epoch 0 (unkeyed SHA-256) can be written or verified.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the key for `epoch` (must be 1 or higher, at least 32 bytes).
    pub fn insert(&mut self, epoch: u32, key: Vec<u8>) -> Result<(), Error> {
        let key = Zeroizing::new(key);
        if epoch > i32::MAX as u32 {
            return Err(Error::key(format!(
                "epoch {epoch} is too large (max {})",
                i32::MAX
            )));
        }
        if epoch == 0 {
            return Err(Error::key("epoch 0 is unkeyed; keyed epochs start at 1"));
        }
        if key.len() < MIN_KEY_BYTES {
            return Err(Error::key(format!(
                "key for epoch {epoch} is {} bytes, minimum is {MIN_KEY_BYTES}",
                key.len()
            )));
        }
        self.keys.insert(epoch, Secret::new(key));
        Ok(())
    }

    /// Builder form of [`insert`](Self::insert).
    pub fn with_key(mut self, epoch: u32, key: Vec<u8>) -> Result<Self, Error> {
        self.insert(epoch, key)?;
        Ok(self)
    }

    /// Parse `"1:<hex>,2:<hex>"`. Empty input gives an empty ring.
    pub fn parse(spec: &str) -> Result<Self, Error> {
        let mut ring = Self::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (epoch, hexkey) = part
                .split_once(':')
                .ok_or_else(|| Error::key("expected <epoch>:<hex key>"))?;
            let epoch: u32 = epoch
                .trim()
                .parse()
                .map_err(|_| Error::key("epoch is not a number"))?;
            let key = Zeroizing::new(
                hex::decode(hexkey.trim())
                    .map_err(|_| Error::key(format!("key for epoch {epoch} is not valid hex")))?,
            );
            ring.insert(epoch, key.to_vec())?;
        }
        Ok(ring)
    }

    /// The epoch new rows are written with: the highest key epoch, or 0.
    pub fn current_epoch(&self) -> u32 {
        self.keys.keys().next_back().copied().unwrap_or(0)
    }

    /// Compute the event hash for `input` under `epoch`.
    /// Returns `None` if the epoch is keyed and the key is unknown.
    pub(crate) fn event_hash(&self, epoch: u32, input: &str) -> Option<String> {
        if epoch == 0 {
            return Some(crate::canonical::sha256_hex(input.as_bytes()));
        }
        let key = self.keys.get(&epoch)?;
        let mut mac = HmacSha256::new_from_slice(key.expose_secret().as_slice())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(input.as_bytes());
        Some(hex::encode(mac.finalize().into_bytes()))
    }
}

impl KeyRing {
    /// Check `claimed` (lowercase hex) against the event hash of `input`
    /// under `epoch`, in constant time: HMAC epochs use `verify_slice`, epoch
    /// 0 compares the SHA-256 digest with `subtle`. Returns `None` if the
    /// epoch is keyed and the key is unknown; a malformed `claimed` is `false`.
    pub(crate) fn verify_event_hash(&self, epoch: u32, input: &str, claimed: &str) -> Option<bool> {
        let Ok(claimed) = hex::decode(claimed) else {
            return (epoch == 0 || self.keys.contains_key(&epoch)).then_some(false);
        };
        if epoch == 0 {
            let digest = <Sha256 as sha2::Digest>::digest(input.as_bytes());
            return Some(ct_eq(digest.as_slice(), &claimed));
        }
        let key = self.keys.get(&epoch)?;
        let mut mac = HmacSha256::new_from_slice(key.expose_secret().as_slice())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(input.as_bytes());
        Some(mac.verify_slice(&claimed).is_ok())
    }
}

/// Constant-time equality of two byte strings (length is not secret).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Build the v1 event hash input string.
pub(crate) fn hash_input(
    prev_hash: Option<&str>,
    payload_hash: &str,
    event_type: &str,
    actor_type: &str,
    action: &str,
    event_time: &str,
    chain_id: &str,
) -> String {
    [
        prev_hash.unwrap_or(""),
        payload_hash,
        event_type,
        actor_type,
        action,
        event_time,
        chain_id,
    ]
    .join("|")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_key_bytes() {
        let ring = KeyRing::new().with_key(1, vec![0xAB; 32]).unwrap();
        let dbg = format!("{ring:?}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
        assert!(!dbg.to_lowercase().contains("abab"), "{dbg}");
    }

    #[test]
    fn verify_event_hash_is_exact() {
        let ring = KeyRing::new().with_key(1, vec![9; 32]).unwrap();
        for epoch in [0, 1] {
            let good = ring.event_hash(epoch, "in").unwrap();
            assert_eq!(ring.verify_event_hash(epoch, "in", &good), Some(true));
            let mut bad = good.clone();
            bad.replace_range(63.., if good.ends_with('0') { "1" } else { "0" });
            assert_eq!(ring.verify_event_hash(epoch, "in", &bad), Some(false));
            assert_eq!(
                ring.verify_event_hash(epoch, "in", &good[..62]),
                Some(false)
            );
            assert_eq!(ring.verify_event_hash(epoch, "in", "zz"), Some(false));
        }
        assert_eq!(ring.verify_event_hash(2, "in", &"0".repeat(64)), None);
        assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"ab", b"abc"));
    }

    #[test]
    fn parse_and_current_epoch() {
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let ring = KeyRing::parse(&format!("1:{k1}, 2:{k2}")).unwrap();
        assert_eq!(ring.current_epoch(), 2);
        assert!(
            ring.event_hash(0, "x").is_some()
                && ring.event_hash(1, "x").is_some()
                && ring.event_hash(3, "x").is_none()
        );
        assert_eq!(KeyRing::new().current_epoch(), 0);
    }

    #[test]
    fn rejects_short_keys_and_epoch_zero() {
        assert!(KeyRing::new().with_key(1, vec![1; 16]).is_err());
        assert!(KeyRing::new().with_key(0, vec![1; 32]).is_err());
        assert!(
            KeyRing::new()
                .with_key(i32::MAX as u32 + 1, vec![1; 32])
                .is_err()
        );
        assert!(KeyRing::parse("1:zz").is_err());
    }

    #[test]
    fn hmac_differs_from_sha_and_between_keys() {
        let a = KeyRing::new().with_key(1, vec![1; 32]).unwrap();
        let b = KeyRing::new().with_key(1, vec![2; 32]).unwrap();
        let h0 = a.event_hash(0, "x").unwrap();
        let ha = a.event_hash(1, "x").unwrap();
        let hb = b.event_hash(1, "x").unwrap();
        assert_ne!(h0, ha);
        assert_ne!(ha, hb);
        assert!(a.event_hash(2, "x").is_none());
    }
}
