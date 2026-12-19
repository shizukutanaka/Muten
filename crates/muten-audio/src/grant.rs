//! A temporary-unmute grant: the one legitimate way sound comes back.
//!
//! A grant is created by the `unmute` CLI command after the admin PIN
//! verifies. It lives in its own small file (`grant.json`) so the
//! resident agent can re-read it on every poll — a grant created while
//! the agent is already running takes effect on the next poll, and a
//! grant whose time has run out is ignored (and the endpoint re-muted)
//! on the next poll after expiry. Grants are never extended by the
//! agent; a new grant needs the PIN again.

use std::io::Read;

use serde::{Deserialize, Serialize};

/// The largest grant input accepted by the agent: 16 MiB, matching the
/// policy input boundary. Legitimate grants are small JSON documents.
pub const MAX_GRANT_BYTES: u64 = 16 * 1024 * 1024;

fn read_grant_bytes<R: Read>(reader: R) -> Result<Vec<u8>, crate::Error> {
    let mut bytes = Vec::new();
    reader.take(MAX_GRANT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_GRANT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "grant input is too large: at least {} bytes, over the {MAX_GRANT_BYTES}-byte limit",
                bytes.len()
            ),
        )
        .into());
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Unix seconds when the grant was created.
    pub granted_at_unix: i64,
    /// Unix seconds when the grant stops being honoured.
    pub expires_at_unix: i64,
    /// Length of the grant in minutes, as granted (after policy clamp).
    pub minutes: u32,
}

impl Grant {
    pub fn new(now_unix: i64, minutes: u32) -> Grant {
        Grant {
            granted_at_unix: now_unix,
            expires_at_unix: now_unix + i64::from(minutes) * 60,
            minutes,
        }
    }

    /// A grant is active strictly before its expiry instant.
    pub fn is_active(&self, now_unix: i64) -> bool {
        now_unix >= self.granted_at_unix && now_unix < self.expires_at_unix
    }

    /// Seconds left, or a negative/zero value once expired.
    pub fn remaining_secs(&self, now_unix: i64) -> i64 {
        self.expires_at_unix - now_unix
    }

    /// The expiry instant after applying a policy's hard cap.
    pub fn honoured_until(&self, max_unmute_minutes: u32) -> i64 {
        let cap_secs = i64::from(max_unmute_minutes).saturating_mul(60);
        self.expires_at_unix
            .min(self.granted_at_unix.saturating_add(cap_secs))
    }

    /// A grant is active within the policy cap only when it is internally
    /// plausible and strictly before its capped expiry instant.
    pub fn is_active_within_cap(&self, now_unix: i64, max_unmute_minutes: u32) -> bool {
        self.minutes > 0
            && max_unmute_minutes > 0
            && self.expires_at_unix > self.granted_at_unix
            && now_unix >= self.granted_at_unix
            && now_unix < self.honoured_until(max_unmute_minutes)
    }

    /// Seconds left after applying the policy cap.
    pub fn remaining_secs_within_cap(&self, now_unix: i64, max_unmute_minutes: u32) -> i64 {
        self.honoured_until(max_unmute_minutes)
            .saturating_sub(now_unix)
    }

    /// Load a grant file. A missing file is `Ok(None)`; a corrupt file
    /// is an error — silently treating corruption as "no grant" would
    /// hide tampering, and treating it as "grant" would be worse.
    pub fn load(path: &std::path::Path) -> Result<Option<Grant>, crate::Error> {
        match std::fs::File::open(path) {
            Ok(file) => {
                let bytes = read_grant_bytes(file)?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Persist a grant (pretty JSON, written via a temp file + rename so
    /// a crash mid-write cannot leave a torn grant behind).
    pub fn save(&self, path: &std::path::Path) -> Result<(), crate::Error> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Remove the grant file if present (e.g. after it has expired and
    /// been acted on).
    pub fn clear(path: &std::path::Path) -> Result<(), crate::Error> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_lifecycle() {
        let g = Grant::new(1_000, 30);
        assert!(!g.is_active(999));
        assert!(g.is_active(1_000));
        assert!(g.is_active(1_000 + 29 * 60));
        assert!(!g.is_active(1_000 + 30 * 60)); // expiry instant: over
        assert_eq!(g.remaining_secs(1_000), 30 * 60);
        assert!(g.remaining_secs(1_000 + 31 * 60) < 0);
    }

    #[test]
    fn save_load_clear_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        assert_eq!(Grant::load(&path).unwrap(), None);
        let g = Grant::new(42, 15);
        g.save(&path).unwrap();
        assert_eq!(Grant::load(&path).unwrap(), Some(g));
        Grant::clear(&path).unwrap();
        assert_eq!(Grant::load(&path).unwrap(), None);
        // Clearing twice is fine.
        Grant::clear(&path).unwrap();
    }

    #[test]
    fn corrupt_grant_file_is_an_error_not_a_grant() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(Grant::load(&path).is_err());
    }

    fn padded_grant_bytes(total_len: usize) -> Vec<u8> {
        let mut bytes = br#"{"granted_at_unix":1000,"expires_at_unix":1600,"minutes":10}"#.to_vec();
        assert!(total_len >= bytes.len());
        bytes.resize(total_len, b' ');
        bytes
    }

    #[test]
    fn load_rejects_grant_over_size_cap_with_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        std::fs::write(&path, padded_grant_bytes(MAX_GRANT_BYTES as usize + 1)).unwrap();

        let err = Grant::load(&path).unwrap_err().to_string();
        assert!(err.contains("grant input is too large"), "{err}");
        assert!(err.contains(&MAX_GRANT_BYTES.to_string()), "{err}");
    }

    #[test]
    fn load_accepts_grant_at_size_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        std::fs::write(&path, padded_grant_bytes(MAX_GRANT_BYTES as usize)).unwrap();

        let grant = Grant::load(&path).unwrap().unwrap();
        assert_eq!(grant, Grant::new(1_000, 10));
    }

    #[test]
    fn honoured_until_applies_the_policy_cap() {
        let forged = Grant {
            granted_at_unix: 1_000,
            expires_at_unix: 1_000 + 10 * 365 * 24 * 60 * 60,
            minutes: 1,
        };
        assert_eq!(forged.honoured_until(30), 1_000 + 30 * 60);
        assert!(forged.is_active_within_cap(1_000, 30));
        assert!(forged.is_active_within_cap(1_000 + 29 * 60, 30));
        assert!(!forged.is_active_within_cap(1_000 + 30 * 60, 30));
        assert_eq!(
            forged.remaining_secs_within_cap(1_000 + 10 * 60, 30),
            20 * 60
        );
    }

    #[test]
    fn honoured_until_keeps_an_earlier_expiry() {
        let g = Grant::new(1_000, 10);
        assert_eq!(g.honoured_until(30), 1_000 + 10 * 60);
        assert!(g.is_active_within_cap(1_000 + 9 * 60, 30));
        assert!(!g.is_active_within_cap(1_000 + 10 * 60, 30));
    }

    #[test]
    fn honoured_until_saturates_instead_of_overflowing() {
        let g = Grant {
            granted_at_unix: i64::MAX - 10,
            expires_at_unix: i64::MAX,
            minutes: 1,
        };
        assert_eq!(g.honoured_until(30), i64::MAX);
    }

    #[test]
    fn implausible_grants_are_never_active_within_cap() {
        let backwards = Grant {
            granted_at_unix: 1_000,
            expires_at_unix: 999,
            minutes: 1,
        };
        assert!(!backwards.is_active_within_cap(1_000, 30));

        let zero_minutes = Grant {
            granted_at_unix: 1_000,
            expires_at_unix: 1_000 + 30 * 60,
            minutes: 0,
        };
        assert!(!zero_minutes.is_active_within_cap(1_000, 30));

        let normal = Grant::new(1_000, 30);
        assert!(!normal.is_active_within_cap(1_000, 0));
    }
}
