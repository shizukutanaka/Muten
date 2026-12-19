//! Central policy distribution: the intake side.
//!
//! Until now `policy.json` was placed on each machine by hand, which
//! does not survive contact with a fleet. This module is the smallest
//! intake that fixes that: the watchdog (or the one-shot
//! `fetch-policy` command) periodically pulls a policy from one
//! administrator-controlled location — a file path (a shared folder,
//! including a UNC path, or a local file) or an http(s) URL — and
//! applies it **only** if it parses and validates exactly like a
//! hand-placed policy ([`Policy::load`]'s rules: unknown fields are
//! rejected, structural invariants are checked). Anything else —
//! source unreachable, content invalid — leaves the current policy
//! byte-for-byte untouched, and the caller records the failure in the
//! audit log: the intake must never become a way for enforcement to
//! quietly fall off.
//!
//! Trust model, stated plainly (also in the README): there is **no
//! signature scheme and no home-grown cryptography** here. Whoever
//! can write to the distribution location controls the policy of
//! every machine that pulls from it — protect that location like an
//! administrator credential (share ACLs, TLS on the server, …). What
//! the intake does provide is an identity trail: every applied
//! policy is recorded in the audit log together with the SHA-256 of
//! its exact bytes, so an administrator can verify after the fact
//! which policy each machine actually took.
//!
//! Like the audio backend, all OS contact is delegated: a file source
//! is a plain read, and a URL source is downloaded by the PowerShell
//! helper (`agent/policy-fetch.ps1`). This crate does no network I/O
//! itself and gains no network dependency.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::policy::{ensure_policy_size, read_policy_bytes, Policy};
use crate::process::{output_capped, stderr_text, stdout_exceeded_message};
use crate::{Error, Result};

/// A place a policy can be pulled from.
pub trait PolicyFetcher {
    /// Fetch the raw policy bytes. Any failure is an `Err`; the
    /// caller keeps the current policy.
    fn fetch(&self) -> Result<Vec<u8>>;
    /// Human-readable source description for the audit log. Must not
    /// contain credentials (see [`sanitize_source_label`]).
    fn label(&self) -> String;
}

/// Fetches from a file path — a shared folder (including a UNC path
/// such as `\\fileserver\muten\policy.json`), or a local file.
pub struct FileFetcher {
    pub path: PathBuf,
}

impl PolicyFetcher for FileFetcher {
    fn fetch(&self) -> Result<Vec<u8>> {
        let file = std::fs::File::open(&self.path).map_err(|e| {
            Error::Backend(format!(
                "failed to read policy source {}: {e}",
                self.path.display()
            ))
        })?;
        read_policy_bytes(file).map_err(|e| match e {
            Error::Io(io) => Error::Backend(format!(
                "failed to read policy source {}: {io}",
                self.path.display()
            )),
            other => other,
        })
    }

    fn label(&self) -> String {
        self.path.display().to_string()
    }
}

/// Fetches from an http(s) URL by delegating the download to the
/// PowerShell helper (`agent/policy-fetch.ps1`), exactly like the
/// audio backend delegates Core Audio to its helper script.
pub struct HelperFetcher {
    pub powershell: String,
    pub script: PathBuf,
    pub url: String,
}

impl HelperFetcher {
    pub fn new(script: PathBuf, url: String) -> HelperFetcher {
        HelperFetcher {
            powershell: "powershell".to_string(),
            script,
            url,
        }
    }
}

impl PolicyFetcher for HelperFetcher {
    fn fetch(&self) -> Result<Vec<u8>> {
        // The helper downloads to a file we name; PowerShell's stdout
        // is not a safe channel for arbitrary bytes.
        let tmp = std::env::temp_dir().join(format!(
            "muten-policy-fetch-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let result = (|| {
            let mut command = Command::new(&self.powershell);
            command.args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &self.script.to_string_lossy(),
                &self.url,
                &tmp.to_string_lossy(),
            ]);
            let out = output_capped(&mut command).map_err(|e| {
                Error::Backend(format!("failed to launch policy fetch helper: {e}"))
            })?;
            if out.stdout_exceeded {
                return Err(Error::Backend(stdout_exceeded_message(
                    "policy fetch helper",
                )));
            }
            if !out.status.success() {
                return Err(Error::Backend(format!(
                    "policy fetch helper exited with {}: {}",
                    out.status,
                    stderr_text(&out.stderr, out.stderr_exceeded)
                )));
            }
            let file = std::fs::File::open(&tmp).map_err(|e| {
                Error::Backend(format!("policy fetch helper produced no file: {e}"))
            })?;
            read_policy_bytes(file).map_err(|e| match e {
                Error::Io(io) => {
                    Error::Backend(format!("failed to read policy fetch helper output: {io}"))
                }
                other => other,
            })
        })();
        let _ = std::fs::remove_file(&tmp);
        result
    }

    fn label(&self) -> String {
        sanitize_source_label(&self.url)
    }
}

/// Build the fetcher for a `--policy-source` value: an `http://` /
/// `https://` URL goes through the helper script; anything else is
/// treated as a file path.
pub fn fetcher_for_source(source: &str, fetch_helper: PathBuf) -> Box<dyn PolicyFetcher> {
    if source.starts_with("http://") || source.starts_with("https://") {
        Box::new(HelperFetcher::new(fetch_helper, source.to_string()))
    } else {
        Box::new(FileFetcher {
            path: PathBuf::from(source),
        })
    }
}

/// Strip any `user:password@` userinfo from a URL so audit-log labels
/// never record credentials. Non-URL labels pass through unchanged.
pub fn sanitize_source_label(source: &str) -> String {
    let Some(scheme_end) = source.find("://") else {
        return source.to_string();
    };
    let rest = &source[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{}{}", &source[..scheme_end + 3], &rest[at + 1..]),
        None => source.to_string(),
    }
}

/// SHA-256 (hex) of raw policy bytes — the identity under which an
/// applied policy is recorded in the audit log.
pub fn policy_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// What one refresh attempt did.
#[derive(Debug)]
pub enum RefreshOutcome {
    /// The source serves exactly what is already in place.
    Unchanged,
    /// A new policy was validated and written to the target file.
    Applied {
        /// The parsed policy (the same value the target now holds).
        policy: Policy,
        /// SHA-256 (hex) of the applied bytes.
        sha256: String,
    },
}

/// One refresh attempt against `target` (the local `policy.json`).
///
/// The fetched bytes must be within [`crate::policy::MAX_POLICY_BYTES`],
/// parse as a policy (unknown fields rejected, exactly as for a
/// hand-placed file) and pass [`Policy::validate`];
/// only then is the target replaced — atomically, via a sibling temp
/// file and rename. On any failure the target is left untouched.
pub fn refresh_policy(fetcher: &dyn PolicyFetcher, target: &Path) -> Result<RefreshOutcome> {
    let bytes = fetcher.fetch()?;
    ensure_policy_size(bytes.len() as u64)?;
    let policy: Policy = serde_json::from_slice(&bytes)?;
    policy.validate()?;
    let sha256 = policy_sha256(&bytes);
    let current = std::fs::File::open(target)
        .ok()
        .and_then(|file| read_policy_bytes(file).ok());
    if let Some(current) = current {
        if policy_sha256(&current) == sha256 {
            return Ok(RefreshOutcome::Unchanged);
        }
    }
    let tmp = target.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes)?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(RefreshOutcome::Applied { policy, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// A fetcher that plays back scripted responses, so tests never
    /// touch a network or a real share.
    struct FakeFetcher {
        label: String,
        responses: Mutex<VecDeque<Result<Vec<u8>>>>,
        calls: Mutex<usize>,
    }

    impl FakeFetcher {
        fn new(responses: Vec<Result<Vec<u8>>>) -> FakeFetcher {
            FakeFetcher {
                label: "fake://source".to_string(),
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(0),
            }
        }
    }

    impl PolicyFetcher for FakeFetcher {
        fn fetch(&self) -> Result<Vec<u8>> {
            *self.calls.lock().unwrap() += 1;
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("no scripted response left")
        }

        fn label(&self) -> String {
            self.label.clone()
        }
    }

    fn policy_bytes(enforce: bool) -> Vec<u8> {
        let mut p = Policy::starter();
        p.enforce = enforce;
        p.to_json().unwrap().into_bytes()
    }

    fn oversized_policy_bytes() -> Vec<u8> {
        let mut bytes = policy_bytes(false);
        bytes.resize(crate::policy::MAX_POLICY_BYTES as usize + 1, b' ');
        bytes
    }

    #[test]
    fn valid_fetched_policy_is_applied_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        std::fs::write(&target, policy_bytes(true)).unwrap();

        let bytes = policy_bytes(false);
        let fetcher = FakeFetcher::new(vec![Ok(bytes.clone())]);
        let outcome = refresh_policy(&fetcher, &target).unwrap();
        match outcome {
            RefreshOutcome::Applied { policy, sha256 } => {
                assert!(!policy.enforce);
                assert_eq!(sha256, policy_sha256(&bytes));
            }
            RefreshOutcome::Unchanged => panic!("expected Applied"),
        }
        // The target now holds the fetched bytes exactly, so the next
        // refresh recognises them as unchanged.
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
    }

    #[test]
    fn identical_bytes_are_reported_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        let bytes = policy_bytes(true);
        std::fs::write(&target, &bytes).unwrap();

        let fetcher = FakeFetcher::new(vec![Ok(bytes)]);
        assert!(matches!(
            refresh_policy(&fetcher, &target).unwrap(),
            RefreshOutcome::Unchanged
        ));
    }

    #[test]
    fn unparseable_content_keeps_the_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        let original = policy_bytes(true);
        std::fs::write(&target, &original).unwrap();

        let fetcher = FakeFetcher::new(vec![Ok(b"{tampered".to_vec())]);
        assert!(refresh_policy(&fetcher, &target).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }

    #[test]
    fn unknown_fields_in_fetched_policy_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        let original = policy_bytes(true);
        std::fs::write(&target, &original).unwrap();

        // A typo'd or foreign field must fail loudly, exactly as it
        // does for a hand-placed policy file.
        let bytes = br#"{"version":1,"enforce":false,"surprise":true}"#.to_vec();
        let fetcher = FakeFetcher::new(vec![Ok(bytes)]);
        assert!(refresh_policy(&fetcher, &target).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }

    #[test]
    fn invalid_policy_keeps_the_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        let original = policy_bytes(true);
        std::fs::write(&target, &original).unwrap();

        // Parses as JSON and as a Policy, but fails validation.
        let bytes = br#"{"version":2,"enforce":false}"#.to_vec();
        let fetcher = FakeFetcher::new(vec![Ok(bytes)]);
        let err = refresh_policy(&fetcher, &target).unwrap_err();
        assert!(matches!(err, Error::Policy(_)), "error: {err}");
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }

    #[test]
    fn over_cap_fetched_policy_is_rejected_and_keeps_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        let original = policy_bytes(true);
        std::fs::write(&target, &original).unwrap();

        let fetcher = FakeFetcher::new(vec![Ok(oversized_policy_bytes())]);
        let err = refresh_policy(&fetcher, &target).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Policy(crate::policy::PolicyError::TooLarge { .. })
            ),
            "error: {err}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }

    #[test]
    fn file_fetcher_rejects_over_cap_input_with_reason() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("policy.json");
        std::fs::write(&share, oversized_policy_bytes()).unwrap();
        let fetcher = FileFetcher { path: share };

        let err = fetcher.fetch().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Policy(crate::policy::PolicyError::TooLarge { .. })
            ),
            "error: {err}"
        );
        let text = err.to_string();
        assert!(text.contains("too large"), "error must state why: {text}");
        assert!(
            text.contains(&crate::policy::MAX_POLICY_BYTES.to_string()),
            "error must name the byte limit: {text}"
        );
    }

    #[test]
    fn over_cap_current_target_is_replaced_by_a_valid_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");
        std::fs::write(&target, oversized_policy_bytes()).unwrap();

        let bytes = policy_bytes(false);
        let fetcher = FakeFetcher::new(vec![Ok(bytes.clone())]);
        assert!(matches!(
            refresh_policy(&fetcher, &target).unwrap(),
            RefreshOutcome::Applied { .. }
        ));
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
    }

    #[test]
    fn fetch_failure_creates_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("policy.json");

        let fetcher = FakeFetcher::new(vec![Err(Error::Backend("share unreachable".into()))]);
        assert!(refresh_policy(&fetcher, &target).is_err());
        assert!(!target.exists());
    }

    #[test]
    fn file_fetcher_reads_a_path_and_reports_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("policy.json");
        std::fs::write(&share, b"{}").unwrap();
        let fetcher = FileFetcher { path: share };
        assert_eq!(fetcher.fetch().unwrap(), b"{}");

        let missing = FileFetcher {
            path: dir.path().join("nope.json"),
        };
        assert!(missing.fetch().is_err());
    }

    #[test]
    fn source_kind_is_chosen_by_prefix() {
        let url = fetcher_for_source(
            "https://admin:secret@files.example.com/muten/policy.json",
            PathBuf::from("policy-fetch.ps1"),
        );
        // The label never carries the credentials from the URL.
        assert_eq!(url.label(), "https://files.example.com/muten/policy.json");

        let path = fetcher_for_source(
            r"\\fileserver\muten\policy.json",
            PathBuf::from("policy-fetch.ps1"),
        );
        assert_eq!(path.label(), r"\\fileserver\muten\policy.json");
    }

    #[test]
    fn labels_without_credentials_pass_through() {
        assert_eq!(
            sanitize_source_label("https://example.com/policy.json"),
            "https://example.com/policy.json"
        );
        assert_eq!(
            sanitize_source_label("/srv/muten/policy.json"),
            "/srv/muten/policy.json"
        );
        // An '@' in the path part is not userinfo.
        assert_eq!(
            sanitize_source_label("https://example.com/a@b/policy.json"),
            "https://example.com/a@b/policy.json"
        );
    }

    // ---- helper subprocess output bounds ----

    #[cfg(unix)]
    #[test]
    fn helper_fetcher_small_output_behaviour_is_unchanged() {
        let _guard = crate::process::test_support::SCRIPT_TEST_LOCK
            .lock()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let helper = crate::process::test_support::shell_script(
            dir.path(),
            "normal-fetcher.sh",
            r#"#!/bin/sh
printf '%s' '{"version":1,"enforce":false}' > "$7"
exit 0
"#,
        );
        let fetcher = HelperFetcher {
            powershell: helper,
            script: "policy-fetch.ps1".into(),
            url: "https://example.com/policy.json".into(),
        };

        assert_eq!(
            fetcher.fetch().unwrap(),
            br#"{"version":1,"enforce":false}"#.to_vec()
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_fetcher_rejects_over_cap_output_file() {
        let _guard = crate::process::test_support::SCRIPT_TEST_LOCK
            .lock()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let size = crate::policy::MAX_POLICY_BYTES + 1;
        let helper = crate::process::test_support::shell_script(
            dir.path(),
            "oversized-fetcher.sh",
            &format!("#!/bin/sh\nhead -c {size} /dev/zero > \"$7\"\nexit 0\n"),
        );
        let fetcher = HelperFetcher {
            powershell: helper,
            script: "policy-fetch.ps1".into(),
            url: "https://example.com/policy.json".into(),
        };

        let err = fetcher.fetch().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Policy(crate::policy::PolicyError::TooLarge { .. })
            ),
            "error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_fetcher_fails_explicitly_when_stdout_exceeds_cap() {
        let _guard = crate::process::test_support::SCRIPT_TEST_LOCK
            .lock()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let helper = crate::process::test_support::flooding_script(
            dir.path(),
            "stdout-flood.sh",
            crate::process::MAX_HELPER_OUTPUT_BYTES + 4096,
            0,
            0,
        );
        let fetcher = HelperFetcher {
            powershell: helper,
            script: "policy-fetch.ps1".into(),
            url: "https://example.com/policy.json".into(),
        };

        let err = fetcher.fetch().unwrap_err().to_string();
        assert!(
            err.contains("policy fetch helper stdout exceeded"),
            "error must identify the helper and stream: {err}"
        );
        assert!(
            err.contains(&crate::process::MAX_HELPER_OUTPUT_BYTES.to_string()),
            "error must name the byte limit: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_fetcher_bounds_over_cap_stderr_in_error() {
        let _guard = crate::process::test_support::SCRIPT_TEST_LOCK
            .lock()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let helper = crate::process::test_support::flooding_script(
            dir.path(),
            "stderr-flood.sh",
            0,
            crate::process::MAX_HELPER_OUTPUT_BYTES + 4096,
            1,
        );
        let fetcher = HelperFetcher {
            powershell: helper,
            script: "policy-fetch.ps1".into(),
            url: "https://example.com/policy.json".into(),
        };

        let err = fetcher.fetch().unwrap_err().to_string();
        let marker = format!(
            "[stderr truncated at {} bytes]",
            crate::process::MAX_HELPER_OUTPUT_BYTES
        );
        assert!(
            err.contains(&marker),
            "error must carry the marker: {err:?}"
        );
        assert!(
            err.len() <= crate::process::MAX_HELPER_OUTPUT_BYTES + marker.len() + 128,
            "error message must stay bounded, got {} bytes",
            err.len()
        );
    }
}
