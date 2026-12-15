//! Bounded capture of child-process output.
//!
//! `Command::output()` is convenient but retains everything a child writes.
//! Helpers are small trusted programs in the normal case, but a broken or
//! hostile helper must not be able to grow this process's memory without
//! bound or stuff arbitrary amounts of text into diagnostics. The capture
//! here keeps reading both pipes to EOF — so the child never stalls on a
//! full pipe — while retaining only a bounded prefix of each stream.

use std::io::{Error as IoError, Read};
use std::process::{Command, ExitStatus, Stdio};
use std::thread::JoinHandle;

/// Maximum bytes retained from each child stdout/stderr stream. Legitimate
/// helper output is nowhere near this size; the cap is a safety boundary for
/// broken or hostile helpers, matching muten-overlay's helper contract.
pub(crate) const MAX_HELPER_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// The captured result of one child process invocation.
pub(crate) struct CapturedOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) stdout_exceeded: bool,
    pub(crate) stderr_exceeded: bool,
}

/// Drain `pipe` to EOF on a background thread, retaining at most
/// [`MAX_HELPER_OUTPUT_BYTES`]. Reading continues after the cap is hit so
/// the child is never stalled by a full pipe.
fn drain_pipe<R>(pipe: Option<R>) -> JoinHandle<std::io::Result<(Vec<u8>, bool)>>
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut exceeded = false;
        if let Some(mut p) = pipe {
            let mut chunk = [0u8; 8192];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = MAX_HELPER_OUTPUT_BYTES.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                        if n > room {
                            exceeded = true;
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok((buf, exceeded))
    })
}

fn join_drain(
    handle: JoinHandle<std::io::Result<(Vec<u8>, bool)>>,
) -> std::io::Result<(Vec<u8>, bool)> {
    handle
        .join()
        .map_err(|_| IoError::other("child output drain thread panicked"))?
}

/// Run `command`, capturing stdout/stderr with per-stream retention caps.
/// The command's stdin is null, matching `Command::output()`'s noninteractive
/// behaviour; stdout and stderr are always piped regardless of any previous
/// configuration on `command`.
pub(crate) fn output_capped(command: &mut Command) -> std::io::Result<CapturedOutput> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_handle = drain_pipe(child.stdout.take());
    let stderr_handle = drain_pipe(child.stderr.take());
    let status = child.wait()?;
    let (stdout, stdout_exceeded) = join_drain(stdout_handle)?;
    let (stderr, stderr_exceeded) = join_drain(stderr_handle)?;

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_exceeded,
        stderr_exceeded,
    })
}

/// Error text for a stdout stream that exceeded the retention cap. stdout is
/// protocol-bearing on some call paths and ignored on others, but in either
/// case accepting a silently truncated prefix would hide abnormal helper
/// behaviour.
pub(crate) fn stdout_exceeded_message(subject: &str) -> String {
    format!("{subject} stdout exceeded the {MAX_HELPER_OUTPUT_BYTES}-byte limit")
}

/// Render bounded stderr exactly as the old unbounded call sites did for
/// in-cap output: lossy UTF-8, trimmed. An over-cap stream carries an explicit
/// marker so truncation is never silent when the diagnostics are surfaced.
pub(crate) fn stderr_text(stderr: &[u8], exceeded: bool) -> String {
    let mut text = String::from_utf8_lossy(stderr).trim().to_string();
    if exceeded {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&format!(
            "[stderr truncated at {MAX_HELPER_OUTPUT_BYTES} bytes]"
        ));
    }
    text
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Serialize tests that create and immediately exec shell scripts. Linux
    /// can transiently return ETXTBSY for concurrent create+exec even across
    /// separate temporary directories.
    pub(crate) static SCRIPT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(unix)]
    pub(crate) fn shell_script(dir: &std::path::Path, name: &str, body: &str) -> String {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        f.sync_all().unwrap();
        let mut perms = f.metadata().unwrap().permissions();
        perms.set_mode(0o755);
        drop(f);
        std::fs::set_permissions(&path, perms).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[cfg(unix)]
    pub(crate) fn flooding_script(
        dir: &std::path::Path,
        name: &str,
        stdout_bytes: usize,
        stderr_bytes: usize,
        code: i32,
    ) -> String {
        let stdout_cmd = format!("head -c {stdout_bytes} /dev/zero | tr '\\000' 'a'");
        let stderr_cmd = format!("head -c {stderr_bytes} /dev/zero | tr '\\000' 'a' 1>&2");
        shell_script(
            dir,
            name,
            &format!("#!/bin/sh\n{stdout_cmd}\n{stderr_cmd}\nexit {code}\n"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_cap_stderr_text_keeps_the_previous_lossy_trimmed_shape() {
        assert_eq!(
            stderr_text(b"  diagnostic text\n", false),
            "diagnostic text"
        );
        assert!(!stderr_text(b"diagnostic text", false).contains("truncated"));
    }

    #[cfg(unix)]
    #[test]
    fn capture_retains_exactly_the_cap_and_marks_only_excess() {
        let _guard = test_support::SCRIPT_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let exact = test_support::flooding_script(
            dir.path(),
            "exact.sh",
            MAX_HELPER_OUTPUT_BYTES,
            MAX_HELPER_OUTPUT_BYTES,
            0,
        );
        let mut command = Command::new(exact);
        let out = output_capped(&mut command).unwrap();
        assert_eq!(out.stdout.len(), MAX_HELPER_OUTPUT_BYTES);
        assert_eq!(out.stderr.len(), MAX_HELPER_OUTPUT_BYTES);
        assert!(!out.stdout_exceeded);
        assert!(!out.stderr_exceeded);

        let over = test_support::flooding_script(
            dir.path(),
            "over.sh",
            MAX_HELPER_OUTPUT_BYTES + 1,
            MAX_HELPER_OUTPUT_BYTES + 1,
            0,
        );
        let mut command = Command::new(over);
        let out = output_capped(&mut command).unwrap();
        assert_eq!(out.stdout.len(), MAX_HELPER_OUTPUT_BYTES);
        assert_eq!(out.stderr.len(), MAX_HELPER_OUTPUT_BYTES);
        assert!(out.stdout_exceeded);
        assert!(out.stderr_exceeded);
    }

    #[cfg(unix)]
    #[test]
    fn capture_bounds_stderr_while_draining_to_eof() {
        let _guard = test_support::SCRIPT_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let script = test_support::flooding_script(
            dir.path(),
            "stderr.sh",
            0,
            MAX_HELPER_OUTPUT_BYTES + 4096,
            0,
        );
        let mut command = Command::new(script);
        let out = output_capped(&mut command).unwrap();
        assert_eq!(out.stderr.len(), MAX_HELPER_OUTPUT_BYTES);
        assert!(out.stderr_exceeded);
        let text = stderr_text(&out.stderr, out.stderr_exceeded);
        assert!(text.contains(&format!(
            "[stderr truncated at {MAX_HELPER_OUTPUT_BYTES} bytes]"
        )));
    }
}
