//! End-to-end tests for the real Wayland reference helper script.
//! The compositor tools are stubbed on PATH so the shipped shell artifact
//! itself is exercised, matching the Linux/macOS helper-reference tests.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn write_executable(dir: &std::path::Path, name: &str, contents: &str) {
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
}

fn run_wayland_helper(dir: &std::path::Path) -> std::process::Output {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../installer/overlay-helper/muten-overlay-helper-wayland.sh"
    );
    let path_with_fakes = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new("sh")
        .arg(script)
        .arg("enumerate")
        .env("PATH", path_with_fakes)
        .env("WAYLAND_DISPLAY", "wayland-0")
        .stdin(Stdio::null())
        .output()
        .expect("run the real wayland helper script")
}

/// Silent-emptying regression guard: once `lswt` has been selected, a
/// failure of the actual listing call means the compositor/tool path is
/// broken. Printing `[]` would make the daemon classify nothing instead
/// of auditing an enumeration error.
#[test]
fn enumerate_fails_explicitly_when_lswt_listing_fails() {
    let dir = tempfile::tempdir().unwrap();
    write_executable(
        dir.path(),
        "lswt",
        "#!/bin/sh\n\
         if [ \"$1\" = \"-j\" ]; then exit 0; fi\n\
         echo 'foreign-toplevel protocol vanished' >&2\n\
         exit 1\n",
    );
    let output = run_wayland_helper(dir.path());
    assert!(
        !output.status.success(),
        "a failed compositor query must not be reported as an empty desktop: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("window enumeration failed")
            || stderr.contains("foreign-toplevel protocol vanished"),
        "stderr must surface the real enumeration failure: {stderr}"
    );
}
