//! CLI conformance tests for the `--json` contract and exit codes
//! (SPECIFICATION.md §10/§11). These spawn the built binary and feed
//! window JSON on stdin, so they exercise the real argument parsing,
//! serialization, and process exit codes end to end.

#[cfg(unix)]
use muten_overlay::sink::verify_chain_continued;
use std::io::Write;
use std::process::{Command, Stdio};

/// Run `muten-overlay <args>` with `stdin`, returning (exit code, stdout).
fn run(args: &[&str], stdin: &str) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn muten-overlay");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
    )
}

/// Run `muten-overlay <args>` with `stdin`, returning exit code, stdout, and stderr.
fn run_with_stderr(args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn muten-overlay");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

const SCAM: &str = r#"{"title":"your computer is infected — call 1-800-555-0100",
  "coverage_percent":100,"topmost":true,"has_close_button":false,
  "blocks_input":true,"origin":"unsolicited","age_ms":200}"#;

#[test]
fn classify_json_emits_schema_and_block_exit() {
    let (code, out) = run(&["classify", "-", "--json"], SCAM);
    assert_eq!(code, 6, "scam window should exit 6 (Block)");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
    assert_eq!(v["decision"], "block");
    assert!(v["score"].is_number());
    assert!(v["signals"].is_array());
    assert!(
        v["explanation"].is_string(),
        "schema §11 requires explanation"
    );
}

#[test]
fn classify_json_accepts_partial_window() {
    // §2.2: missing fields default — a minimal window must still classify.
    let (code, out) = run(&["classify", "-", "--json"], r#"{"title":"hi"}"#);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["decision"], "allow");
}

#[test]
fn enforce_json_is_array_with_block_exit() {
    let windows = format!(r#"[{{"id":"w1",{}}}]"#, &SCAM[1..SCAM.len() - 1]);
    let (code, out) = run(&["enforce", "-", "--json"], &windows);
    assert_eq!(code, 6);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v.is_array());
    assert_eq!(v[0]["decision"], "block");
    assert_eq!(v[0]["window_id"], "w1");
}

#[test]
fn monitor_json_emits_events_document() {
    let windows = format!(r#"[{{"id":"w1",{}}}]"#, &SCAM[1..SCAM.len() - 1]);
    let (code, out) = run(&["monitor", "-", "--sweeps", "2", "--json"], &windows);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["sweeps"], 2);
    assert!(v["events"].is_array());
    assert_eq!(v["events"][0]["kind"], "overlay_blocked");
}

/// Regression guard: `ChainedFileSink` creates its file lazily on the
/// first `emit()`. An all-benign window list fires zero Block/Suspicious/
/// scareware events, so the file may never be created at all — a common,
/// healthy scenario that must exit 0 with zero counts, not crash trying to
/// read a file that was never written.
#[test]
fn monitor_with_audit_log_and_metrics_on_all_benign_windows_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    let audit_log = dir.path().join("audit.log");
    let metrics = dir.path().join("metrics.prom");
    let windows = r#"[{"id":"a","title":"My App","coverage_percent":10,"has_close_button":true}]"#;

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "monitor",
            "-",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(windows.as_bytes())
        .unwrap();
    let status = child.wait().unwrap();

    assert_eq!(
        status.code(),
        Some(0),
        "an all-benign monitor run must not fail just because no audit \
         events (and therefore no audit-log file) were ever produced"
    );
    let metrics_text = std::fs::read_to_string(&metrics).expect("metrics written");
    assert!(metrics_text.contains("muten_blocks_total 0"));
}

// ── --stream (NDJSON) contract ─────────────────────────────────────

// NDJSON requires one JSON object per *line*; SCAM spans multiple lines,
// so use a compact single-line variant for streaming tests.
const SCAM_LINE: &str = r#"{"title":"your computer is infected call 1-800-555-0100","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited","age_ms":200}"#;
const BENIGN: &str = r#"{"title":"My App","coverage_percent":10,"topmost":false,"has_close_button":true,"blocks_input":false,"origin":"user_initiated"}"#;

#[test]
fn stream_single_block_exits_6_and_emits_ndjson() {
    let (code, out) = run(&["classify", "-", "--stream"], SCAM_LINE);
    assert_eq!(code, 6, "--stream of one Block window must exit 6");
    // Output must be exactly one line of valid JSON.
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "one input line → one output line");
    let v: serde_json::Value = serde_json::from_str(lines[0]).expect("NDJSON line is valid JSON");
    assert_eq!(v["decision"], "block");
    assert!(v["signals"].is_array());
    assert!(
        v["explanation"].is_string(),
        "stream output includes explanation"
    );
}

#[test]
fn stream_worst_exit_code_aggregated() {
    // Block + Allow → exit 6 (worst).
    let ndjson = format!("{SCAM_LINE}\n{BENIGN}\n");
    let (code, out) = run(&["classify", "-", "--stream"], &ndjson);
    assert_eq!(code, 6, "worst of Block+Allow is Block (exit 6)");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "two inputs → two outputs");
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(first["decision"], "block");
    assert_eq!(second["decision"], "allow");
}

#[test]
fn stream_all_allow_exits_0() {
    let ndjson = format!("{BENIGN}\n{BENIGN}\n");
    let (code, _out) = run(&["classify", "-", "--stream"], &ndjson);
    assert_eq!(code, 0, "all-Allow stream must exit 0");
}

#[test]
fn stream_empty_lines_skipped() {
    // A blank line between two valid windows must be silently skipped.
    let ndjson = format!("{BENIGN}\n\n{BENIGN}\n");
    let (code, out) = run(&["classify", "-", "--stream"], &ndjson);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "empty line skipped — 2 inputs → 2 outputs");
}

#[test]
fn stream_invalid_json_line_exits_1() {
    let (code, _out) = run(&["classify", "-", "--stream"], "not-json\n");
    assert_eq!(code, 1, "malformed NDJSON line must exit 1");
}

#[test]
fn stream_empty_input_exits_0() {
    // An entirely empty NDJSON stream (no windows) is not an error.
    let (code, out) = run(&["classify", "-", "--stream"], "");
    assert_eq!(code, 0, "empty stream exits 0 (no worst code)");
    assert_eq!(out.trim(), "", "no output for empty input");
}

// ── triage subcommand (9th lens, operational) ───────────────────────────────

/// A catastrophic-loss scam (pig-butchering crypto-drain) and a smaller
/// gift-card tech-support scam, given in *reverse* priority order on input.
const TRIAGE_BATCH: &str = r#"[
  {"id":"low-benign","title":"my vacation photos","coverage_percent":40,"has_close_button":true},
  {"id":"hi-giftcard","title":"your computer is locked buy gift card and send codes to microsoft support 1-800-555-0100","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited"},
  {"id":"top-pig","title":"vip trading group guaranteed profit connect your wallet seed phrase required to claim bonus","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited"}
]"#;

#[test]
fn triage_json_sorts_by_descending_priority() {
    let (code, out) = run(&["triage", "-", "--json"], TRIAGE_BATCH);
    assert_eq!(code, 6, "at least one Block window → exit 6");
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON array");
    assert!(v.is_array());
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 3, "all three windows present");

    // Catastrophic pig-butchering must sort first, gift-card second, benign last.
    assert_eq!(arr[0]["id"], "top-pig");
    assert_eq!(arr[1]["id"], "hi-giftcard");
    assert_eq!(arr[2]["id"], "low-benign");

    // Scores must be monotonically non-increasing (the sort invariant).
    let s0 = arr[0]["priority_score"].as_u64().unwrap();
    let s1 = arr[1]["priority_score"].as_u64().unwrap();
    let s2 = arr[2]["priority_score"].as_u64().unwrap();
    assert!(s0 >= s1 && s1 >= s2, "priority_score must be sorted desc");

    // Schema spot-check on the top record.
    assert_eq!(arr[0]["priority"], "critical");
    assert_eq!(arr[0]["p_label"], "P1");
    assert!(arr[0]["campaign_bucket"].is_string());
    assert!(arr[0]["signal_fingerprint"].is_string());
}

#[test]
fn triage_all_benign_exits_0() {
    let windows = r#"[{"id":"a","title":"hello","has_close_button":true},
                      {"id":"b","title":"world","has_close_button":true}]"#;
    let (code, out) = run(&["triage", "-", "--json"], windows);
    assert_eq!(code, 0, "no Block window → exit 0");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
}

#[test]
fn triage_text_output_is_priority_first() {
    let (code, out) = run(&["triage", "-"], TRIAGE_BATCH);
    assert_eq!(code, 6);
    // The first printed row is the highest-priority window (top-pig, P1).
    let first = out.lines().next().expect("at least one row");
    assert!(first.starts_with("P1"), "top row must be P1: {first:?}");
    assert!(
        first.contains("top-pig"),
        "top row must be top-pig: {first:?}"
    );
}

// ── bounded input surfaces ────────────────────────────────────────────────

fn oversized_window_json() -> String {
    // Valid JSON whose title alone is one byte over the 16 MiB input cap.
    let title = "a".repeat(16 * 1024 * 1024 + 1);
    format!(r#"{{"title":"{title}","coverage_percent":10,"has_close_button":true}}"#)
}

#[test]
fn classify_rejects_over_cap_window_input_before_parsing() {
    let (code, _out, err) = run_with_stderr(&["classify", "-"], &oversized_window_json());
    assert_ne!(code, 0, "over-cap input must fail closed");
    assert!(
        err.contains("exceeds the 16 MiB input cap"),
        "stderr must name the input cap, not a JSON parse detail: {err}"
    );
}

#[test]
fn stream_rejects_an_over_cap_line_before_parsing() {
    let (code, _out, err) =
        run_with_stderr(&["classify", "-", "--stream"], &oversized_window_json());
    assert_ne!(code, 0, "over-cap stream line must fail closed");
    assert!(
        err.contains("exceeds the 16 MiB input cap"),
        "stderr must name the per-line cap: {err}"
    );
}

#[test]
fn enforce_rejects_over_cap_batch_input_before_parsing() {
    let inner = oversized_window_json();
    let object = &inner[1..inner.len() - 1];
    let batch = format!(r#"[{{"id":"w1",{object}}}]"#);
    let (code, _out, err) = run_with_stderr(&["enforce", "-"], &batch);
    assert_ne!(code, 0, "over-cap batch input must fail closed");
    assert!(
        err.contains("exceeds the 16 MiB input cap"),
        "stderr must name the input cap: {err}"
    );
}

#[test]
fn rules_command_rejects_over_cap_rules_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.txt");
    std::fs::write(&path, format!("host: {}", "a".repeat(16 * 1024 * 1024 + 1))).unwrap();
    let (code, _out, err) = run_with_stderr(&["rules", path.to_str().unwrap()], "");
    assert_ne!(code, 0, "over-cap rules input must fail closed");
    assert!(
        err.contains("exceeds the 16 MiB input cap"),
        "stderr must name the rules cap: {err}"
    );
}

#[test]
fn verify_rejects_over_cap_audit_log_before_hashing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    std::fs::write(&path, "x".repeat(64 * 1024 * 1024 + 1)).unwrap();
    let (code, _out, err) = run_with_stderr(&["verify", path.to_str().unwrap()], "");
    assert_ne!(code, 0, "over-cap audit input must fail closed");
    assert!(
        err.contains("exceeds the 64 MiB input cap"),
        "stderr must name the audit-log cap: {err}"
    );
}

// ── daemon subcommand (real continuous protection loop) ─────────────────────
//
// Unlike `enforce`/`monitor` (dry-run, replay a static window list against
// NullController), `daemon` shells out to a real platform helper via
// SubprocessController and loops forever until a stop-flag file appears.
// These tests spawn the real binary against a fake shell-script helper
// (mirroring controller.rs's own `fake_helper` unit-test technique) so the
// whole probe→loop→dismiss→audit→graceful-stop path is exercised end to end,
// not just the library call underneath it.

#[cfg(unix)]
fn audit_rotation_archives(dir: &std::path::Path, log_name: &str) -> Vec<std::path::PathBuf> {
    let prefix = format!("{log_name}.");
    let daemon_lock = format!("{log_name}.lock");
    let sink_lock = format!("{log_name}.sink.lock");
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(&prefix)
                        && name != daemon_lock.as_str()
                        && name != sink_lock.as_str()
                })
        })
        .collect();
    paths.sort();
    paths
}

#[cfg(unix)]
fn write_fake_daemon_helper(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("helper.sh");
    let json = r#"[{"id":"w1","window":{"title":"your computer is infected call microsoft support 1-800-555-0100","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited","age_ms":200}}]"#;
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n\
         --probe) exit 0 ;;\n\
         enumerate) echo '{json}' ;;\n\
         dismiss) exit 0 ;;\n\
         *) exit 1 ;;\n\
         esac\n"
    );
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn daemon_fails_fast_on_unavailable_helper() {
    let dir = tempfile::tempdir().unwrap();
    let audit_log = dir.path().join("audit.log");
    let child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            "/nonexistent/muten-helper-xyz",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(
        child.code(),
        Some(1),
        "an unavailable helper must fail fast, not loop"
    );
    assert!(
        !audit_log.exists(),
        "no audit log should be created before the probe check passes"
    );
}

#[cfg(unix)]
#[test]
fn daemon_runs_sweeps_and_stops_gracefully_on_stop_flag() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let metrics = dir.path().join("metrics.prom");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Let it complete a handful of sweeps against the fake helper, then
    // signal a graceful stop the same way a service manager's `ExecStop`
    // would (touch the flag file — no signal handler, per the crate's
    // forbid(unsafe_code) constraint).
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&stop_flag, "").unwrap();

    let status = child.wait().expect("daemon exits");
    assert_eq!(status.code(), Some(0), "graceful stop must exit 0");

    // The audit log is a real, verifiable hash chain — not a stub.
    let log_text = std::fs::read_to_string(&audit_log).expect("audit log written");
    assert!(!log_text.trim().is_empty(), "at least one sweep occurred");
    for line in log_text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).expect("valid JSONL event");
        assert!(v["kind"].is_string());
        assert!(v["hash"].is_string());
    }

    // Prometheus metrics reflect real, non-zero activity.
    let metrics_text = std::fs::read_to_string(&metrics).expect("metrics written");
    assert!(metrics_text.contains("muten_sweeps_total"));
    assert!(!metrics_text.contains("muten_sweeps_total 0"));
    assert!(
        metrics_text.contains("muten_dismissals_total")
            && !metrics_text.contains("muten_dismissals_total 0"),
        "the scam window returned by the fake helper should have been dismissed: {metrics_text}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_audits_and_warns_once_when_dismiss_repeatedly_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("helper-failing-dismiss.sh");
    let json = r#"[{"id":"w1","window":{"title":"your computer is infected call microsoft support 1-800-555-0100","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited","age_ms":200}}]"#;
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n\
         --probe) exit 0 ;;\n\
         enumerate) echo '{json}' ;;\n\
         dismiss) echo 'wmctrl refused' >&2; exit 1 ;;\n\
         *) exit 1 ;;\n\
         esac\n"
    );
    std::fs::write(&helper, script).unwrap();
    let mut perms = std::fs::metadata(&helper).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&helper, perms).unwrap();

    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "30",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");
    std::thread::sleep(std::time::Duration::from_millis(180));
    std::fs::write(&stop_flag, "").unwrap();
    let out = child.wait_with_output().expect("daemon exits");
    assert_eq!(
        out.status.code(),
        Some(0),
        "a broken dismiss path must not kill the protection loop: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let log_text = std::fs::read_to_string(&audit_log).expect("audit log written");
    assert!(
        log_text.contains("\"dismiss_error\""),
        "the audit log must distinguish helper failure from an already-gone window: {log_text}"
    );
    assert!(
        log_text.contains("wmctrl refused"),
        "the controller's error text must reach the audit log: {log_text}"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let warnings = stderr.matches("window dismissal is failing").count();
    assert_eq!(
        warnings, 1,
        "a continuous failure streak must warn once, not every sweep: {stderr}"
    );
}

/// Regression guard for DR-5 (stop-flag response latency): before the fix,
/// the daemon slept for the *entire* configured `--interval-ms` in one
/// unbroken `thread::sleep` between sweeps, only checking the stop flag
/// once per sweep — so a large, operator-configured interval (a daemon
/// left mostly idle to save CPU on a large fleet) meant a graceful stop
/// could take up to that whole interval to take effect. Uses an interval
/// (5s) far longer than the fix's 250ms stop-check granularity: the daemon
/// must exit well before the interval elapses, proving the stop flag is
/// checked in short chunks rather than only between sweeps.
#[cfg(unix)]
#[test]
fn daemon_stop_flag_takes_effect_promptly_on_a_long_interval() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "5000",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Let the first sweep complete and the loop enter its long sleep, then
    // request a stop almost immediately — well inside the 5s interval.
    std::thread::sleep(std::time::Duration::from_millis(200));
    std::fs::write(&stop_flag, "").unwrap();

    let start = std::time::Instant::now();
    let status = child.wait().expect("daemon exits");
    let elapsed = start.elapsed();

    assert_eq!(status.code(), Some(0), "graceful stop must exit 0");
    assert!(
        elapsed < std::time::Duration::from_millis(2000),
        "stop flag should take effect within a couple of 250ms check \
         intervals, not the full 5s --interval-ms; took {elapsed:?}"
    );
}

/// End-to-end regression guard for DR-3 (blocklist hot-reload): editing
/// `--rules` in place must take effect on the running daemon within a few
/// sweeps, with no restart. Before the fix, `--rules` was only ever read
/// once at startup — an operator adding a newly discovered scam host had
/// no way to apply it without stopping and restarting the whole daemon
/// (a real availability gap on a fleet where a rules push shouldn't
/// require a coordinated restart).
#[cfg(unix)]
#[test]
fn daemon_reloads_rules_file_edited_while_running() {
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("host-window-helper.sh");
    // A window that is completely benign under the built-in heuristics
    // (no fullscreen/topmost/no-close/blocks-input/unsolicited signals) —
    // the ONLY way it can ever be flagged is a `host:` blocklist hit.
    let json = r#"[{"id":"w1","window":{"title":"quarterly report","url":"http://internal-portal.example/view","coverage_percent":0,"topmost":false,"has_close_button":true,"blocks_input":false,"origin":"unknown","age_ms":0}}]"#;
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n--probe) exit 0 ;;\nenumerate) echo '{json}' ;;\ndismiss) exit 0 ;;\n*) exit 1 ;;\nesac\n"
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();
    }

    let rules_path = dir.path().join("rules.txt");
    std::fs::write(&rules_path, "host: unrelated-domain.example\n").unwrap();
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--rules",
            rules_path.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "40",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // A handful of sweeps against a rules file that does NOT match this
    // window's host — must produce zero detections.
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !audit_log.exists()
            || !std::fs::read_to_string(&audit_log)
                .unwrap()
                .contains("overlay_blocked"),
        "the window's host must not match the original rules file"
    );

    // Edit the rules file in place, as an operator pushing an update
    // would (e.g. via MDM), while the daemon keeps running.
    std::fs::write(&rules_path, "host: internal-portal.example\n").unwrap();

    // Enough further sweeps (40ms interval) for the reload to be picked
    // up and for the now-matching window to be classified and dismissed.
    std::thread::sleep(std::time::Duration::from_millis(400));
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");
    assert_eq!(status.code(), Some(0));

    let log_text = std::fs::read_to_string(&audit_log)
        .expect("audit log written once the reloaded rule starts matching");
    let blocked_line = log_text
        .lines()
        .find(|l| l.contains("overlay_blocked"))
        .unwrap_or_else(|| {
            panic!(
                "no overlay_blocked event — the edited rules file was never reloaded:\n{log_text}"
            )
        });
    let ev: serde_json::Value = serde_json::from_str(blocked_line).unwrap();
    assert_eq!(ev["detail"]["matched_rule"], "internal-portal.example");
}

/// Regression guard: `ChainedFileSink` creates its file lazily on the
/// first `emit()`. A helper that only ever enumerates an empty desktop
/// fires zero audit events, so the audit-log file may genuinely never be
/// created — a common, healthy scenario (the machine has no scam overlays
/// on it) that must exit 0, not crash trying to read a file that was
/// never written.
#[cfg(unix)]
fn write_quiet_daemon_helper(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("quiet-helper.sh");
    let script = "#!/bin/sh\ncase \"$1\" in\n\
                  --probe) exit 0 ;;\n\
                  enumerate) echo '[]' ;;\n\
                  dismiss) exit 2 ;;\n\
                  *) exit 1 ;;\n\
                  esac\n";
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn daemon_exits_cleanly_when_no_events_are_ever_emitted() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_quiet_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let metrics = dir.path().join("metrics.prom");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");

    assert_eq!(
        status.code(),
        Some(0),
        "a daemon that never sees a scam window must still exit 0 on \
         graceful stop, even though the audit-log file was never created"
    );
    let metrics_text = std::fs::read_to_string(&metrics).expect("metrics written");
    assert!(metrics_text.contains("muten_blocks_total 0"));
}

/// Regression guard for the `--helper-timeout-ms` CLI flag itself.
///
/// `subprocess_available_returns_false_on_hung_helper_within_timeout` in
/// controller.rs already proves the *library* timeout mechanism works, but
/// nothing previously proved the CLI actually threads `--helper-timeout-ms`
/// through to `SubprocessController::with_timeout` — a refactor could
/// silently drop that wiring (e.g. reverting to `SubprocessController::new`,
/// which uses the library's own default) and no test would catch it. This
/// spawns a helper that hangs for a full hour and asserts the *whole
/// process* (not just the library call) exits promptly once the configured
/// timeout elapses, not after some much longer fallback or never.
#[cfg(unix)]
fn write_hanging_daemon_helper(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("hang-helper.sh");
    std::fs::write(&path, "#!/bin/sh\nsleep 3600\n").unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn daemon_cli_helper_timeout_ms_flag_bounds_a_hung_probe() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_hanging_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");

    let start = std::time::Instant::now();
    let status = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--helper-timeout-ms",
            "300",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let elapsed = start.elapsed();

    assert_eq!(
        status.code(),
        Some(1),
        "the startup probe against a hung helper must fail (exit 1), not hang"
    );
    assert!(
        // Deliberately tight: the library's own default timeout (used if
        // --helper-timeout-ms were silently dropped and the CLI fell back
        // to SubprocessController::new) is 5000ms. A threshold near 5s
        // would not distinguish "the flag worked" from "the flag was
        // silently ignored" — 2s comfortably separates the two while
        // leaving generous margin above the requested 300ms.
        elapsed < std::time::Duration::from_secs(2),
        "with --helper-timeout-ms 300, the probe must fail in ~300ms, not \
         the library's 5000ms default, took {elapsed:?} — this likely means \
         the CLI flag stopped reaching SubprocessController::with_timeout"
    );
}

/// Regression guard for the single-instance lock: `ChainedFileSink::open`
/// has no cross-process coordination, so two daemon instances pointed at
/// the same `--audit-log` would each start from the same chain head and
/// race to append, corrupting the tamper-evident hash chain. The daemon
/// must refuse to start a second instance against the same audit log, and
/// must release the lock on a graceful stop so a subsequent (non-
/// concurrent) restart isn't blocked by its own prior run.
#[cfg(unix)]
#[test]
fn daemon_refuses_second_instance_on_same_audit_log_and_releases_lock_on_stop() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_quiet_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let mut first = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn first daemon");

    // Give the first instance time to acquire the lock before racing a
    // second one against it.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let lock_path = dir.path().join("audit.log.lock");
    assert!(
        lock_path.exists(),
        "the first instance must hold a visible lock file while running"
    );

    let second_status = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run second daemon");
    assert_eq!(
        second_status.code(),
        Some(1),
        "a second instance against the same audit log must refuse to start, \
         not race the first instance's writes"
    );

    // Stop the first instance gracefully and confirm the lock is released
    // (not left stale after a clean shutdown).
    std::fs::write(&stop_flag, "").unwrap();
    let first_status = first.wait().expect("first daemon exits");
    assert_eq!(first_status.code(), Some(0));
    assert!(
        !lock_path.exists(),
        "a graceful stop must release the lock file so a later restart isn't blocked"
    );
}

/// Regression guard for the cross-process sink race: the daemon lock
/// only refuses a second *daemon*. A `monitor --audit-log <same path>`
/// run while the daemon is live is a second writer the daemon lock
/// never governed — before `ChainedFileSink` learned to coordinate
/// (re-sync under a per-append lock), the monitor's events forked the
/// chain: the daemon kept chaining onto its own cached head, `verify`
/// reported the log TAMPERED, and the poisoned log refused every
/// later open. With coordination, both writers' events land in one
/// valid chain and the daemon's shutdown self-verification passes.
#[cfg(unix)]
#[test]
fn monitor_against_live_daemon_log_keeps_chain_valid() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let windows_path = dir.path().join("windows.json");
    let windows = format!(r#"[{{"id":"m1",{}}}]"#, &SCAM[1..SCAM.len() - 1]);
    std::fs::write(&windows_path, windows).unwrap();

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Wait until the daemon is actually writing events (not merely
    // started), so the monitor run below races a live writer.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let lines = std::fs::read_to_string(&audit_log)
            .map(|t| t.lines().count())
            .unwrap_or(0);
        if lines >= 2 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never wrote audit events"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    // The second writer: a short-lived monitor run against the same
    // log, while the daemon is still sweeping.
    let monitor_status = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "monitor",
            windows_path.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--sweeps",
            "3",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run monitor");
    assert_eq!(
        monitor_status.code(),
        Some(0),
        "monitor against a live daemon's log must succeed, not corrupt it"
    );

    // Stop the daemon: its shutdown path re-verifies the whole log, so
    // exit 0 proves the interleaved writes stayed one valid chain.
    std::fs::write(&stop_flag, "").unwrap();
    let daemon_status = daemon.wait().expect("daemon exits");
    assert_eq!(
        daemon_status.code(),
        Some(0),
        "daemon must stop gracefully with a verifiable log after the monitor run"
    );

    let (code, _) = run(&["verify", audit_log.to_str().unwrap()], "");
    assert_eq!(code, 0, "the shared log must verify after both writers");
}

/// Regression guard: `--metrics` must reflect live activity *while the
/// daemon is still running*, not only once at graceful shutdown. A daemon
/// is meant to run for weeks; if the metrics file only existed/updated at
/// shutdown, node_exporter's textfile collector would see nothing the
/// entire time the daemon is healthy — exactly when an operator most
/// wants a live view. This polls the metrics file *before* signaling
/// stop and asserts it already shows non-zero activity.
#[cfg(unix)]
#[test]
fn daemon_metrics_update_live_before_graceful_stop() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let metrics = dir.path().join("metrics.prom");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "30",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Poll (rather than a single fixed sleep) so this isn't flaky on a
    // loaded CI runner — but bounded, so a real regression (metrics only
    // written at shutdown) fails the test instead of hanging.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut saw_live_activity = false;
    while std::time::Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&metrics) {
            if text.contains("muten_blocks_total")
                && !text.contains("muten_blocks_total 0")
                && !stop_flag.exists()
            {
                saw_live_activity = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // Clean up regardless of outcome so the spawned process never leaks.
    std::fs::write(&stop_flag, "").unwrap();
    let _ = child.wait();

    assert!(
        saw_live_activity,
        "metrics must show non-zero muten_blocks_total WHILE the daemon is \
         still running (stop-flag not yet created) — if this only becomes \
         true after the stop-flag exists, metrics regressed to \
         write-once-at-shutdown"
    );
}

/// Regression guard: metrics are observability, not the mission. A failed
/// metrics write (here: the metrics path points into a directory that
/// doesn't exist, exactly what happens on a fleet host without
/// node_exporter installed) must never kill the protection loop — the
/// daemon keeps sweeping and still exits 0 on a graceful stop.
#[cfg(unix)]
#[test]
fn daemon_survives_unwritable_metrics_path() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    // Deliberately inside a directory that does not exist.
    let metrics = dir.path().join("no-such-dir").join("metrics.prom");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "30",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Wait until several sweeps have actually been audited before signaling
    // stop — with the old `?` propagation the daemon would have died with
    // exit 1 on the very first sweep's metrics write. A fixed sleep races
    // process scheduling on a loaded host: the stop flag can otherwise be
    // written before the second sweep has run. Bound the wait so such a
    // regression still fails the test instead of hanging it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let audit_lines = std::fs::read_to_string(&audit_log)
            .map(|text| text.lines().count())
            .unwrap_or(0);
        if audit_lines >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");

    assert_eq!(
        status.code(),
        Some(0),
        "an unwritable metrics path must not kill the protection loop"
    );
    // And it genuinely kept protecting: the scam window was dismissed and
    // audited across multiple sweeps despite every metrics write failing.
    let log_text = std::fs::read_to_string(&audit_log).expect("audit log written");
    assert!(
        log_text.lines().count() >= 2,
        "expected multiple sweeps' worth of audit events, got:\n{log_text}"
    );
}

/// End-to-end proof that DR-1 is closed: a helper that reports the owning
/// process name in its enumerate payload drives the rogue-AV path in real
/// daemon mode — `scareware_detected` lands in the audit log and
/// `muten_scareware_total` in the metrics — with a benign window title, so
/// only the `process:` blocklist rule (not any title heuristic) can be
/// responsible for the detection.
#[cfg(unix)]
#[test]
fn daemon_process_reporting_drives_rogue_av_detection_end_to_end() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();

    // Helper: benign-looking window, but owned by a blocklisted rogue-AV
    // process. Old-format helpers omit "process"; this one reports it.
    let helper = dir.path().join("helper.sh");
    let json = r#"[{"id":"w1","process":"SystemGuard 2026","window":{"title":"scan complete","coverage_percent":40,"topmost":false,"has_close_button":true,"blocks_input":false,"origin":"unknown","age_ms":0}}]"#;
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n--probe) exit 0 ;;\nenumerate) echo '{json}' ;;\ndismiss) exit 0 ;;\n*) exit 1 ;;\nesac\n"
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&helper).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&helper, perms).unwrap();

    let rules = dir.path().join("rules.txt");
    std::fs::write(&rules, "process: systemguard2026\n").unwrap();

    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");
    let metrics = dir.path().join("metrics.prom");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--rules",
            rules.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "50",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--metrics",
            metrics.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");
    assert_eq!(status.code(), Some(0));

    let log_text = std::fs::read_to_string(&audit_log).expect("audit log written");
    let scareware_line = log_text
        .lines()
        .find(|l| l.contains("scareware_detected"))
        .unwrap_or_else(|| {
            panic!("no scareware_detected event — process reporting is not reaching assess():\n{log_text}")
        });
    let ev: serde_json::Value = serde_json::from_str(scareware_line).unwrap();
    assert_eq!(ev["detail"]["matched_process"], "systemguard2026");
    assert!(ev["detail"]["signals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "rogue_av_process"));

    let metrics_text = std::fs::read_to_string(&metrics).expect("metrics written");
    assert!(
        metrics_text.contains("muten_scareware_total")
            && !metrics_text.contains("muten_scareware_total 0"),
        "muten_scareware_total must be non-zero: {metrics_text}"
    );
}

/// End-to-end regression guard for DR-11: a helper that reports the SAME
/// static, benign window every sweep (never disappearing) must never
/// trigger `scareware_detected`. Before the fix, `Monitor::sweep` recorded
/// a repeat-tracker "appearance" for every enumerated window every sweep
/// regardless of whether it was new or just still on screen, so any
/// long-lived window crossed REPEAT_THRESHOLD=3 after 3 sweeps and fired
/// scareware_detected forever — a real, reproduced false positive
/// (docs/FEATURE_AUDIT_2026H2.md DR-11) that would have flagged nearly
/// every normal window left open on a real host, since every OS helper
/// reports `origin:"unknown"` (never `user_initiated`), so the pre-
/// existing UserInitiated carve-out never applied on a real machine.
#[cfg(unix)]
#[test]
fn daemon_long_lived_benign_window_never_triggers_repeated_flood() {
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("steady-helper.sh");
    let json = r#"[{"id":"w1","window":{"title":"my ordinary steady app","coverage_percent":15,"topmost":false,"has_close_button":true,"blocks_input":false,"origin":"unknown","age_ms":0}}]"#;
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n--probe) exit 0 ;;\nenumerate) echo '{json}' ;;\ndismiss) exit 2 ;;\n*) exit 1 ;;\nesac\n"
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();
    }

    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "40",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Comfortably more than REPEAT_THRESHOLD (3) sweeps' worth of time —
    // the bug fired continuously from the 3rd sweep onward, so this
    // window is generous enough to catch a regression reliably.
    std::thread::sleep(std::time::Duration::from_millis(500));
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");
    assert_eq!(status.code(), Some(0));

    // ChainedFileSink creates its file lazily on first emit(); zero
    // scareware/block/suspicious events across many sweeps of a benign
    // window means the file legitimately never gets created at all —
    // itself a strong pass signal, and consistent with the DR-4 fix.
    if audit_log.exists() {
        let log_text = std::fs::read_to_string(&audit_log).unwrap();
        assert!(
            !log_text.contains("scareware_detected"),
            "a long-lived benign window must never trigger scareware_detected: {log_text}"
        );
    }
}

/// End-to-end regression guard for the DR-2 `age_ms` inference fix: a
/// window present since the daemon's very first sweep reports `age_ms: 0`
/// ("unknown") forever, since every real OS helper never reports a
/// nonzero age. `Monitor::sweep` infers an age from how long it has
/// tracked the window itself when the helper doesn't know — but a window
/// that was already open before the daemon started must never have that
/// inferred age trusted, or it would look freshly-popped (`very_new`,
/// which the scorer only awards for a real nonzero age under 1s) for a
/// few sweeps right after every daemon restart. This window's score
/// (`unsolicited` 25 + `topmost` 15 = 40) sits just below
/// `SUSPICIOUS_THRESHOLD` (50) without `very_new`, and would cross it
/// (50) with `very_new`'s +10 if the age were (wrongly) trusted — so any
/// `overlay_suspicious` event here proves the regression.
#[cfg(unix)]
#[test]
fn daemon_startup_cohort_window_never_treated_as_very_new() {
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("startup-helper.sh");
    let json = r#"[{"id":"w1","window":{"title":"quarterly report viewer","coverage_percent":0,"topmost":true,"has_close_button":true,"blocks_input":false,"origin":"unsolicited","age_ms":0}}]"#;
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n--probe) exit 0 ;;\nenumerate) echo '{json}' ;;\ndismiss) exit 2 ;;\n*) exit 1 ;;\nesac\n"
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();
    }

    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let mut child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "40",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    // Many closely-spaced sweeps of the same never-absent window — if its
    // age were (wrongly) inferred from first-seen time, most of these
    // sweeps would compute an age well under 1000ms and trip very_new.
    std::thread::sleep(std::time::Duration::from_millis(500));
    std::fs::write(&stop_flag, "").unwrap();
    let status = child.wait().expect("daemon exits");
    assert_eq!(status.code(), Some(0));

    if audit_log.exists() {
        let log_text = std::fs::read_to_string(&audit_log).unwrap();
        assert!(
            !log_text.contains("overlay_suspicious"),
            "a window present since the daemon's first sweep must never be scored as very_new: {log_text}"
        );
    }
}

/// End-to-end proof for DR-4: with `--max-audit-log-bytes`, the real daemon
/// rotates a size-capped audit log at a sweep boundary, preserves the old
/// file under a timestamped sibling name, starts the replacement file with a
/// `log_rotation` marker, and keeps writing events into that continued chain.
#[cfg(unix)]
#[test]
fn daemon_rotates_audit_log_at_size_cap_and_preserves_chain_continuity() {
    let dir = tempfile::tempdir().unwrap();
    let helper = write_fake_daemon_helper(dir.path());
    let audit_log = dir.path().join("audit.log");
    let stop_flag = dir.path().join("stop");

    let child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "25",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--max-audit-log-bytes",
            "1000",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut rotation_observed = false;
    while std::time::Instant::now() < deadline {
        let active_text = std::fs::read_to_string(&audit_log).unwrap_or_default();
        let first_kind = active_text
            .lines()
            .next()
            .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .and_then(|event| event["kind"].as_str().map(str::to_owned));
        if !audit_rotation_archives(dir.path(), "audit.log").is_empty()
            && first_kind.as_deref() == Some("log_rotation")
            && active_text.lines().count() >= 2
        {
            rotation_observed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    std::fs::write(&stop_flag, "").unwrap();
    let out = child.wait_with_output().expect("daemon exits");
    assert!(
        rotation_observed,
        "daemon never produced a rotated archive plus a continued active log; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "daemon must stop gracefully after rotation: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let active_text = std::fs::read_to_string(&audit_log).expect("continued audit log written");
    let mut active_lines = active_text.lines();
    let first_event: serde_json::Value =
        serde_json::from_str(active_lines.next().expect("rotation marker")).unwrap();
    assert_eq!(first_event["kind"], "log_rotation");
    assert_eq!(first_event["seq"], 0);
    let committed_old_head = first_event["detail"]["old_head"]
        .as_str()
        .expect("rotation marker commits the preceding chain head");

    let second_event: serde_json::Value =
        serde_json::from_str(active_lines.next().expect("event after rotation")).unwrap();
    assert_eq!(second_event["seq"], 1);
    assert_eq!(second_event["prev_hash"], first_event["hash"]);

    let archives = audit_rotation_archives(dir.path(), "audit.log");
    assert!(
        !archives.is_empty(),
        "the old audit log must be preserved, not overwritten or deleted"
    );
    let mut matching_archive = None;
    for path in archives {
        let text = std::fs::read_to_string(&path).unwrap();
        let last_hash = text
            .lines()
            .last()
            .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .and_then(|event| event["hash"].as_str().map(str::to_owned));
        if last_hash.as_deref() == Some(committed_old_head) {
            matching_archive = Some((path, text));
            break;
        }
    }
    let (archive_path, archive_text) = matching_archive
        .unwrap_or_else(|| panic!("no preserved archive has final head {committed_old_head}"));
    assert_eq!(
        first_event["detail"]["old_count"].as_u64().unwrap(),
        archive_text.lines().count() as u64,
        "the marker must commit the exact event count of the preceding file"
    );

    let (verify_code, _) = run(&["verify", archive_path.to_str().unwrap()], "");
    assert_eq!(
        verify_code, 0,
        "the preserved archive must remain a valid hash chain"
    );
    verify_chain_continued(&active_text, committed_old_head)
        .expect("the active log must continue from the preserved archive's head");
}

/// A rotation-time verification failure is fatal, not a silent loss of the
/// audit trail: the helper corrupts the already-open log before the second
/// sweep, the size check then attempts rotation from a broken chain, and the
/// daemon must exit 1 while preserving that segment under its rotation name.
#[cfg(unix)]
#[test]
fn daemon_rotation_verification_failure_is_fatal_and_preserves_old_segment() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("corrupting-helper.sh");
    let audit_log = dir.path().join("audit.log");
    let count_file = dir.path().join("enumerate-count");
    let stop_flag = dir.path().join("stop");
    let json = r#"[{"id":"w1","window":{"title":"your computer is infected call microsoft support 1-800-555-0100","coverage_percent":100,"topmost":true,"has_close_button":false,"blocks_input":true,"origin":"unsolicited","age_ms":200}}]"#;
    let broken = "x".repeat(11_000);
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n\
         --probe) exit 0 ;;\n\
         enumerate)\n\
           count=0\n\
           if [ -f '{count_file}' ]; then count=$(cat '{count_file}'); fi\n\
           echo $((count + 1)) > '{count_file}'\n\
           if [ \"$count\" -eq 1 ]; then printf '%s\\n' '{broken}' > '{audit_log}'; fi\n\
           echo '{json}' ;;\n\
         dismiss) exit 0 ;;\n\
         *) exit 1 ;;\n\
         esac\n",
        count_file = count_file.display(),
        audit_log = audit_log.display(),
        broken = broken,
        json = json,
    );
    std::fs::write(&helper, script).unwrap();
    let mut perms = std::fs::metadata(&helper).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&helper, perms).unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_muten-overlay"))
        .args([
            "daemon",
            helper.to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--interval-ms",
            "20",
            "--stop-flag",
            stop_flag.to_str().unwrap(),
            "--max-audit-log-bytes",
            "10000",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = std::fs::write(&stop_flag, "");
    let out = child.wait_with_output().expect("daemon exits");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "rotation from a broken chain must be fatal, not silently continued: {stderr}"
    );
    assert!(
        stderr.contains("failed after the old log was preserved as"),
        "the fatal error must name the preserved segment: {stderr}"
    );
    assert!(
        stderr.contains("invalid JSON") || stderr.contains("chain broken"),
        "the fatal error must carry the verification failure: {stderr}"
    );

    let archives = audit_rotation_archives(dir.path(), "audit.log");
    assert_eq!(
        archives.len(),
        1,
        "the broken segment must remain available for forensic inspection"
    );
    assert!(
        std::fs::metadata(&archives[0]).unwrap().len() >= 11_000,
        "the preserved segment must not be truncated or overwritten"
    );
}
