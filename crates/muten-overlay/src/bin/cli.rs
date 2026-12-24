//! `muten-overlay` CLI. Subcommands:
//! - `classify` / `scareware` — dry-run a single decision (no action).
//! - `rules` — summarize a blocklist file.
//! - `enforce` — dry-run the full enumerate→classify→dismiss loop over a
//!   static JSON window list using the `NullController` (records dismiss
//!   requests instead of touching real windows). For demonstration/testing.
//! - `triage` — classify a JSON window list and print it ordered by
//!   response priority (highest first): turn a queue of overlays into a
//!   worklist (the operational use of the triage lens).
//! - `monitor` — dry-run N sweeps over a static JSON window list against
//!   `NullController`, writing a tamper-evident chained audit log and
//!   printing an event summary. For demonstration/testing.
//! - `daemon` — the real, continuous protection loop: shells out to a
//!   platform helper via `SubprocessController` to enumerate and dismiss
//!   actual windows, forever, until a stop-flag file appears. The
//!   production entry point a service manager (systemd/launchd/Scheduled
//!   Task) wraps.
//! - `verify` — verify the tamper-evident hash chain of an audit log.
//! - `signals` — list every built-in detection signal with metadata.

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use muten_overlay::confusables::sanitize_for_display;
use muten_overlay::controller::{OverlayController, SubprocessController};
use muten_overlay::sink::{merkle_root_of_log, rotate_log, MAX_AUDIT_LOG_BYTES};
use muten_overlay::{
    all_signals, classify, enforce, verify_chain, AuditEvent, AuditSink, ChainedFileSink, Decision,
    EnumeratedWindow, MemorySink, Monitor, NullController, OverlayWindow, Ruleset, RunConfig,
};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

/// Stable exit codes, documented in `--help` (see SPECIFICATION.md §10).
const EXIT_CODES: &str = "\
Exit codes:
  0  Allow / benign / OK
  5  Suspicious (classify: window flagged for review, not dismissed)
  6  Block (classify, or enforce: at least one window blocked)
  7  Scareware (scareware: rogue-AV / repeat-flood detected)
  1  error (bad input, I/O, or a broken audit log)";

// ── Colored output (NO_COLOR-compliant) ──────────────────────────
//
// Human-readable decisions are tinted (Block=red, Suspicious=yellow,
// Allow=green) so an operator scanning a terminal spots a Block at a
// glance. We follow the https://no-color.org convention: color is
// emitted only when stdout is a real terminal AND `$NO_COLOR` is unset
// (or empty). Piping to a file or a SIEM, or setting `NO_COLOR=1`, gives
// plain text — so machine consumers and `--json` are never affected.

const C_RED: &str = "\x1b[31m";
const C_YELLOW: &str = "\x1b[33m";
const C_GREEN: &str = "\x1b[32m";
const C_RESET: &str = "\x1b[0m";

/// Decide whether to emit ANSI color. Pure (env + tty passed in) so the
/// NO_COLOR precedence is unit-testable without a real terminal.
fn should_colorize(no_color_set: bool, is_tty: bool) -> bool {
    is_tty && !no_color_set
}

/// True if color should be used for the current process' stdout.
fn color_enabled() -> bool {
    use std::io::IsTerminal;
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    should_colorize(no_color, std::io::stdout().is_terminal())
}

/// ANSI code for a decision, or "" when color is disabled.
fn decision_color(d: Decision, on: bool) -> &'static str {
    if !on {
        return "";
    }
    match d {
        Decision::Allow => C_GREEN,
        Decision::Suspicious => C_YELLOW,
        Decision::Block => C_RED,
    }
}

/// Wrap `text` in `code`/reset when `on`, else return it plain.
fn paint(text: &str, code: &str, on: bool) -> String {
    if on && !code.is_empty() {
        format!("{code}{text}{C_RESET}")
    } else {
        text.to_string()
    }
}

/// Largest single window/rules JSON document the CLI will buffer: 16 MiB.
/// This matches the helper-output capture bound: real window snapshots are
/// hundreds of bytes, while classification input is operator/helper-controlled
/// and must not scale memory use without limit.
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

fn cap_mib(cap: u64) -> String {
    format!("{} MiB", cap / (1024 * 1024))
}

/// Read one bounded UTF-8 input document. `reader.take(cap + 1)` is the
/// important part: an over-cap input is rejected after at most cap+1 bytes
/// instead of being expanded into process memory first.
fn read_capped_utf8<R: std::io::Read>(reader: R, cap: u64, what: &str) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut limited = reader.take(cap + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {what}: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{what} exceeds the {} input cap", cap_mib(cap)));
    }
    String::from_utf8(bytes).map_err(|e| format!("reading {what}: invalid UTF-8: {e}"))
}

fn read_capped_file(path: &std::path::Path, cap: u64, what: &str) -> Result<String, String> {
    if let Ok(metadata) = std::fs::metadata(path) {
        if metadata.len() > cap {
            return Err(format!(
                "{what} is {} bytes, which exceeds the {} input cap",
                metadata.len(),
                cap_mib(cap)
            ));
        }
    }
    let file = std::fs::File::open(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    read_capped_utf8(file, cap, what)
}

fn read_capped_stdin(cap: u64, what: &str) -> Result<String, String> {
    read_capped_utf8(std::io::stdin(), cap, what)
}

/// Read one line from a stream without letting that line grow past `cap`.
/// `BufRead::lines()` is unsuitable here because it accumulates a newline-free
/// input without any bound; `fill_buf`/`consume` copies only the bytes that
/// still fit under the cap, so the input itself stays streaming.
fn read_capped_line<R: std::io::BufRead>(
    reader: &mut R,
    cap: u64,
    what: &str,
) -> Result<Option<String>, String> {
    let mut bytes = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("reading {what}: {e}"))?;
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.map_or(available.len(), |i| i + 1);
        if bytes.len() + take > cap as usize {
            return Err(format!("{what} exceeds the {} input cap", cap_mib(cap)));
        }
        bytes.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("reading {what}: invalid UTF-8: {e}"))
}

#[derive(Parser)]
#[command(
    name = "muten-overlay",
    version,
    long_version = concat!(
        env!("CARGO_PKG_VERSION"),
        " (commit ",
        env!("MUTEN_GIT_COMMIT"),
        ")"
    ),
    about = "muten — overlay classifier (dry-run)",
    after_help = EXIT_CODES
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Classify one observed window described by a JSON file (or stdin
    /// with `-`). Exit code: 0 Allow, 5 Suspicious, 6 Block, 1 error.
    Classify {
        /// Path to the OverlayWindow JSON, or `-` for stdin.
        window: String,
        /// Optional blocklist file.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Emit the full verdict as machine-readable JSON (for SIEM /
        /// scripting) instead of the human-readable summary. Exit codes
        /// are unchanged.
        #[arg(long)]
        json: bool,
        /// NDJSON streaming mode: read one JSON OverlayWindow per line
        /// from the window argument (use `-` for stdin). Each line
        /// produces one JSON verdict line on stdout. Exit code is the
        /// worst verdict seen (0 all-Allow, 5 any-Suspicious, 6 any-Block).
        /// Empty lines are skipped. Implies JSON output.
        #[arg(long)]
        stream: bool,
    },
    /// Show a summary of a blocklist file (counts + sanity check).
    Rules { file: PathBuf },
    /// Assess whether a process + repeat count looks like scareware /
    /// rogue antivirus. Exit code: 0 benign, 7 scareware, 1 error.
    Scareware {
        /// Repeat count: how many times this overlay signature has
        /// appeared in the detection window.
        #[arg(long, default_value_t = 1)]
        repeats: u32,
        /// Owning process name, if known (e.g. "PCProtectorPlus.exe").
        #[arg(long)]
        process: Option<String>,
        /// Blocklist file with `process:` rules.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Emit the verdict as machine-readable JSON. Exit codes
        /// unchanged.
        #[arg(long)]
        json: bool,
    },
    /// Dry-run the full enforce loop over a JSON array of windows
    /// (each an OverlayWindow with an extra "id" field), using the
    /// NullController. Reports per-window decision and which would be
    /// dismissed. Exit: 0 if nothing blocked, 6 if any window blocked.
    Enforce {
        /// JSON file with an array of {id, ...OverlayWindow} objects,
        /// or `-` for stdin.
        windows: String,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Emit a JSON array of per-window outcomes instead of the
        /// human-readable table. Exit code unchanged.
        #[arg(long)]
        json: bool,
    },
    /// Verify the tamper-evident integrity of an audit log produced by
    /// the `monitor` subcommand. Replays the hash chain and reports the
    /// event count and final Merkle root. Exit: 0 if the log is intact,
    /// 1 if tampered, truncated, or structurally invalid.
    Verify {
        /// Path to the NDJSON audit log file to verify.
        log: PathBuf,
        /// Emit the result as JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// List every built-in detection signal with its default weight,
    /// dark-pattern category, MITRE ATT&CK technique IDs, and
    /// plain-language description. Useful for MDM operators building
    /// blocklist templates, SIEM lookup tables, or documentation.
    /// Exit: 0 always.
    Signals {
        /// Emit the catalog as a JSON array instead of a plain text table.
        #[arg(long)]
        json: bool,
    },
    /// Run N sweeps over a JSON window list, writing a tamper-evident
    /// chained audit log and printing an event summary. Demonstrates
    /// the full daemon loop. Exit: 0 ok, 1 error.
    Monitor {
        /// JSON file with an array of {id, ...OverlayWindow} objects.
        windows: String,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Number of sweeps to run.
        #[arg(long, default_value_t = 1)]
        sweeps: u64,
        /// Write the chained audit log here. If omitted, an in-memory
        /// sink is used and the log is not persisted.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Emit a JSON document on stdout (the audit events, or a
        /// summary when `--audit-log` is set) instead of the text table.
        #[arg(long)]
        json: bool,
        /// Write Prometheus textfile metrics to this path after all sweeps
        /// (compatible with node_exporter --collector.textfile). Metrics:
        /// muten_sweeps_total, muten_dismissals_total, muten_blocks_total,
        /// muten_suspicious_total, muten_scareware_total.
        #[arg(long)]
        metrics: Option<PathBuf>,
    },
    /// Classify a JSON array of windows and print them ordered by response
    /// priority, highest first — the operational use of the triage lens:
    /// turn a queue of overlays into a worklist. Each row shows the priority
    /// (P1..P4), urgency score, decision, campaign bucket, and id. Exit:
    /// 0 if nothing blocked, 6 if any window blocked, 1 error.
    Triage {
        /// JSON file with an array of {id, ...OverlayWindow} objects,
        /// or `-` for stdin.
        windows: String,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Emit a JSON array of per-window triage records (already sorted)
        /// instead of the human-readable table. Exit code unchanged.
        #[arg(long)]
        json: bool,
    },
    /// Run the real, continuous protection loop against a live host: shells
    /// out to a platform helper (see `installer/overlay-helper/`) to
    /// enumerate and dismiss actual windows, forever, writing a persistent
    /// tamper-evident audit log. This is the production entry point;
    /// `enforce`/`monitor` only replay a static window list against a
    /// dry-run controller for demonstration and testing. Intended to be
    /// wrapped by a service manager (systemd/launchd/Scheduled Task) — see
    /// `installer/overlay-helper/README.md`. Refuses to start a second
    /// instance against the same `--audit-log` (creates `<audit-log>.lock`,
    /// removed on graceful stop; if a prior run crashed uncleanly, verify no
    /// other instance is actually running before deleting a stale lock).
    /// Exit: 0 on graceful stop (`--stop-flag` file appears), 1 if the
    /// helper fails its startup probe, a lock is already held, or a fatal
    /// I/O error occurs.
    Daemon {
        /// Path (or bare name, resolved via $PATH) of the platform helper
        /// binary/script implementing the `--probe`/`enumerate`/`dismiss`
        /// protocol. Override at runtime with $MUTEN_OVERLAY_HELPER.
        helper: String,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Milliseconds between sweeps.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Shortened sweep interval (ms) after a sweep that produced ≥1
        /// Block/Suspicious detection, so the daemon reacts faster to an
        /// actively re-spawning rogue-AV process. Omit to disable.
        #[arg(long)]
        alert_interval_ms: Option<u64>,
        /// Tamper-evident chained audit log path. Required: a daemon with
        /// no persisted trail defeats the point of running one.
        #[arg(long)]
        audit_log: PathBuf,
        /// Rotate the audit log at a sweep boundary once it reaches this
        /// many bytes. The current file is preserved under a timestamped
        /// name and a fresh chain, linked by a log_rotation marker,
        /// continues at the original path. Omit to keep appending to one
        /// file indefinitely.
        #[arg(long)]
        max_audit_log_bytes: Option<u64>,
        /// If set, the daemon checks for this file's existence once per
        /// sweep and exits gracefully the moment it appears — a signal-free
        /// stop mechanism (keeps this crate `forbid(unsafe_code)`; a service
        /// manager's `ExecStop`/`stop` action can simply `touch` this path.
        #[arg(long)]
        stop_flag: Option<PathBuf>,
        /// Write Prometheus textfile metrics here once, on graceful
        /// shutdown (compatible with node_exporter --collector.textfile).
        #[arg(long)]
        metrics: Option<PathBuf>,
        /// Per-call timeout (ms) for the helper process. A helper that
        /// hangs (a broken window-manager IPC call, a stuck modal dialog,
        /// a frozen COM call) is killed rather than freezing the daemon
        /// loop forever — this also bounds the startup probe check.
        #[arg(long, default_value_t = 5000)]
        helper_timeout_ms: u64,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.cmd {
        Cmd::Classify {
            window,
            rules,
            json,
            stream,
        } => {
            if stream {
                cmd_classify_stream(&window, rules.as_deref())
            } else {
                cmd_classify(&window, rules.as_deref(), json)
            }
        }
        Cmd::Rules { file } => cmd_rules(&file),
        Cmd::Verify { log, json } => cmd_verify(&log, json),
        Cmd::Signals { json } => cmd_signals(json),
        Cmd::Scareware {
            repeats,
            process,
            rules,
            json,
        } => cmd_scareware(repeats, process.as_deref(), rules.as_deref(), json),
        Cmd::Enforce {
            windows,
            rules,
            json,
        } => cmd_enforce(&windows, rules.as_deref(), json),
        Cmd::Triage {
            windows,
            rules,
            json,
        } => cmd_triage(&windows, rules.as_deref(), json),
        Cmd::Monitor {
            windows,
            rules,
            sweeps,
            audit_log,
            json,
            metrics,
        } => cmd_monitor(
            &windows,
            rules.as_deref(),
            sweeps,
            audit_log.as_deref(),
            json,
            metrics.as_deref(),
        ),
        Cmd::Daemon {
            helper,
            rules,
            interval_ms,
            alert_interval_ms,
            audit_log,
            max_audit_log_bytes,
            stop_flag,
            metrics,
            helper_timeout_ms,
        } => cmd_daemon(
            &helper,
            rules.as_deref(),
            interval_ms,
            alert_interval_ms,
            &audit_log,
            max_audit_log_bytes,
            stop_flag.as_deref(),
            metrics.as_deref(),
            helper_timeout_ms,
        ),
    }
}

fn load_rules(path: Option<&std::path::Path>) -> Result<Ruleset, String> {
    match path {
        None => Ok(Ruleset::default()),
        Some(p) => {
            let text = read_capped_file(p, MAX_INPUT_BYTES, "rules input")?;
            Ok(Ruleset::parse(&text))
        }
    }
}

fn cmd_classify(
    window: &str,
    rules: Option<&std::path::Path>,
    json: bool,
) -> Result<ExitCode, String> {
    let input = if window == "-" {
        read_capped_stdin(MAX_INPUT_BYTES, "window JSON input")?
    } else {
        read_capped_file(
            std::path::Path::new(window),
            MAX_INPUT_BYTES,
            "window JSON input",
        )?
    };
    let w: OverlayWindow =
        serde_json::from_str(&input).map_err(|e| format!("parsing window JSON: {e}"))?;
    let rs = load_rules(rules)?;
    let v = classify(&w, &rs);

    if json {
        // Serialize the verdict and splice in computed fields that aren't
        // in the struct (explanation, confidence, score_breakdown) so a
        // SIEM gets structured fields AND the human sentence in one object.
        let mut val = serde_json::to_value(&v).map_err(|e| format!("serializing verdict: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("explanation".into(), serde_json::Value::String(v.explain()));
            obj.insert(
                "confidence".into(),
                serde_json::to_value(v.confidence())
                    .map_err(|e| format!("serializing confidence: {e}"))?,
            );
            let breakdown: Vec<serde_json::Value> = v
                .score_breakdown()
                .into_iter()
                .map(|(sig, w)| serde_json::json!({"signal": sig, "weight": w}))
                .collect();
            obj.insert(
                "score_breakdown".into(),
                serde_json::Value::Array(breakdown),
            );
            let actions: Vec<serde_json::Value> = v
                .recommended_action()
                .into_iter()
                .map(|a| serde_json::Value::String(a.to_string()))
                .collect();
            obj.insert(
                "recommended_action".into(),
                serde_json::Value::Array(actions),
            );
            let principles: Vec<serde_json::Value> = v
                .persuasion_principles()
                .into_iter()
                .map(|p| serde_json::Value::String(p.as_str().to_string()))
                .collect();
            obj.insert(
                "persuasion_principles".into(),
                serde_json::Value::Array(principles),
            );
            let vectors: Vec<serde_json::Value> = v
                .extraction_vectors()
                .into_iter()
                .map(|x| serde_json::Value::String(x.as_str().to_string()))
                .collect();
            obj.insert(
                "extraction_vectors".into(),
                serde_json::Value::Array(vectors),
            );
            if let Some(r) = v.worst_recoverability() {
                obj.insert(
                    "worst_recoverability".into(),
                    serde_json::Value::String(r.as_str().to_string()),
                );
            }
            let stages: Vec<serde_json::Value> = v
                .scam_stages()
                .into_iter()
                .map(|s| serde_json::Value::String(s.as_str().to_string()))
                .collect();
            obj.insert("scam_stages".into(), serde_json::Value::Array(stages));
            if let Some(h) = v.highest_stage() {
                obj.insert(
                    "highest_stage".into(),
                    serde_json::Value::String(h.as_str().to_string()),
                );
            }
            let profiles: Vec<serde_json::Value> = v
                .victim_profiles()
                .into_iter()
                .map(|p| serde_json::Value::String(p.as_str().to_string()))
                .collect();
            obj.insert("victim_profiles".into(), serde_json::Value::Array(profiles));
            obj.insert(
                "is_targeted_attack".into(),
                serde_json::Value::Bool(v.is_targeted_attack()),
            );
            let authorities: Vec<serde_json::Value> = v
                .abused_authorities()
                .into_iter()
                .map(|a| serde_json::Value::String(a.as_str().to_string()))
                .collect();
            obj.insert(
                "impersonated_authorities".into(),
                serde_json::Value::Array(authorities),
            );
            obj.insert(
                "impersonates_authority".into(),
                serde_json::Value::Bool(v.impersonates_authority()),
            );
            let mags: Vec<serde_json::Value> = v
                .loss_magnitudes()
                .into_iter()
                .map(|m| serde_json::Value::String(m.as_str().to_string()))
                .collect();
            obj.insert("loss_magnitudes".into(), serde_json::Value::Array(mags));
            if let Some(h) = v.highest_magnitude() {
                obj.insert(
                    "highest_magnitude".into(),
                    serde_json::json!({
                        "band": h.as_str(),
                        "range": h.range_label(),
                    }),
                );
            }
            obj.insert(
                "signal_fingerprint".into(),
                serde_json::Value::String(v.signal_fingerprint()),
            );
            obj.insert(
                "campaign_bucket".into(),
                serde_json::Value::String(v.campaign_bucket()),
            );
            obj.insert(
                "response_priority".into(),
                serde_json::json!({
                    "level": v.response_priority().as_str(),
                    "p_label": v.response_priority().p_label(),
                    "score": v.priority_score(),
                }),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| format!("encoding json: {e}"))?
        );
    } else {
        let on = color_enabled();
        let decision = paint(
            &format!("{:?}", v.decision),
            decision_color(v.decision, on),
            on,
        );
        println!("decision: {decision}");
        println!("score:    {}", v.score);
        println!("signals:  {}", v.signals.join(", "));
        if !v.categories.is_empty() {
            let cats: Vec<&str> = v.categories.iter().map(|c| c.as_str()).collect();
            println!("dark_patterns: {}", cats.join(", "));
        }
        if !v.mitre_techniques.is_empty() {
            println!("mitre:    {}", v.mitre_techniques.join(", "));
        }
        let principles = v.persuasion_principles();
        if !principles.is_empty() {
            let names: Vec<&str> = principles.iter().map(|p| p.as_str()).collect();
            println!("persuasion: {}", names.join(", "));
        }
        let vectors = v.extraction_vectors();
        if !vectors.is_empty() {
            let names: Vec<&str> = vectors.iter().map(|x| x.as_str()).collect();
            print!("extraction: {}", names.join(", "));
            if let Some(r) = v.worst_recoverability() {
                print!(" (recoverability: {})", r.as_str());
            }
            println!();
        }
        let stages = v.scam_stages();
        if !stages.is_empty() {
            let names: Vec<&str> = stages.iter().map(|s| s.as_str()).collect();
            print!("kill_chain: {}", names.join(", "));
            if let Some(h) = v.highest_stage() {
                print!(" (highest: {})", h.as_str());
            }
            println!();
        }
        let profiles = v.victim_profiles();
        if !profiles.is_empty() {
            let names: Vec<&str> = profiles.iter().map(|p| p.as_str()).collect();
            print!("targets:   {}", names.join(", "));
            if v.is_targeted_attack() {
                print!(" [targeted]");
            }
            println!();
        }
        let authorities = v.abused_authorities();
        if !authorities.is_empty() {
            let names: Vec<&str> = authorities.iter().map(|a| a.as_str()).collect();
            println!("impersonates: {}", names.join(", "));
        }
        if let Some(h) = v.highest_magnitude() {
            println!("exposure:  {} ({})", h.as_str(), h.range_label());
        }
        let fp = v.signal_fingerprint();
        if !fp.is_empty() {
            println!("fingerprint: {fp}");
        }
        println!("campaign:  {}", v.campaign_bucket());
        let prio = v.response_priority();
        println!(
            "priority:  {} ({}, score {})",
            prio.as_str(),
            prio.p_label(),
            v.priority_score()
        );
        if let Some(rule) = &v.matched_rule {
            println!("matched:  {rule}");
        }
        println!("why:      {}", v.explain());
        let actions = v.recommended_action();
        if !actions.is_empty() {
            println!("action:");
            for a in actions {
                println!("  - {a}");
            }
        }
    }

    use muten_overlay::Decision::*;
    Ok(match v.decision {
        Allow => ExitCode::from(0),
        Suspicious => ExitCode::from(5),
        Block => ExitCode::from(6),
    })
}

/// NDJSON streaming variant: read one OverlayWindow JSON per line,
/// emit one verdict JSON per line. Exit code is worst verdict seen.
fn cmd_classify_stream(window: &str, rules: Option<&std::path::Path>) -> Result<ExitCode, String> {
    use std::io::{BufRead, BufReader};

    let rs = load_rules(rules)?;

    let mut reader: Box<dyn BufRead> = if window == "-" {
        Box::new(BufReader::new(std::io::stdin()))
    } else {
        let f = std::fs::File::open(window).map_err(|e| format!("opening {window}: {e}"))?;
        Box::new(BufReader::new(f))
    };

    let mut worst_code: u8 = 0;
    let mut lineno = 0usize;
    loop {
        lineno += 1;
        let what = format!("stream input line {lineno}");
        let Some(raw) = read_capped_line(&mut reader, MAX_INPUT_BYTES, &what)? else {
            break;
        };
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let w: OverlayWindow = serde_json::from_str(line)
            .map_err(|e| format!("line {lineno}: parsing window JSON: {e}"))?;
        let v = classify(&w, &rs);
        let code = match v.decision {
            Decision::Allow => 0u8,
            Decision::Suspicious => 5,
            Decision::Block => 6,
        };
        if code > worst_code {
            worst_code = code;
        }
        let mut val =
            serde_json::to_value(&v).map_err(|e| format!("line {lineno}: serializing: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("explanation".into(), serde_json::Value::String(v.explain()));
            obj.insert(
                "confidence".into(),
                serde_json::to_value(v.confidence())
                    .map_err(|e| format!("line {lineno}: serializing confidence: {e}"))?,
            );
            let breakdown: Vec<serde_json::Value> = v
                .score_breakdown()
                .into_iter()
                .map(|(sig, w)| serde_json::json!({"signal": sig, "weight": w}))
                .collect();
            obj.insert(
                "score_breakdown".into(),
                serde_json::Value::Array(breakdown),
            );
            let actions: Vec<serde_json::Value> = v
                .recommended_action()
                .into_iter()
                .map(|a| serde_json::Value::String(a.to_string()))
                .collect();
            obj.insert(
                "recommended_action".into(),
                serde_json::Value::Array(actions),
            );
            let principles: Vec<serde_json::Value> = v
                .persuasion_principles()
                .into_iter()
                .map(|p| serde_json::Value::String(p.as_str().to_string()))
                .collect();
            obj.insert(
                "persuasion_principles".into(),
                serde_json::Value::Array(principles),
            );
            let vectors: Vec<serde_json::Value> = v
                .extraction_vectors()
                .into_iter()
                .map(|x| serde_json::Value::String(x.as_str().to_string()))
                .collect();
            obj.insert(
                "extraction_vectors".into(),
                serde_json::Value::Array(vectors),
            );
            if let Some(r) = v.worst_recoverability() {
                obj.insert(
                    "worst_recoverability".into(),
                    serde_json::Value::String(r.as_str().to_string()),
                );
            }
            let stages: Vec<serde_json::Value> = v
                .scam_stages()
                .into_iter()
                .map(|s| serde_json::Value::String(s.as_str().to_string()))
                .collect();
            obj.insert("scam_stages".into(), serde_json::Value::Array(stages));
            if let Some(h) = v.highest_stage() {
                obj.insert(
                    "highest_stage".into(),
                    serde_json::Value::String(h.as_str().to_string()),
                );
            }
            let profiles: Vec<serde_json::Value> = v
                .victim_profiles()
                .into_iter()
                .map(|p| serde_json::Value::String(p.as_str().to_string()))
                .collect();
            obj.insert("victim_profiles".into(), serde_json::Value::Array(profiles));
            obj.insert(
                "is_targeted_attack".into(),
                serde_json::Value::Bool(v.is_targeted_attack()),
            );
            let authorities: Vec<serde_json::Value> = v
                .abused_authorities()
                .into_iter()
                .map(|a| serde_json::Value::String(a.as_str().to_string()))
                .collect();
            obj.insert(
                "impersonated_authorities".into(),
                serde_json::Value::Array(authorities),
            );
            obj.insert(
                "impersonates_authority".into(),
                serde_json::Value::Bool(v.impersonates_authority()),
            );
            let mags: Vec<serde_json::Value> = v
                .loss_magnitudes()
                .into_iter()
                .map(|m| serde_json::Value::String(m.as_str().to_string()))
                .collect();
            obj.insert("loss_magnitudes".into(), serde_json::Value::Array(mags));
            if let Some(h) = v.highest_magnitude() {
                obj.insert(
                    "highest_magnitude".into(),
                    serde_json::json!({
                        "band": h.as_str(),
                        "range": h.range_label(),
                    }),
                );
            }
            obj.insert(
                "signal_fingerprint".into(),
                serde_json::Value::String(v.signal_fingerprint()),
            );
            obj.insert(
                "campaign_bucket".into(),
                serde_json::Value::String(v.campaign_bucket()),
            );
            obj.insert(
                "response_priority".into(),
                serde_json::json!({
                    "level": v.response_priority().as_str(),
                    "p_label": v.response_priority().p_label(),
                    "score": v.priority_score(),
                }),
            );
        }
        println!(
            "{}",
            serde_json::to_string(&val)
                .map_err(|e| format!("line {lineno}: encoding json: {e}"))?
        );
    }
    Ok(ExitCode::from(worst_code))
}

fn cmd_rules(file: &std::path::Path) -> Result<ExitCode, String> {
    use muten_overlay::rules::CompositeCondition;
    use muten_overlay::BLOCK_THRESHOLD;

    let text = read_capped_file(file, MAX_INPUT_BYTES, "rules input")?;
    let rs = Ruleset::parse(&text);
    println!("blocklist: {}", file.display());
    println!("  hosts:       {}", rs.host_count());
    println!("  titles:      {}", rs.title_count());
    println!("  globs:       {}", rs.glob_count());
    println!("  phones:      {}", rs.phone_count());
    println!("  processes:   {}", rs.process_count());
    println!("  composites:  {}", rs.composite_count());
    println!("  weight overrides: {}", rs.weight_override_count());

    // Bounded-weight guard: warn when a composite rule covers only
    // geometry/origin conditions (no content tell) but its weight alone
    // could push a bare-shape window past BLOCK_THRESHOLD. Such a rule
    // risks auto-blocking kiosk/lockdown shells. See SPECIFICATION §5.1.
    let content_tells = [
        CompositeCondition::HasBlocklistTitle,
        CompositeCondition::HasPhoneNumber,
        CompositeCondition::HasBlocklistPhone,
    ];
    let mut warnings = 0usize;
    for rule in rs.composite_rules() {
        let has_content_tell = rule.conditions.iter().any(|c| content_tells.contains(c));
        if !has_content_tell && rule.weight >= BLOCK_THRESHOLD {
            eprintln!(
                "WARNING: composite rule '{}' has weight {} ≥ BLOCK_THRESHOLD ({}) \
                 with no content-tell condition — a geometry-only window could \
                 be auto-blocked, violating the observe-first FP-aversion guarantee. \
                 Consider adding has_blocklist_title, has_phone_number, or \
                 has_blocklist_phone, or reducing weight.",
                rule.name, rule.weight, BLOCK_THRESHOLD
            );
            warnings += 1;
        }
    }
    if warnings > 0 {
        eprintln!("{warnings} bounded-weight warning(s) — see SPECIFICATION.md §5.1");
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::from(0))
}

fn cmd_verify(log: &std::path::Path, json: bool) -> Result<ExitCode, String> {
    let text = read_capped_file(log, MAX_AUDIT_LOG_BYTES, "audit-log input")?;
    match verify_chain(&text) {
        Ok((count, head)) => {
            if json {
                let root = merkle_root_of_log(&text).ok();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "ok",
                        "event_count": count,
                        "chain_head": head,
                        "merkle_root": root,
                        "log": log.display().to_string(),
                    }))
                    .map_err(|e| format!("serializing: {e}"))?
                );
            } else {
                let on = color_enabled();
                println!("chain: {}", paint("OK", C_GREEN, on));
                println!("events:     {count}");
                println!("chain_head: {head}");
                if let Ok(root) = merkle_root_of_log(&text) {
                    println!("merkle_root: {root}");
                }
                println!("log:        {}", log.display());
            }
            Ok(ExitCode::from(0))
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "tampered",
                        "error": e.to_string(),
                        "log": log.display().to_string(),
                    }))
                    .map_err(|e2| format!("serializing: {e2}"))?
                );
            } else {
                let on = color_enabled();
                eprintln!("chain: {} — {e}", paint("TAMPERED", C_RED, on));
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn cmd_signals(json: bool) -> Result<ExitCode, String> {
    let signals = all_signals();
    if json {
        let val = serde_json::to_string_pretty(&signals)
            .map_err(|e| format!("serializing signals: {e}"))?;
        println!("{val}");
    } else {
        println!(
            "{:<36} {:>7}  {:<22}  {:<12}  DESCRIPTION",
            "SIGNAL", "WEIGHT", "CATEGORY", "MITRE"
        );
        println!("{}", "-".repeat(120));
        for s in &signals {
            let weight = match s.default_weight {
                Some(w) => format!("{w:+}"),
                None => "n/a".to_string(),
            };
            let cat = s
                .category
                .map(|c| c.as_str().to_string())
                .unwrap_or_default();
            let mitre = if s.mitre_techniques.is_empty() {
                String::new()
            } else {
                s.mitre_techniques.join(",")
            };
            let desc = {
                let mut chars = s.description.chars();
                let truncated: String = chars.by_ref().take(59).collect();
                if chars.next().is_some() {
                    format!("{truncated}…")
                } else {
                    truncated
                }
            };
            println!(
                "{:<36} {:>7}  {:<22}  {:<12}  {}",
                s.name, weight, cat, mitre, desc
            );
        }
        println!();
        println!("{} built-in signals", signals.len());
    }
    Ok(ExitCode::from(0))
}

fn cmd_scareware(
    repeats: u32,
    process: Option<&str>,
    rules: Option<&std::path::Path>,
    json: bool,
) -> Result<ExitCode, String> {
    let rs = load_rules(rules)?;
    let v = muten_overlay::assess(repeats, process, &rs);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&v).map_err(|e| format!("encoding json: {e}"))?
        );
    } else {
        println!("decision:        {:?}", v.decision);
        println!("repeat_count:    {}", v.repeat_count);
        println!("signals:         {}", v.signals.join(", "));
        if let Some(p) = &v.matched_process {
            println!("matched_process: {p}");
        }
    }
    use muten_overlay::ScarewareDecision::*;
    Ok(match v.decision {
        Benign => ExitCode::from(0),
        Scareware => ExitCode::from(7),
    })
}

/// Input row for `enforce`: an OverlayWindow plus an id. We read into
/// a serde_json::Value array and split id from the rest so we don't
/// need a flatten wrapper struct (which complicates the public type).
/// Read a JSON array of `{id, ...OverlayWindow}` from a file path or
/// `-` (stdin) into `EnumeratedWindow`s. Shared by `enforce` and
/// `monitor`.
fn parse_windows(windows: &str) -> Result<Vec<EnumeratedWindow>, String> {
    let json = if windows == "-" {
        read_capped_stdin(MAX_INPUT_BYTES, "window-list JSON input")?
    } else {
        read_capped_file(
            std::path::Path::new(windows),
            MAX_INPUT_BYTES,
            "window-list JSON input",
        )?
    };

    let arr: Vec<serde_json::Value> = serde_json::from_str(&json)
        .map_err(|e| format!("expected a JSON array of windows: {e}"))?;

    let mut enumerated = Vec::with_capacity(arr.len());
    for (i, mut v) in arr.into_iter().enumerate() {
        let obj = v
            .as_object_mut()
            .ok_or_else(|| format!("window {i} is not an object"))?;
        let id = obj
            .remove("id")
            .and_then(|x| x.as_str().map(String::from))
            .unwrap_or_else(|| format!("window-{i}"));
        // Optional owning-process name, same contract as the helper wire
        // format's top-level "process" — lets monitor/enforce/triage demo
        // inputs exercise the scareware `process:`-rule path too.
        let process = obj
            .remove("process")
            .and_then(|x| x.as_str().map(String::from));
        let window: OverlayWindow =
            serde_json::from_value(v).map_err(|e| format!("parsing window {i}: {e}"))?;
        enumerated.push(EnumeratedWindow {
            id,
            process,
            window,
        });
    }
    Ok(enumerated)
}

fn cmd_enforce(
    windows: &str,
    rules: Option<&std::path::Path>,
    json: bool,
) -> Result<ExitCode, String> {
    let enumerated = parse_windows(windows)?;

    let rs = load_rules(rules)?;
    let ctrl = NullController::with_windows(enumerated);
    let outcomes = enforce(&ctrl, &rs).map_err(|e| format!("enforce: {e}"))?;

    let any_block = outcomes.iter().any(|o| o.decision == Decision::Block);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcomes).map_err(|e| format!("encoding json: {e}"))?
        );
    } else {
        let on = color_enabled();
        for o in &outcomes {
            let decision = paint(
                &format!("{:?}", o.decision),
                decision_color(o.decision, on),
                on,
            );
            println!(
                "{:10} {decision} score={} dismissed={} signals=[{}]{}",
                sanitize_for_display(&o.window_id),
                o.score,
                o.dismissed,
                o.signals.join(", "),
                o.matched_rule
                    .as_ref()
                    .map(|r| format!(" matched={r}"))
                    .unwrap_or_default(),
            );
        }
        let dismissed = ctrl.dismissed();
        eprintln!(
            "{} window(s) assessed, {} dismissed",
            outcomes.len(),
            dismissed.len()
        );
    }
    Ok(if any_block {
        ExitCode::from(6)
    } else {
        ExitCode::from(0)
    })
}

/// Classify a batch of windows and order them by descending response
/// priority — the operational realization of the triage (9th) lens.
///
/// Sort key: `priority_score` descending, then `decision` (Block before
/// Suspicious before Allow), then `id` ascending, so the ordering is total
/// and deterministic regardless of input order.
fn cmd_triage(
    windows: &str,
    rules: Option<&std::path::Path>,
    json: bool,
) -> Result<ExitCode, String> {
    let enumerated = parse_windows(windows)?;
    let rs = load_rules(rules)?;

    // Classify each window, keeping its id alongside the verdict.
    let mut rows: Vec<(String, muten_overlay::Verdict)> = enumerated
        .into_iter()
        .map(|e| {
            let v = classify(&e.window, &rs);
            (e.id, v)
        })
        .collect();

    // Total, deterministic order: priority score desc, decision severity desc,
    // then id asc as a stable tiebreaker.
    rows.sort_by(|(id_a, va), (id_b, vb)| {
        vb.priority_score()
            .cmp(&va.priority_score())
            .then_with(|| decision_rank(vb.decision).cmp(&decision_rank(va.decision)))
            .then_with(|| id_a.cmp(id_b))
    });

    let any_block = rows.iter().any(|(_, v)| v.decision == Decision::Block);

    if json {
        let arr: Vec<serde_json::Value> = rows
            .iter()
            .map(|(id, v)| {
                let prio = v.response_priority();
                serde_json::json!({
                    "id": id,
                    "priority": prio.as_str(),
                    "p_label": prio.p_label(),
                    "priority_score": v.priority_score(),
                    "decision": format!("{:?}", v.decision).to_lowercase(),
                    "score": v.score,
                    "campaign_bucket": v.campaign_bucket(),
                    "signal_fingerprint": v.signal_fingerprint(),
                    "impersonated_authorities": v
                        .abused_authorities()
                        .iter()
                        .map(|a| a.as_str())
                        .collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::Value::Array(arr))
                .map_err(|e| format!("encoding json: {e}"))?
        );
    } else {
        let on = color_enabled();
        for (id, v) in &rows {
            let prio = v.response_priority();
            let decision = paint(
                &format!("{:?}", v.decision),
                decision_color(v.decision, on),
                on,
            );
            println!(
                "{:4} score={:<4} {decision:11} {:12} {}",
                prio.p_label(),
                v.priority_score(),
                v.campaign_bucket(),
                sanitize_for_display(id),
            );
        }
        eprintln!("{} window(s) triaged", rows.len());
    }
    Ok(if any_block {
        ExitCode::from(6)
    } else {
        ExitCode::from(0)
    })
}

/// Severity rank for tie-breaking in triage ordering (higher = more urgent).
fn decision_rank(d: Decision) -> u8 {
    match d {
        Decision::Block => 2,
        Decision::Suspicious => 1,
        Decision::Allow => 0,
    }
}

/// Write a Prometheus textfile (node_exporter --collector.textfile format).
/// Gauges/counters for the completed monitor run; compatible with Alertmanager.
fn write_prometheus_metrics(
    path: &std::path::Path,
    sweeps: u64,
    dismissals: u64,
    blocks: u64,
    suspicious: u64,
    scareware: u64,
) -> Result<(), String> {
    let content = format!(
        "# HELP muten_sweeps_total Total overlay-sweep iterations completed.\n\
         # TYPE muten_sweeps_total counter\n\
         muten_sweeps_total {sweeps}\n\
         # HELP muten_dismissals_total Total windows dismissed (Block decision).\n\
         # TYPE muten_dismissals_total counter\n\
         muten_dismissals_total {dismissals}\n\
         # HELP muten_blocks_total Total overlay_blocked audit events emitted.\n\
         # TYPE muten_blocks_total counter\n\
         muten_blocks_total {blocks}\n\
         # HELP muten_suspicious_total Total overlay_suspicious audit events emitted.\n\
         # TYPE muten_suspicious_total counter\n\
         muten_suspicious_total {suspicious}\n\
         # HELP muten_scareware_total Total scareware_detected audit events emitted.\n\
         # TYPE muten_scareware_total counter\n\
         muten_scareware_total {scareware}\n"
    );
    std::fs::write(path, content).map_err(|e| format!("writing metrics {}: {e}", path.display()))
}

fn cmd_monitor(
    windows: &str,
    rules: Option<&std::path::Path>,
    sweeps: u64,
    audit_log: Option<&std::path::Path>,
    json: bool,
    metrics: Option<&std::path::Path>,
) -> Result<ExitCode, String> {
    let enumerated = parse_windows(windows)?;
    let rs = load_rules(rules)?;
    let ctrl = NullController::with_windows(enumerated);
    let mut mon = Monitor::new(rs);

    // Logical clock: 1s per sweep, so repeat detection sees distinct
    // timestamps within the window.
    let t = std::cell::Cell::new(0u64);
    let clock = || {
        let v = t.get();
        t.set(v + 1_000);
        v
    };
    let cfg = RunConfig {
        interval_ms: 0, // no real sleep in the CLI demo
        max_sweeps: Some(sweeps),
        ..RunConfig::default()
    };
    let no_proc = |_: &str| None;

    // Pick the sink: persistent chained log, or in-memory.
    let total;
    let summary_head;
    if let Some(path) = audit_log {
        let sink = ChainedFileSink::open(path).map_err(|e| format!("opening audit log: {e}"))?;
        total = mon.run(&ctrl, &sink, &cfg, clock, no_proc, || false);
        let head = sink.head();
        summary_head = Some(head.clone());
        // Verify what we just wrote. ChainedFileSink creates the file
        // lazily on its first emit(); an all-benign window list never
        // calls emit() at all, so the file may genuinely not exist yet —
        // that's an empty, trivially-valid chain, not an error.
        let text = if path.exists() {
            read_capped_file(path, MAX_AUDIT_LOG_BYTES, "audit-log input")?
        } else {
            String::new()
        };
        let count = match verify_chain(&text) {
            Ok((count, head)) => {
                if !json {
                    eprintln!("audit log: {count} event(s), head={head}, verified OK");
                }
                count
            }
            Err(e) => return Err(format!("written log failed verification: {e}")),
        };
        // RFC 6962 Merkle root: a single commitment over every event,
        // publishable/signable out-of-band as an external anchor.
        let merkle_root =
            merkle_root_of_log(&text).map_err(|e| format!("computing merkle root: {e}"))?;
        if !json {
            eprintln!("audit log: merkle_root={merkle_root}");
        }
        if json {
            // With a persisted chain we don't hold events in memory;
            // emit a verifiable summary object instead.
            let summary = serde_json::json!({
                "sweeps": sweeps,
                "dismissals": total,
                "event_count": count,
                "head": head,
                "merkle_root": merkle_root,
                "verified": true,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| format!("encoding json: {e}"))?
            );
        }
    } else {
        let sink = MemorySink::new();
        total = mon.run(&ctrl, &sink, &cfg, clock, no_proc, || false);
        let events = sink.events();
        if json {
            let doc = serde_json::json!({
                "sweeps": sweeps,
                "dismissals": total,
                "events": events,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc).map_err(|e| format!("encoding json: {e}"))?
            );
        } else {
            for ev in &events {
                println!(
                    "t={:<8} {:20} {:10} {}",
                    ev.timestamp_ms,
                    ev.kind,
                    sanitize_for_display(&ev.window_id),
                    serde_json::to_string(&ev.detail).unwrap_or_default()
                );
            }
        }
        summary_head = None;
    }

    if !json {
        eprintln!(
            "{sweeps} sweep(s), {total} dismissal(s){}",
            summary_head
                .map(|h| format!(", head={h}"))
                .unwrap_or_default()
        );
    }

    // Prometheus textfile metrics (L4): count event kinds from the in-memory
    // sink (already populated) or by re-reading the audit log line-by-line.
    if let Some(metrics_path) = metrics {
        let (blocks, suspicious_count, scareware_count) = count_audit_kinds(audit_log)?;
        write_prometheus_metrics(
            metrics_path,
            sweeps,
            total,
            blocks,
            suspicious_count,
            scareware_count,
        )?;
        if !json {
            eprintln!("metrics: {}", metrics_path.display());
        }
    }
    Ok(ExitCode::from(0))
}

/// Best-effort single-instance guard for `daemon`.
///
/// `ChainedFileSink::open` reads the chain head into *in-process* memory
/// with no cross-process coordination — two daemon instances pointed at
/// the same `--audit-log` would each start from the same head and race to
/// append, corrupting the hash chain and silently defeating the whole
/// point of running a tamper-evident log. A real advisory lock (`flock`)
/// isn't available here: it needs either a newer std API than MSRV 1.75
/// ships or raw libc FFI, and this crate is `forbid(unsafe_code)` with no
/// new dependencies. `create_new` (atomic create-or-fail, POSIX `O_EXCL`)
/// is the best safe-Rust, std-only approximation: it reliably catches the
/// common case (an operator or a botched deployment script starts a
/// second instance while the first is still healthy), but — being a
/// plain file, not a kernel-held lock — it does NOT self-clear if the
/// process is killed uncleanly (SIGKILL, power loss, panic). A stale lock
/// after a crash requires operator judgement to remove; the error message
/// says so explicitly rather than silently auto-removing a lock that
/// might belong to a genuinely still-running instance.
struct DaemonLock {
    path: std::path::PathBuf,
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn acquire_daemon_lock(audit_log: &std::path::Path) -> Result<DaemonLock, String> {
    let mut lock_path = audit_log.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_path);

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(mut f) => {
            use std::io::Write;
            let _ = write!(f, "{}", std::process::id());
            Ok(DaemonLock { path: lock_path })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing_pid = std::fs::read_to_string(&lock_path).unwrap_or_default();
            Err(format!(
                "lock file {} already exists (pid {existing_pid:?} recorded inside) — another \
                 daemon may already be writing this audit log. If that process has genuinely \
                 exited (check with your OS's process list) and this is a stale lock left by an \
                 unclean shutdown, remove the file and retry; otherwise stop the other instance \
                 first",
                lock_path.display()
            ))
        }
        Err(e) => Err(format!("creating lock file {}: {e}", lock_path.display())),
    }
}

/// Wraps an `&dyn AuditSink`, additionally tallying `overlay_blocked` /
/// `overlay_suspicious` / `scareware_detected` counts as events pass
/// through — O(1) per event, so a long-running daemon can report live
/// Prometheus counters without ever re-scanning its own (potentially
/// weeks-old, multi-megabyte) audit log. `Cell` rather than an atomic:
/// `Monitor::sweep` calls `emit` synchronously on the same thread as the
/// daemon's own loop, so there is no concurrent access to guard against.
struct CountingSink<'a> {
    inner: &'a dyn AuditSink,
    blocks: std::cell::Cell<u64>,
    suspicious: std::cell::Cell<u64>,
    scareware: std::cell::Cell<u64>,
    dismiss_failures: std::cell::Cell<u64>,
}

impl<'a> CountingSink<'a> {
    fn new(inner: &'a dyn AuditSink) -> Self {
        Self {
            inner,
            blocks: std::cell::Cell::new(0),
            suspicious: std::cell::Cell::new(0),
            scareware: std::cell::Cell::new(0),
            dismiss_failures: std::cell::Cell::new(0),
        }
    }
}

impl AuditSink for CountingSink<'_> {
    fn emit(&self, ev: &AuditEvent) {
        match ev.kind {
            "overlay_blocked" => {
                self.blocks.set(self.blocks.get() + 1);
                if ev.detail.get("dismiss_error").is_some() {
                    self.dismiss_failures.set(self.dismiss_failures.get() + 1);
                }
            }
            "overlay_suspicious" => self.suspicious.set(self.suspicious.get() + 1),
            "scareware_detected" => self.scareware.set(self.scareware.get() + 1),
            _ => {}
        }
        self.inner.emit(ev);
    }
}

struct ReplaceableFileSink {
    inner: std::sync::Mutex<ChainedFileSink>,
}

impl ReplaceableFileSink {
    fn new(sink: ChainedFileSink) -> Self {
        Self {
            inner: std::sync::Mutex::new(sink),
        }
    }

    fn replace(&self, sink: ChainedFileSink) {
        *self.inner.lock().unwrap() = sink;
    }

    fn head(&self) -> String {
        self.inner.lock().unwrap().head()
    }
}

impl AuditSink for ReplaceableFileSink {
    fn emit(&self, ev: &AuditEvent) {
        self.inner.lock().unwrap().emit(ev);
    }
}

fn rotation_candidate_path(
    audit_log: &std::path::Path,
    timestamp_ms: u64,
    serial: u32,
) -> std::path::PathBuf {
    let mut path = audit_log.as_os_str().to_os_string();
    let suffix = if serial == 0 {
        format!(".{timestamp_ms}")
    } else {
        format!(".{timestamp_ms}.{serial}")
    };
    path.push(suffix);
    std::path::PathBuf::from(path)
}

fn unique_rotation_path(
    audit_log: &std::path::Path,
    timestamp_ms: u64,
) -> Result<std::path::PathBuf, String> {
    for serial in 0..1000u32 {
        let candidate = rotation_candidate_path(audit_log, timestamp_ms, serial);
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(e) => {
                return Err(format!(
                    "checking rotation target {}: {e}",
                    candidate.display()
                ))
            }
        }
    }
    Err(format!(
        "could not find an unused rotation target for {} at timestamp {timestamp_ms}",
        audit_log.display()
    ))
}

fn rotate_daemon_audit_log(
    sink: &ReplaceableFileSink,
    audit_log: &std::path::Path,
    max_bytes: u64,
    timestamp_ms: u64,
) -> Result<(), String> {
    let size = match std::fs::metadata(audit_log) {
        Ok(metadata) => metadata.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "checking audit log {} size: {e}",
                audit_log.display()
            ))
        }
    };
    if size < max_bytes {
        return Ok(());
    }

    let archive_path = unique_rotation_path(audit_log, timestamp_ms)?;
    std::fs::rename(audit_log, &archive_path).map_err(|e| {
        format!(
            "rotating audit log {} to {}: {e}",
            audit_log.display(),
            archive_path.display()
        )
    })?;
    let new_sink = rotate_log(&archive_path, audit_log, timestamp_ms).map_err(|e| {
        format!(
            "rotating audit log {} into a continued chain at {} failed after the old log was preserved as {}: {e}",
            archive_path.display(),
            audit_log.display(),
            archive_path.display()
        )
    })?;
    sink.replace(new_sink);
    eprintln!(
        "muten-overlay daemon: rotated audit log {} ({} bytes) to {}; continued chain at {}",
        audit_log.display(),
        size,
        archive_path.display(),
        audit_log.display()
    );
    Ok(())
}

/// Run the real, continuous protection loop against a live host.
///
/// Unlike `cmd_monitor` (which replays a fixed window list against
/// `NullController` for demonstration/testing), this constructs a real
/// `SubprocessController` that shells out to the platform helper, probes it
/// once up front (fail fast rather than looping forever against a broken
/// helper), then loops `Monitor::sweep` unbounded with a real wall clock and
/// a real stop-flag file. This is the function a systemd/launchd/Scheduled-
/// Task wrapper actually invokes on a managed endpoint. See
/// `installer/overlay-helper/README.md` for service-manager examples.
///
/// Hand-rolls the sweep loop (mirroring `Monitor::run`'s adaptive-interval
/// logic) rather than calling `Monitor::run` directly, because `run` only
/// returns the total dismissed count — this needs an accurate sweep count
/// too, to report an honest `muten_sweeps_total` metric.
///
/// `--metrics`, if set, is rewritten after *every* sweep, not once at
/// shutdown: a daemon meant to run for weeks needs node_exporter's
/// textfile collector to see live counters the whole time it's healthy,
/// not a file that doesn't exist until the first graceful stop (which may
/// be weeks away, or may never happen if the host is simply rebooted).
#[allow(clippy::too_many_arguments)]
fn cmd_daemon(
    helper: &str,
    rules: Option<&std::path::Path>,
    interval_ms: u64,
    alert_interval_ms: Option<u64>,
    audit_log: &std::path::Path,
    max_audit_log_bytes: Option<u64>,
    stop_flag: Option<&std::path::Path>,
    metrics: Option<&std::path::Path>,
    helper_timeout_ms: u64,
) -> Result<ExitCode, String> {
    let rs = load_rules(rules)?;
    let ctrl = SubprocessController::with_timeout(
        helper,
        std::time::Duration::from_millis(helper_timeout_ms),
    );
    if !ctrl.available() {
        return Err(format!(
            "helper {helper:?} failed its --probe check within {helper_timeout_ms}ms (not \
             found, not executable, hung, or reported unavailable on this host) — refusing \
             to start the loop"
        ));
    }
    // Acquire the single-instance lock only after the (cheap, harmless)
    // helper probe but before touching the audit log — a probe failure
    // shouldn't require lock cleanup, and the lock must exist before any
    // ChainedFileSink::open call races another instance's.
    let _lock = acquire_daemon_lock(audit_log)?;
    eprintln!(
        "muten-overlay daemon: helper={helper:?} interval_ms={interval_ms} \
         helper_timeout_ms={helper_timeout_ms}"
    );

    let mut mon = Monitor::new(rs);
    let file_sink = ChainedFileSink::open(audit_log)
        .map_err(|e| format!("opening audit log {}: {e}", audit_log.display()))?;
    let sink = ReplaceableFileSink::new(file_sink);
    // Wraps `sink`, tallying block/suspicious/scareware counts in O(1) per
    // event so `--metrics` can be rewritten every sweep without re-scanning
    // a potentially weeks-old, multi-megabyte audit log each time.
    let counting_sink = CountingSink::new(&sink);

    let now_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    };
    // Process attribution rides in the helper's enumerate payload (the
    // optional per-window "process" field on EnumeratedWindow), which
    // Monitor::sweep consumes directly — so `rogue_av_process` and the
    // blocklist's `process:` rules are live in daemon mode. This closure
    // is only the out-of-band fallback for windows the helper couldn't
    // attribute; there is no separate lookup channel, hence None.
    let no_proc = |_: &str| None;
    let should_stop = || stop_flag.is_some_and(std::path::Path::exists);

    let mut total_dismissed = 0u64;
    let mut sweeps = 0u64;
    // Metrics are observability, not the mission: a failed write (metrics
    // directory missing because node_exporter isn't installed on this
    // host, disk full, permission change mid-run) must never kill the
    // protection loop itself. Warn once per failure streak rather than
    // spamming stderr every sweep at 1s intervals.
    let mut metrics_write_failing = false;
    // Blocklist hot-reload (DR-3): remember the rules file's mtime as of
    // the load that fed the running `mon`, so each sweep can cheaply
    // detect an edit (one stat call) without re-parsing on every sweep.
    let mut rules_mtime = rules.and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
    let mut rules_reload_failing = false;
    // Same once-per-streak warning discipline for dismiss failures: a
    // broken helper must be visible immediately, but a 1s protection loop
    // must not turn that visibility into stderr spam. "Recovered" means a
    // later sweep had at least one Block-window dismiss attempt and none
    // of those attempts returned Err; a quiet sweep with no Block windows
    // proves nothing either way and does not reset the streak.
    let mut dismiss_failures_failing = false;
    loop {
        if should_stop() {
            break;
        }
        // An operator can edit `--rules` in place (e.g. to add a newly
        // discovered scam host) without restarting the daemon. Detected
        // by mtime, not a content hash: cheap, and false negatives (an
        // edit that doesn't bump mtime) are no worse than the pre-DR-3
        // behavior of never reloading at all.
        if let Some(rules_path) = rules {
            if let Ok(mtime) = std::fs::metadata(rules_path).and_then(|m| m.modified()) {
                if Some(mtime) != rules_mtime {
                    match read_capped_file(rules_path, MAX_INPUT_BYTES, "rules input") {
                        Ok(text) => {
                            let new_rules = Ruleset::parse(&text);
                            let count = new_rules.host_count()
                                + new_rules.title_count()
                                + new_rules.glob_count()
                                + new_rules.process_count()
                                + new_rules.phone_count()
                                + new_rules.composite_count();
                            mon.set_rules(new_rules);
                            rules_mtime = Some(mtime);
                            if rules_reload_failing {
                                eprintln!("muten-overlay daemon: rules reload recovered");
                                rules_reload_failing = false;
                            }
                            eprintln!(
                                "muten-overlay daemon: reloaded rules from {} ({count} entries)",
                                rules_path.display()
                            );
                        }
                        Err(e) => {
                            // Best-effort, like the metrics writer: a
                            // transient read failure (mid-write, briefly
                            // unreadable) must not kill protection, which
                            // keeps running on the last-good ruleset.
                            // `rules_mtime` deliberately stays unchanged
                            // so the next sweep retries automatically.
                            if !rules_reload_failing {
                                eprintln!(
                                    "muten-overlay daemon: rules reload failed (continuing \
                                     with the previously loaded ruleset): {e}"
                                );
                                rules_reload_failing = true;
                            }
                        }
                    }
                }
            }
        }
        let blocks_before = counting_sink.blocks.get();
        let dismiss_failures_before = counting_sink.dismiss_failures.get();
        let outcome = mon.sweep(&ctrl, &counting_sink, now_ms(), no_proc);
        total_dismissed += u64::from(outcome.dismissed);
        sweeps += 1;
        let new_dismiss_attempts = counting_sink.blocks.get() > blocks_before;
        let new_dismiss_failures = counting_sink.dismiss_failures.get() > dismiss_failures_before;
        if new_dismiss_failures {
            if !dismiss_failures_failing {
                eprintln!(
                    "muten-overlay daemon: window dismissal is failing (protection degraded; continuing, details in audit-log dismiss_error)"
                );
                dismiss_failures_failing = true;
            }
        } else if new_dismiss_attempts && dismiss_failures_failing {
            eprintln!("muten-overlay daemon: window dismissal recovered");
            dismiss_failures_failing = false;
        }
        if let Some(max_bytes) = max_audit_log_bytes {
            rotate_daemon_audit_log(&sink, audit_log, max_bytes, now_ms())?;
        }
        // Rewritten every sweep, not once at shutdown: a daemon meant to
        // run for weeks needs node_exporter's textfile collector to see
        // live counters the whole time it's healthy, not a file that
        // doesn't exist until the first graceful stop.
        if let Some(metrics_path) = metrics {
            match write_prometheus_metrics(
                metrics_path,
                sweeps,
                total_dismissed,
                counting_sink.blocks.get(),
                counting_sink.suspicious.get(),
                counting_sink.scareware.get(),
            ) {
                Ok(()) => {
                    if metrics_write_failing {
                        eprintln!("muten-overlay daemon: metrics writes recovered");
                        metrics_write_failing = false;
                    }
                }
                Err(e) => {
                    if !metrics_write_failing {
                        eprintln!(
                            "muten-overlay daemon: metrics write failed (continuing to \
                             protect without metrics): {e}"
                        );
                        metrics_write_failing = true;
                    }
                }
            }
        }
        let sleep_ms = if outcome.detections > 0 {
            alert_interval_ms.unwrap_or(interval_ms)
        } else {
            interval_ms
        };
        // Sleep in short chunks rather than one unbroken sleep_ms sleep, so
        // a stop-flag write is noticed within STOP_CHECK_INTERVAL_MS
        // instead of taking up to a full (potentially long, operator-
        // configured) interval to take effect (audit DR-5).
        const STOP_CHECK_INTERVAL_MS: u64 = 250;
        let mut remaining_ms = sleep_ms;
        while remaining_ms > 0 {
            let chunk_ms = remaining_ms.min(STOP_CHECK_INTERVAL_MS);
            std::thread::sleep(std::time::Duration::from_millis(chunk_ms));
            remaining_ms -= chunk_ms;
            if should_stop() {
                break;
            }
        }
    }
    let total = total_dismissed;
    if let Some(metrics_path) = metrics {
        eprintln!("metrics: {}", metrics_path.display());
    }

    let head = sink.head();
    eprintln!(
        "muten-overlay daemon: stopped gracefully — {sweeps} sweep(s), {total} dismissal(s), \
         head={head}"
    );
    // ChainedFileSink creates the log lazily on its first emit(); a quiet
    // run with zero Block/Suspicious/scareware events (the common, healthy
    // case) never calls emit() at all, so the file may genuinely not exist
    // yet. Treat that the same as an empty chain (0 events, GENESIS head)
    // rather than failing the whole graceful shutdown over it.
    let text = if audit_log.exists() {
        read_capped_file(audit_log, MAX_AUDIT_LOG_BYTES, "audit-log input")?
    } else {
        String::new()
    };
    let (event_count, verified_head) =
        verify_chain(&text).map_err(|e| format!("written log failed verification: {e}"))?;
    eprintln!("audit log: {event_count} event(s), head={verified_head}, verified OK");

    Ok(ExitCode::from(0))
}

/// Count overlay_blocked / overlay_suspicious / scareware_detected events
/// from the audit log. When no log path is provided returns (0,0,0).
fn count_audit_kinds(audit_log: Option<&std::path::Path>) -> Result<(u64, u64, u64), String> {
    let Some(path) = audit_log else {
        return Ok((0, 0, 0));
    };
    // ChainedFileSink creates the log lazily on its first emit(); a run
    // with zero Block/Suspicious/scareware events never calls emit() at
    // all, so the file may genuinely not exist yet — that's 0 of each
    // kind, not an error.
    if !path.exists() {
        return Ok((0, 0, 0));
    }
    let text = read_capped_file(path, MAX_AUDIT_LOG_BYTES, "audit-log input")?;
    let (mut blocks, mut suspicious, mut scareware) = (0u64, 0u64, 0u64);
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
        match v["kind"].as_str() {
            Some("overlay_blocked") => blocks += 1,
            Some("overlay_suspicious") => suspicious += 1,
            Some("scareware_detected") => scareware += 1,
            _ => {}
        }
    }
    Ok((blocks, suspicious, scareware))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_precedence() {
        // Color only when a TTY AND NO_COLOR unset.
        assert!(should_colorize(false, true));
        // NO_COLOR set wins even on a TTY (https://no-color.org).
        assert!(!should_colorize(true, true));
        // Not a TTY (piped/redirected) → never color, regardless of env.
        assert!(!should_colorize(false, false));
        assert!(!should_colorize(true, false));
    }

    #[test]
    fn decision_color_maps_severity() {
        assert_eq!(decision_color(Decision::Block, true), C_RED);
        assert_eq!(decision_color(Decision::Suspicious, true), C_YELLOW);
        assert_eq!(decision_color(Decision::Allow, true), C_GREEN);
        // Color off → empty code for every decision.
        assert_eq!(decision_color(Decision::Block, false), "");
    }

    #[test]
    fn paint_wraps_only_when_enabled() {
        assert_eq!(
            paint("Block", C_RED, true),
            format!("{C_RED}Block{C_RESET}")
        );
        // Disabled → plain text, no escape codes.
        assert_eq!(paint("Block", C_RED, false), "Block");
        // Empty code (color-off path) → plain text even when on.
        assert_eq!(paint("Block", "", true), "Block");
    }

    #[test]
    fn rotation_target_uses_a_serial_instead_of_reusing_a_taken_name() {
        let dir = tempfile::tempdir().unwrap();
        let audit_log = dir.path().join("audit.log");
        let first = rotation_candidate_path(&audit_log, 1_234, 0);
        let second = rotation_candidate_path(&audit_log, 1_234, 1);
        let third = rotation_candidate_path(&audit_log, 1_234, 2);

        assert_eq!(unique_rotation_path(&audit_log, 1_234).unwrap(), first);
        std::fs::write(&first, "first").unwrap();
        assert_eq!(unique_rotation_path(&audit_log, 1_234).unwrap(), second);
        std::fs::write(&second, "second").unwrap();
        assert_eq!(unique_rotation_path(&audit_log, 1_234).unwrap(), third);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "first");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "second");
    }
}
