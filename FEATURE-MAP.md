# FEATURE-MAP — muten

Measured map of every feature, its entry point, and its identifiers, so a
vague report ("unmute doesn't work", "that scam window wasn't dismissed")
can be traced to the exact code without asking a human. All values below
were read from the current code/tests on 2026-12-12; anything that can
only be measured on a real machine is marked **unverified**.

muten has two halves:

- **Audio** — `crates/muten-audio` (v0.1.0) + the portable `agent/` folder:
  forced mute on managed endpoints.
- **Screen** — `crates/muten-overlay` (v0.6.0): scam-overlay / scareware
  detection and dismissal.

## 1. Feature list

### 1.1 muten-audio CLI (`crates/muten-audio/src/bin/cli.rs`, binary `muten-audio`)

Exit codes: 0 success, 1 error (message on stderr), 2 unmute denied
(wrong PIN / not permitted / no PIN set).

| Feature | Entry (subcommand) | Key identifiers | Notes |
|---|---|---|---|
| Create starter policy + set PIN | `init` (`--policy`, default `policy.json`) | `Policy::starter`, `PinRecord` | Starter: enforce always, unmute ≤30 min, no PIN (unmute refused until a PIN exists) |
| Set/change admin PIN | `set-pin` | `generate_salt`, `PinRecord` | PIN stored as salted hash, `PIN_ITERATIONS = 100_000`, `SALT_LEN = 16` (`src/pin.rs`) |
| Temporary unmute grant | `unmute` (`--minutes`, `--policy`, `--grant`, `--log`) | `Grant::new`, `Grant::is_active_within_cap` | Requested minutes are clamped to the policy cap; grant auto-expires (`expires_at_unix`) |
| Show status | `status` | reads policy + `grant.json` + `audit.log` | |
| Verify audit log chain | `verify-log` | `audit::verify_chain` | Tamper-evident SHA-256 hash chain |
| Resident watchdog | `watch` (`--backend auto\|helper\|linux`, `--once`, `--policy-source`, `--policy-source-interval`, `--policy-helper`) | `Watch`, `WatchPaths`, `Watch::step`, `Watch::run` | What `agent/Start-Muten.bat` launches. `--once` = single poll (smoke tests / scheduled tasks) |
| Central policy pull (one-shot) | `fetch-policy` (`--source`, `--policy-helper`) | `distribute::refresh_policy`, `RefreshOutcome` | Only policies that parse **and** validate are applied; a failed pull changes nothing and is logged |
| Fleet aggregation (read-only) | `fleet-status` (`--master`, `--expect-sha256`) | `fleet::analyze_log`, `collect_log_paths`, `ChainCheck`, `SyncStatus` | Per-machine last-applied policy, its source, last failure, agent stopped-on-error; machines on a different policy are flagged STALE |

### 1.2 muten-audio policy & enforcement core (`crates/muten-audio/src/`)

| Feature | Identifier | Notes |
|---|---|---|
| Policy file (`policy.json`, version 1 only) | `policy::Policy`, `Policy::validate`, `PolicyError` | Fields: `enforce`, `schedule: Vec<Window>` (`Weekday` + HH:MM windows), `allow_unmute`, `max_unmute_minutes`, `poll_interval_ms`, `utc_offset_minutes`, `pin` |
| Enforcement decision per poll | `decide.rs`, `agent::Watch::step` → `Decision` | Volume raise is re-muted on the next poll |
| Windows backend | `agent::HelperBackend` → `agent/audio-helper.ps1` | All OS audio calls live in the PowerShell helper, never in the crate (`#![forbid(unsafe_code)]`) |
| Linux backend | `linux::LinuxBackend` (`src/linux.rs`) | Uses `wpctl` (PipeWire/WirePlumber) or `pactl` (PulseAudio); with neither usable it prints the reason and stops before enforcing |
| Audit log events | `audit::AuditLog`, `EventKind` | `AgentStarted`, `AgentStopped`, `PolicyLoaded`, `PolicyError`, `PolicyUpdated`, `PolicyFetchFailed`, `Muted`, `VolumeRaisedDetected`, `UnmutedForGrant`, `UnmuteGranted`, `UnmuteDenied`, `GrantExpired`, `HelperError` |
| Policy distribution | `distribute::fetcher_for_source`, `policy_sha256` | Source = shared-folder path or http(s) URL (URL fetch via `agent/policy-fetch.ps1`); every applied policy is audit-logged with the SHA-256 of its bytes. No signature scheme (documented limit) |
| Portable agent folder | `agent/Build.bat`, `agent/Set-Pin.bat`, `agent/Start-Muten.bat`, `agent/Unmute.bat`, `agent/policy-editor.html`, `agent/start-muten-linux.sh` | No installer, no registry writes. `policy-editor.html` is an offline EN/JA schedule editor |

### 1.3 muten-overlay CLI (`crates/muten-overlay/src/bin/cli.rs`, binary `muten-overlay`)

| Feature | Entry (subcommand) | Exit codes | Notes |
|---|---|---|---|
| Classify one window | `classify <window.json\|->` (`--rules`, `--json`, `--stream`) | 0 Allow, 5 Suspicious, 6 Block, 1 error | `--stream` = NDJSON in/out, exit code is the worst verdict |
| Blocklist summary | `rules <file>` | — | Counts + sanity check of a rules file |
| Scareware assessment | `scareware` (`--repeats`, `--process`, `--rules`, `--json`) | 0 benign, 7 scareware, 1 error | |
| Dry-run enforce loop | `enforce <windows.json\|->` (`--rules`, `--json`) | 0 nothing blocked, 6 any blocked | Uses `NullController`; input items are `OverlayWindow` + extra `id` field |
| Audit log verification | `verify <log>` (`--json`) | 0 intact, 1 tampered/truncated/invalid | Replays the hash chain, reports event count + final Merkle root |
| Signal catalog | `signals` (`--json`) | 0 always | Every built-in signal with default weight, dark-pattern category, MITRE ATT&CK IDs, plain-language description |
| Daemon-loop demo | `monitor <windows.json>` (`--sweeps` default 1, `--audit-log`, `--metrics`, `--json`) | 0 ok, 1 error | Prometheus textfile metrics: `muten_sweeps_total`, `muten_dismissals_total`, `muten_blocks_total`, `muten_suspicious_total`, `muten_scareware_total` |
| Triage worklist | `triage <windows.json\|->` (`--rules`, `--json`) | 0 / 6 / 1 (as `enforce`) | Windows ordered by response priority P1..P4 with urgency score and campaign bucket |
| Production protection loop | `daemon <helper>` (`--audit-log` **required**, `--interval-ms` default 1000, `--alert-interval-ms`, `--stop-flag`, `--rules`, `--max-audit-log-bytes`) | 0 graceful stop, 1 helper probe failure / lock held / fatal I/O | Single-instance lock `<audit-log>.lock`; helper override via `$MUTEN_OVERLAY_HELPER`; opt-in size-based audit-log rotation preserves `<audit-log>.<unix-ms>` and continues a `log_rotation`-linked chain at `<audit-log>` |

### 1.4 muten-overlay library (`crates/muten-overlay/src/`)

| Feature | Identifier | Notes |
|---|---|---|
| Window classifier | `classify(&OverlayWindow, &Ruleset) -> Verdict` (`lib.rs`), `Decision::{Allow, Suspicious, Block}` | Explainable additive scoring; every verdict lists the signals that fired. Confirmed blocklist hit or score ≥ threshold → Block; between thresholds → Suspicious (audited, not dismissed) |
| Blocklist | `rules::Ruleset::from_lines`, `glob_count()` | Rule kinds: `host:`, `title:`, `glob:` (full-string `*`/`?`), `phone:`, `process:`, `composite:`; bare lines = `host:`. Case-insensitive; hosts match registered domain + subdomains |
| Scareware / rogue-AV | `scareware::assess(repeat_count, process_name, rules) -> ScarewareVerdict` | Flood signal at `REPEAT_THRESHOLD = 3` repeats within `DEFAULT_WINDOW_MS = 120_000` ms, or a `process:` blocklist hit |
| Confusable folding | `confusables.rs`, `MAX_TITLE_CHARS = 2048` | Homoglyph/typosquat folding for title **and** host (mixed-script, whole-script, compat chars, zalgo, bidi override, mixed numbers) |
| 10 analysis lenses on each verdict | `categories.rs` (dark patterns), `mitre.rs` (ATT&CK), `persuasion.rs` (Cialdini), `extraction.rs` (extraction vector + recoverability), `lifecycle.rs` (kill-chain stage), `targeting.rs` (victim profile), `magnitude.rs` (loss magnitude), `fingerprint.rs` (campaign fingerprint), `triage.rs` (response priority), `impersonation.rs` (abused authority) | Lenses annotate the verdict; they do not change the Allow/Suspicious/Block decision |
| Monitor loop | `monitor::Monitor`, `monitor::RunConfig { interval_ms, alert_interval_ms, max_sweeps }` | Sweep loop over enumerated windows; acts only on Block |
| Tamper-evident audit chain | `sink.rs` (chained sink), `merkle.rs` (`verify_inclusion`, RFC 6962 Merkle root + inclusion proofs) | |
| OS window control | `controller.rs`; helpers in `installer/overlay-helper/` | Helper protocol `--probe` / `enumerate` / `dismiss`; `DEFAULT_HELPER_TIMEOUT = 5 s`, poll 20 ms. Helpers: `muten-overlay-helper-windows.ps1`, `-macos.sh` (osascript), `-linux.sh` (X11/wmctrl), `-wayland.sh` (wlroots); service wrappers `muten-overlay.service`, `com.muten.overlay.plist`, `muten-overlay-task.xml` |
| Sample data | `examples/overlay-sample.json`, `examples/overlay-blocklist.txt` (813 lines) | Used by the README quick start and `blocklist_coverage` tests |

## 2. Core flows (first success)

### 2.1 Audio — endpoint is enforced (Windows, portable folder)

| # | Action | Identifier |
|---|---|---|
| 1 | Build/place the binary: run `agent/Build.bat` (or CI artifact) so `muten-audio.exe` sits in `agent/` | `agent/Build.bat` |
| 2 | Create policy + admin PIN: run `agent/Set-Pin.bat` | `muten-audio init` + `set-pin` |
| 3 | (Optional) Edit the schedule offline | `agent/policy-editor.html` |
| 4 | Start the watchdog and keep its window open: `agent/Start-Muten.bat` | `muten-audio watch` |

First success = the endpoint is muted at sign-in and a volume raise is
re-muted within one poll interval. **Step count is a design value**
counted from the README quick start; a run on a real Windows machine is
**unverified** (README "Honest limits"). The Linux variant is: build with
cargo → `./muten-audio init` → `agent/start-muten-linux.sh`
(`watch --backend linux`); real-desktop volume control also **unverified**.

Temporary sound: run `agent/Unmute.bat`, enter the PIN → grant for at
most `max_unmute_minutes`, then the endpoint re-mutes automatically
(`GrantExpired` in `audit.log`).

### 2.2 Overlay — first classification

| # | Action | Identifier |
|---|---|---|
| 1 | Build: `cargo build --release` in `crates/muten-overlay` | — |
| 2 | Classify the sample window: `cargo run -- classify <window.json> --rules ../../examples/overlay-blocklist.txt` | `classify` subcommand → `classify()` |
| 3 | Run the sweep loop with an audit log: `cargo run -- monitor windows.json --rules ../../examples/overlay-blocklist.txt --sweeps 3 --audit-log overlay-audit.log`, then `verify overlay-audit.log` | `monitor`, `verify` subcommands |

Step counts are **design values** from the README quick start (run in a
shell, not on a live host). Production use is the `daemon` subcommand
driven by a service manager with a helper from
`installer/overlay-helper/`; a live-host daemon run is **unverified**
from this map.

## 3. Limits and constants

| Item | Value | Where |
|---|---|---|
| Overlay Block threshold | score ≥ `BLOCK_THRESHOLD = 100` | `crates/muten-overlay/src/lib.rs` |
| Overlay Suspicious threshold | score ≥ `SUSPICIOUS_THRESHOLD = 50` (and < 100) | same |
| Title length cap for folding | `MAX_TITLE_CHARS = 2048` chars | `crates/muten-overlay/src/confusables.rs` |
| Scareware flood threshold | `REPEAT_THRESHOLD = 3` repeats / `DEFAULT_WINDOW_MS = 120_000` ms | `crates/muten-overlay/src/scareware.rs` |
| Helper call timeout / poll | 5 s / 20 ms | `crates/muten-overlay/src/controller.rs` |
| Daemon default sweep interval | `--interval-ms` default 1000 ms | `crates/muten-overlay/src/bin/cli.rs` |
| Audio poll interval | `poll_interval_ms` default 1000 ms, minimum 100 ms (`PolicyError::PollTooSmall`) | `crates/muten-audio/src/policy.rs` |
| Unmute grant cap | `max_unmute_minutes` default 30; must be ≥ 1 when `allow_unmute` is true; requests are clamped to the cap | `policy.rs`, `grant.rs` |
| Policy UTC offset | default +540 min; valid range −720..=840 (`PolicyError::BadOffset`) | `policy.rs` |
| Policy version | only version 1 accepted (`PolicyError::BadVersion`) | `policy.rs` |
| PIN storage | Salted iterated SHA-256 KDF, `PIN_ITERATIONS = 100_000` rounds, `SALT_LEN = 16` bytes; constant-time verify | `crates/muten-audio/src/pin.rs` |
| Policy-source refresh interval | `--policy-source-interval` default 300 s | `crates/muten-audio/src/bin/cli.rs` |
| Fleet log read cap | `MAX_LOG_BYTES = 64 MiB` per collected log | `crates/muten-audio/src/fleet.rs` |
| Audit-log lock retry | 200 retries × 10 ms | `crates/muten-audio/src/audit.rs` |
| MSRV / safety | Rust 1.75.0, `#![forbid(unsafe_code)]` in both crates | `Cargo.toml`, README |

## 4. How to re-measure this map

- **Test counts** (measured 2026-12-24):
  `cd crates/muten-audio && cargo test --offline` → 137 passed
  (lib 122 + cli_contract 9 + properties 6);
  `cd crates/muten-overlay && cargo test --offline` → 1872 passed
  (lib 1366, bin 4, cli_contract 35, scoring_scenarios 244,
  properties 158, blocklist_coverage 17, helper_contract 12,
  benign_corpus 8, scareware_properties 8, composed_evasion 5,
  monitor_properties 4, doc-tests 3, linux_helper_reference 3,
  macos_helper_reference 4, wayland_helper_reference 1).
  Note: the counts in the root README's Status section are older and
  lower — the test run is the source of truth.
- **CLI surface**: `grep -n 'enum Command' crates/muten-audio/src/bin/cli.rs`
  and `grep -n 'enum Cmd' crates/muten-overlay/src/bin/cli.rs`; or run
  each binary with `--help` / `<subcommand> --help`.
- **Thresholds**: `grep -n 'BLOCK_THRESHOLD\|SUSPICIOUS_THRESHOLD' crates/muten-overlay/src/lib.rs`,
  `grep -n 'REPEAT_THRESHOLD\|DEFAULT_WINDOW_MS' crates/muten-overlay/src/scareware.rs`.
- **Policy defaults**: `grep -n 'fn default_' crates/muten-audio/src/policy.rs`.
- **Signal weights**: run `muten-overlay signals` (add `--json` for the
  machine-readable catalog) instead of reading the `W_*` constants.

## Verification

### Test / verification commands
```bash
cargo test --manifest-path crates/muten-audio/Cargo.toml    # audio crate (measured 2026-12-24: 137 passed)
cargo test --manifest-path crates/muten-overlay/Cargo.toml  # overlay crate (measured 2026-12-24: 1872 passed)
```
There is no workspace-root Cargo.toml; each crate is tested independently.
