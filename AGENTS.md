# AGENTS.md — Clyntis Development & CI Guardrails

## 1. Repository & Workspace Layout

- **Root Rust workspace** ([Cargo.toml](Cargo.toml)): `crates/{config,core,ffi,platform,protocol,runtime,tailscale,cli}` (Rust edition **2024**, pinned toolchain `1.93.1` in `rust-toolchain.toml`).
- **Desktop workspace** ([desktop/Cargo.toml](desktop/Cargo.toml)): Tauri + Vite/JS app (`desktop/src-tauri`, `desktop/model`, `desktop/runner`, `desktop/service`).
- **iOS app & NetworkExtension** (`ios/`): Swift app + `ClyntisTunnel` PacketTunnel extension linking `ios/Frameworks/ClyntisCore.xcframework`.
- **Fuzzing** (`fuzz/`): standalone workspace excluded from root.
- **Scripts** (`scripts/`): version sync (`set-version.sh`), mobile builds (`build-ios.sh`, `check-mobile.sh`), release packaging (`package-release.sh` / `.ps1`), and Linux netns desktop integration test (`test-desktop-linux.py`).

## 2. Mandatory Pre-Push Verification Checklist

Before committing or pushing changes, run all applicable checks locally:

```bash
# 1. Root workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 2. Desktop workspace
(cd desktop && cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked)
(cd desktop && npm test)

# 3. Version & lockfile consistency
bash scripts/set-version.sh --check
```

## 3. GitHub Actions CI Failure Lessons & Prevention Rules

### 3.1 macOS Runner Capacity / 15-Minute Acquisition Timeout
- **Incidents**:
  - `51716857801`, `51716857741`, `50804015603`, `50804012347` (`macos-15`): failed after 15m02s with `steps: []` and annotation `The job was not acquired by Runner of type hosted even after multiple attempts` / `Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times`, while Windows/Ubuntu/Android/iOS succeeded.
  - `51734657289` vs `51734657373` (`macos-latest` with 2 concurrent macOS jobs): `Desktop App` acquired a `macos-latest` runner after ~10m queue and succeeded in 21m16s, whereas `Rust Checks`'s `desktop (macos-latest)` timed out at 15m02s (`steps: []`) waiting for a second macOS runner.
- **Root Cause**: The `macos-15` pool is congested/deprecating, and even on `macos-latest` GitHub hosted macOS arm64 capacity currently stalls when a single push requests >1 concurrent macOS runner within the 15-minute acquisition window.
- **Rules**:
  1. Target `macos-latest` instead of `macos-15` across `.github/workflows/{rust,desktop,release-desktop}.yml`.
  2. Keep the iOS arm64 FFI check (`check-mobile.sh ios --release`) folded into `rust.yml`'s macOS `desktop` job (with `env -u MACOSX_DEPLOYMENT_TARGET`) instead of spawning a separate macOS runner.
  3. **Strict 1 macOS runner per push on `main`**: trigger `.github/workflows/desktop.yml` via `workflow_run` after `Rust Checks` succeeds on `main` (instead of parallel `push: branches: [main]`), so `Rust Checks` and `Desktop App` never compete for macOS arm64 capacity at the same time.
  4. Keep `concurrency` configured on `rust.yml` and `desktop.yml` (canceling stale PR runs while never canceling `main`), and do not `gh run rerun` a failed macOS job while another `main` macOS job is already queued/running.
  5. When CI fails on macOS, always run `gh run view <id>` first to inspect job annotations and `steps: []`. For pure GitHub hosted-runner acquisition timeouts, re-run with `gh run rerun <id> --failed` once no competing macOS job is active.

### 3.2 Version Bumps & `--locked --offline` Consistency
- **Rule**: Never edit version strings by hand. Always use:
  ```bash
  bash scripts/set-version.sh X.Y.Z
  bash scripts/set-version.sh --check
  ```
- **Why**: `rust.yml` (Linux) and `release-desktop.yml` enforce `set-version.sh --check` and `--locked` / `--offline` builds across `Cargo.toml`, `Cargo.lock`, `desktop/Cargo.toml`, `desktop/Cargo.lock`, `desktop/package.json`, `desktop/package-lock.json`, `fuzz/Cargo.lock`, and `ios/Version.xcconfig`.
- **Rule**: Feature/bugfix commits must keep `Cargo.lock` untouched unless dependencies are intentionally updated; version-bump commits should remain separate (`update version to X.Y.Z`).

### 3.3 Windows CI Pitfalls
- **Winsock TCP RST on Immediate Drop (`56a4288`)**: Writing an error reply (e.g., SOCKS5 unsupported ATYP) and immediately dropping `TcpStream` sends a TCP `RST` on Windows before the client reads the reply. Always call `stream.shutdown().await` and briefly drain before dropping error responses.
- **File Overwrite & Timestamp Permissions (`6623bab`, `3a30891`)**: Avoid modifying `mtime` on read-only handles or overwriting open files in place on Windows.
- **BoringSSL / NASM / Strawberry Perl (`0a163d6`, `3bb20c6`, `11c7456`)**: In `desktop.yml` and `release-desktop.yml`, preserve `choco` retry + `winget` fallback for NASM, clear stale `boring-sys` `CMakeCache.txt` when cached NASM paths disappear, and never prepend Strawberry Perl's `bin/` ahead of system CMake.

### 3.4 Linux CI & Packaging Pitfalls
- **`#[cfg(target_os = "linux")]` Blind Spot**: Linux-only code (e.g., `NativeTun` in `crates/platform`) is not compiled or linted on macOS. Carefully audit Linux-gated imports, unused variables, and clippy lints.
- **EDNS0 in `scripts/test-desktop-linux.py` (`56a4288`)**: The mock DNS server must parse `QNAME`/`QTYPE` forward from byte 12 instead of slicing from the end of the UDP packet, because queries include trailing EDNS0 `OPT` records.
- **Third-Party License Overrides (`d33533c`, `59c7282`)**: `scripts/package-release.sh` / `.ps1` fail if a dependency lacks a standard license file. Verify new crates are covered or add an entry under `third-party/license-overrides/`.

### 3.5 Desktop Import Tests & Rust Edition 2024
- **Desktop Import Filtering (`56a4288`)**: `desktop/model/src/import.rs` tests assert that unsupported config keys are stripped. When adding newly supported fields to `crates/config` (e.g., DNS or proxy options), update the corresponding negative test fixtures in `desktop/model/src/import.rs`.
- **Rust 2024 Reserved Keywords**: `gen` is a reserved keyword in Rust 2024; do not use `gen` as an identifier.

### 3.6 iOS Build & Physical-Device Verification
- Always pass `--skip-project-generation` to `scripts/build-ios.sh` when building locally so `DEVELOPMENT_TEAM` in `ios/Clyntis.xcodeproj` is preserved.
- Physical-device XCTests in `ios/Tests/ProfileStoreTests.swift` are opt-in and require `TEST_RUNNER_CLYNTIS_DEVICE_TUN_TEST=1` with `xcodebuild test`.

### 3.7 Tokio `start_paused = true` + Real OS I/O Race
- **Incident (`51740931930`)**: `packet::tests::hosted_udp_session_expires_quic_faster_than_non_quic` panicked on `macos-latest` at `q_replies.recv().await.unwrap()` (`None`).
- **Root Cause**: Under `#[tokio::test(start_paused = true)]`, Tokio automatically fast-forwards its simulated clock to the next timer (e.g., `udp_unreplied_idle = 15s`) whenever all tasks are `Pending` waiting on real OS UDP/TCP socket readiness. If the OS loopback I/O hasn't woken up yet, the session times out before the reply arrives.
- **Rule**: Never combine `#[tokio::test(start_paused = true)]` with real OS `UdpSocket`/`TcpStream` expecting I/O to complete before a simulated timer expires; use in-memory channels, `tokio::io::duplex`, or an in-memory `Datagram` mock instead.

