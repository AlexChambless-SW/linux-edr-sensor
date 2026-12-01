# Linux EDR Runtime Sensor & Active Containment Engine

A lightweight, real-time Endpoint Detection and Response (EDR) daemon written in Go for Linux hosts and containers. Continuously inspects `/proc` process ancestry, evaluates execution telemetry against MITRE ATT&CK behavioral rules, executes automated `SIGSTOP`/`SIGKILL` containment, persists JSON forensic bundles, and streams telemetry to a live SOC web console.

## Architecture

* **Process Telemetry Collector (`internal/collector`):**
  * Enumerates `/proc/<pid>/{stat,cmdline,exe,status}` across active PIDs at configurable sub-100ms intervals.
  * Reconstructs parent-child process ancestry trees, extracts Real/Effective UIDs (`UID`/`EUID`) to detect privilege transitions, and computes SHA-256 digests of on-disk or unlinked (`(deleted)`) executables.
* **MITRE ATT&CK Behavioral Detector (`internal/detector`):**
  * **EDR-001 (`T1059`):** Web/application runtimes (`nginx`, `node`, `java`, `php-fpm`) spawning interactive shells.
  * **EDR-002 (`T1059.004`):** Reverse shell command-line signatures (`/dev/tcp/`, `bash -i`, `nc -e`, `pty.spawn`).
  * **EDR-003 / EDR-004 (`T1036`, `T1070.004`):** Execution from volatile staging paths (`/tmp`, `/var/tmp`, `/dev/shm`) or unlinked binaries.
  * **EDR-005 (`T1552`):** Unauthorized access to `/etc/shadow`, `/etc/sudoers`, or SSH private keys.
  * **EDR-006 (`T1548`):** Non-root parent processes spawning `EUID 0` root child processes.
* **Active Response & Forensics (`internal/responder`):**
  * Supports `detect-only`, `quarantine` (`SIGSTOP` memory freeze), and `kill` (`SIGKILL` termination) with protected-PID safeguards (`PID <= 1` and self-PID exclusion) and deduplication.
  * Writes structured JSON incident records to `forensics/` for post-incident triage.
* **SOC Dashboard & Adversary Simulator (`cmd/sensor`, `cmd/redteam`):**
  * Embedded dark-mode real-time web UI (`:9090`) and `/api/status` telemetry feed alongside a safe MITRE ATT&CK simulation harness.

## Verification & Testing

Run the full unit and race-detector test suite:

```bash
go test -v -race ./...