# warpin-self-updater

macOS-first anti-brick atomic self-updater library and standalone detached CLI binary (`warpin-updater`).

## Security & Reliability Guarantees

- **Fail-closed pre-flight validation**: rejects relative paths, `..` traversal, symlinks (including any symlink ancestor), protected OS paths (`/`, `/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`, `/cores`), `candidate == target` (including APFS case-insensitive `(dev, ino)` equivalence), path containment overlaps, invalid `.app` bundles, non-matching Mach-O host architecture slices, SHA-256 mismatches, and failed `/usr/bin/codesign --verify --strict --deep` checks.
- **Staging + TOCTOU protection**: copies candidate bundles into `<state_dir>/staging/<tx_id>/<app_name>.app` via `/usr/bin/ditto -X`, strips extended attributes via `/usr/bin/xattr -c -r -s`, re-verifies Mach-O architecture, executable SHA-256, and `codesign`, then atomically persists `plan.json` (`0600`) under an exclusive `flock` state lock.
- **Detached anti-brick apply (`setsid`)**: spawns `warpin-updater apply --plan <path>` in its own OS session so it survives host exit, waits up to `10s` for `host_pid` to exit (verifying PID start-time identity before signaling `SIGTERM`), atomically swaps current `.app` into `<backup_root>/LastKnownGood/<tx_id>/<app_name>.app`, swaps staged candidate in place, re-verifies post-swap integrity, and launches the candidate in its own detached process group with stdout/stderr streamed to `<tx_id>-boot.log`.
- **20s `boot_ack` watchdog & automatic rollback**: polls every `100ms` for a valid `boot_ack.json` matching `transaction_id` with a live candidate PID. If the candidate crashes early or times out (default `20s`, clamped `5..=60s`), `warpin-updater` terminates the candidate process group, moves the broken bundle to `Failed/<tx_id>/`, atomically restores `LastKnownGood`, writes `handoff.json` (`outcome: "rolled_back"`) with a bounded (`<= 8 KiB`, UTF-8-safe) `crash_log_tail`, and relaunches the restored app automatically.

## CLI Usage

```bash
# Stage & pre-flight verify candidate
warpin-updater prepare \
  --candidate /path/to/Candidate.app \
  --target "/Applications/My App.app" \
  --state-dir "$HOME/Library/Application Support/com.example.app/self-updater" \
  --json

# Execute plan (usually launched detached via spawn_detached_updater)
warpin-updater apply --plan <plan_path> --json

# Manual rollback to LastKnownGood
warpin-updater rollback --state-dir <dir> [--host-pid <pid>] [--no-relaunch] --json

# Inspect updater status, LastKnownGood, pending handoff, and history
warpin-updater status --state-dir <dir> --json
```

### Exit Codes

- `0`: operation succeeded (`prepare`, `apply` succeeded, `rollback` succeeded, `status`).
- `2`: `apply` detected a candidate failure/timeout and completed automatic rollback to `LastKnownGood`.
- `1`: error (validation failure, lock contention, missing `LastKnownGood`, or I/O failure).
