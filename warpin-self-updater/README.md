# warpin-self-updater

Cross-platform (macOS + Windows) anti-brick atomic self-updater library and standalone detached CLI binary (`warpin-updater`).

## Security & Reliability Guarantees

- **Fail-closed pre-flight validation**:
  - **macOS**: rejects relative paths, `..` traversal, symlinks (including any symlink ancestor), protected OS paths (`/`, `/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`, `/cores`, `/.vol`), `candidate == target` (including APFS case-insensitive `(dev, ino)` equivalence), path containment overlaps, invalid `.app` bundles, non-matching Mach-O host architecture slices, SHA-256 mismatches, and failed `/usr/bin/codesign --verify --strict --deep` checks.
  - **Windows**: rejects relative/drive-relative paths, `..` traversal, NTFS ADS (`:`), UNC/device paths (`\\?\`, `\\.\`, `\??\`, `\\server\share`), drive roots (`C:\`), protected OS roots (`C:\Windows`, `C:\ProgramData`, `C:\System Volume Information`, `C:\$Recycle.Bin`), exact containers (`C:\Program Files`, `C:\Program Files (x86)`, `C:\Users`), symlinks & NTFS directory junctions (`FILE_ATTRIBUTE_REPARSE_POINT` `0x0400`) on target and all existing ancestors, verifies PE32+ host architecture (`IMAGE_FILE_MACHINE_AMD64` / `IMAGE_FILE_MACHINE_ARM64`) + SHA-256 on the same opened file handle, and verifies Authenticode via bounded `powershell.exe -NoProfile -NonInteractive` (`Get-AuthenticodeSignature -LiteralPath $env:WARPIN_AUTHENTICODE_TARGET` checking `Status -eq 'Valid'`).
- **Staging + TOCTOU protection**: copies candidate bundles cleanly (`ditto -X` + `xattr -c -r -s` on macOS, recursive nofollow/no-reparse copy on Windows), re-verifies host architecture, executable SHA-256, and code signature, then atomically persists `plan.json` under an exclusive OS lock (`flock` on Unix, Win32 `LockFileEx` on Windows).
- **Detached anti-brick apply**: spawns `warpin-updater apply --plan <path>` detached (`setsid()` on Unix, `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows), waits up to `10s` for `host_pid` to exit (verifying executable path + process start timestamp via `proc_pidinfo`/`proc_pidpath` on macOS or `QueryFullProcessImageNameW` + `GetProcessTimes` on Windows so recycled PIDs are never signaled/terminated), atomically swaps current app into `<backup_root>/LastKnownGood/<tx_id>/`, swaps staged candidate in place, re-verifies post-swap integrity, and launches the candidate monitored with stdout/stderr streamed to `<tx_id>-boot.log`.
- **20s `boot_ack` watchdog & automatic rollback**: polls every `100ms` for a valid `boot_ack.json` matching `transaction_id` with a live candidate PID. If the candidate crashes early or times out (default `20s`, clamped `5..=60s`), `warpin-updater` terminates the candidate, moves the broken bundle to `Failed/<tx_id>/`, atomically restores `LastKnownGood`, writes `handoff.json` (`outcome: "rolled_back"`) with a bounded (`<= 8 KiB`, UTF-8-safe) `crash_log_tail`, and relaunches the restored app automatically.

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
