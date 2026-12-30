# warpin-sandbox-sdk

Ultra-thin Rust silent-install and loopback HTTP/SSE communication SDK for the standalone **Warpin Sandbox** runtime (`Warpin Sandbox.app`).

## Scope

`warpin-sandbox-sdk` intentionally contains **zero** sandbox process-management or browser/Accessibility implementation. It performs only two responsibilities:

1. **Silent Download, Ed25519/SHA-256 Verification & Atomic Installation** (`SandboxBinaryInstaller`):
   - Fetches and validates `warpin-harness-manifest/v1` release manifests (byte-for-byte canonical JSON parity with `@warpin/sandbox-sdk` / `packages/harness-sdk`).
   - Supports authenticated private-OBS gateway `latest.json` resolution (`version = "latest"` and `SandboxInstallerOptions::default_online()`), stripping ONLY transient `artifacts[*].downloadUrl` before Ed25519 manifest verification, preferring presigned `downloadUrl` with **strict zero-leak isolation** of `Authorization` headers (never sent to OBS URLs or cross-origin redirects), 0-byte local cache hits, and offline fallback to the newest valid cached version on network errors (failing closed on `401`/`403` and `SIGNATURE_INVALID`).
   - Enforces strict Ed25519 signature verification (rejecting weak/small-order keys), bounded downloads (`<= 256 MiB`, rejecting HTTPS→HTTP redirect downgrades), exact byte size and constant-time SHA-256 verification.
   - Extracts `.tar.gz` bundles safely (`<= 512 MiB` decompressed cap, rejecting `..`, absolute paths, hardlinks, and escaping symlinks while preserving Unix executable bits and internal macOS `.app` bundle symlinks).
   - Installs atomically under a cross-process lockfile into `~/.warpin/runtime/warpin-sandbox/<version>/<target>/` with a verified `.install-receipt.json` (0-byte cache hit on subsequent calls).
   - Supports `WARPIN_SANDBOX_BIN`, `WARPIN_SANDBOX_OFFLINE_DIR`, `WARPIN_SANDBOX_MIRROR_URL`, `WARPIN_SANDBOX_MANIFEST_URL`, and `WARPIN_SANDBOX_AUTH_TOKEN`.
2. **Typed Loopback HTTP/JSON + SSE Client** (`SandboxClient`, Protocol `1.1.0`, backward compatible with `1.0.0`):
   - Spawns `warpin-sandbox serve --mode=http --bind=127.0.0.1:0`, parses the single-line stdout JSON handshake (`1.0.0` and `1.1.0`), validates loopback-only URLs, authenticates via `Authorization: Bearer <token>`, disables system proxies (`.no_proxy()`), and cleanly terminates owned daemons on `shutdown()` or `Drop`.
   - Exposes strongly typed async methods covering all v1.0 & v1.1 endpoints (health, process lifecycle with PTY/Pipe stdin & resource hard limits, `write_stdin`, `resize_pty`, `read_terminal`, `read_metrics`, readiness probes, incremental ring logs including `pty` stream, Web CDP probe, macOS native window capture, Accessibility tree, controlled UI actions, visual regression snapshots, native Simulator window control, session cleanup, and live SSE event streaming including `process_metrics` and `terminal_update`).

## License

MIT
