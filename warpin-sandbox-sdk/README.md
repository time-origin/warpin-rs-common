# warpin-sandbox-sdk

Ultra-thin Rust silent-install and loopback HTTP/SSE communication SDK for the standalone **Warpin Sandbox** runtime (`Warpin Sandbox.app`).

## Scope

`warpin-sandbox-sdk` intentionally contains **zero** sandbox process-management or browser/Accessibility implementation. It performs only two responsibilities:

1. **Silent Download, Ed25519/SHA-256 Verification & Atomic Installation** (`SandboxBinaryInstaller`):
   - Fetches and validates `warpin-harness-manifest/v1` release manifests (byte-for-byte canonical JSON parity with `@warpin/sandbox-sdk` / `packages/harness-sdk`).
   - Enforces strict Ed25519 signature verification (rejecting weak/small-order keys), bounded downloads (`<= 256 MiB`, rejecting HTTPS→HTTP redirect downgrades), exact byte size and constant-time SHA-256 verification.
   - Extracts `.tar.gz` bundles safely (`<= 512 MiB` decompressed cap, rejecting `..`, absolute paths, hardlinks, and escaping symlinks while preserving Unix executable bits and internal macOS `.app` bundle symlinks).
   - Installs atomically under a cross-process lockfile into `~/.warpin/runtime/warpin-sandbox/<version>/<target>/` with a verified `.install-receipt.json` (0-byte cache hit on subsequent calls).
   - Supports `WARPIN_SANDBOX_BIN`, `WARPIN_SANDBOX_OFFLINE_DIR`, and `WARPIN_SANDBOX_MIRROR_URL`.
2. **Typed Loopback HTTP/JSON + SSE Client** (`SandboxClient`):
   - Spawns `warpin-sandbox serve --mode=http --bind=127.0.0.1:0`, parses the single-line stdout JSON handshake, validates loopback-only URLs, authenticates via `Authorization: Bearer <token>`, disables system proxies (`.no_proxy()`), and cleanly terminates owned daemons on `shutdown()` or `Drop`.
   - Exposes strongly typed async methods covering all frozen v1 endpoints (health, process lifecycle, readiness probes, incremental ring logs, Web CDP probe, macOS native window capture, Accessibility tree, controlled UI actions, visual regression snapshots, native Simulator window control, session cleanup, and live SSE event streaming).

## License

MIT
