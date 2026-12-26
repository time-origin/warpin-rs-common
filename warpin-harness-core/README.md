# warpin-harness-core

Core business-blind contracts for the Warpin Harness SDK:

- `HarnessTool` trait and `HarnessRegistry` (with `--enable` module filtering and duplicate-name rejection)
- `TurnInputSource`, `TurnInputAsset`, and legacy `OpenAssetRef` field compatibility
- `AttachmentKind`, `ProbeMetadata`, and strict budgeted `ReadWindowOptions`
- `ExecutionScope` (`Sandbox | Host`), `LocalPermissionMode` (`RequestReview | Auto | Turbo`), and `TrustBoundary` (`TrustedLocal | UntrustedExternal`)
