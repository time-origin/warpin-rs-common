# warpin-media-local

Open local heavy-media probe and windowed read engine for the Warpin Harness SDK:

- **Zero-dependency macOS native backend** (`AVFoundation`, `CoreMedia`, `CoreGraphics`, `ImageIO`, `PDFKit`): probes video/audio/PDF metadata, extracts exact-timestamp JPEG video frames, exports bounded `.m4a` audio windows, and renders PDF pages onto crisp white backgrounds.
- **Cross-platform `ffmpeg`/`ffprobe` fallback backend**: auto-discovers binaries from configured path, `~/.warpin/bin/warpin-media-kit/`, or `PATH` with zero shell invocation, hard timeouts, and RAII temp cleanup.
- **Pluggable `TranscriptProvider`**: defaults to `UnconfiguredTranscriptProvider` which explicitly reports `transcript_status: "provider_not_configured"` without fabricating transcript text while still returning sampled video frames and probe metadata.
- **Bounded SSRF-safe remote presigned media fetcher**: streams up to 200 MiB over HTTPS with DNS-rebinding protection and optional SHA-256 verification into an RAII `TempMediaFile` auto-deleted on `Drop`.
- **Unified `LocalMediaEngine`**: enforces `warpin-harness-core` read window budgets (video: 60 default / 600 hard max frames, `fps` in `(0, 24]`; audio: 5 min default / 30 min hard max; PDF vision: 10 default / 100 hard max pages).
