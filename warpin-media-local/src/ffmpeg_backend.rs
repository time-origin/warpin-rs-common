//! Cross-platform `ffmpeg` / `ffprobe` fallback backend.
//!
//! Security & operational invariants:
//! - Zero shell invocation: always invokes `tokio::process::Command::new` with explicit argv.
//! - Input paths are canonicalized to absolute paths so filenames can never be parsed as flags.
//! - Hard per-command timeout + `CancellationToken` killing child processes on drop/cancel.
//! - All extracted frame/audio temp files live inside an RAII `tempfile::TempDir`.

use serde::Deserialize;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::error::MediaLocalError;
use crate::types::{AudioProbe, AudioSlice, ExtractedFrame, MediaBackendKind, VideoProbe};

pub const DEFAULT_FFMPEG_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FFMPEG_STDOUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB for ffprobe JSON
const MAX_FFMPEG_STDERR_BYTES: usize = 64 * 1024; // 64 KiB diagnostic stderr capture
const MAX_EXTRACTED_FRAME_BYTES: u64 = 20 * 1024 * 1024; // 20 MiB per frame
const MAX_EXTRACTED_AUDIO_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB per audio slice

#[derive(Clone, Debug)]
pub struct FfmpegConfig {
    pub ffmpeg_path: Option<PathBuf>,
    pub ffprobe_path: Option<PathBuf>,
    pub timeout: Duration,
}

impl Default for FfmpegConfig {
    fn default() -> Self {
        Self {
            ffmpeg_path: None,
            ffprobe_path: None,
            timeout: DEFAULT_FFMPEG_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FfmpegBinaries {
    pub ffmpeg: PathBuf,
    pub ffprobe: PathBuf,
}

#[derive(Clone, Debug)]
pub struct FfmpegBackend {
    config: FfmpegConfig,
}

impl Default for FfmpegBackend {
    fn default() -> Self {
        Self::new(FfmpegConfig::default())
    }
}

impl FfmpegBackend {
    pub fn new(config: FfmpegConfig) -> Self {
        Self { config }
    }

    /// Discovers `ffmpeg` and `ffprobe` in order:
    /// 1. Explicitly configured paths
    /// 2. `~/.warpin/bin/warpin-media-kit/`
    /// 3. `PATH` environment variable
    pub fn discover_binaries(&self) -> Option<FfmpegBinaries> {
        let ffmpeg = discover_single_binary(self.config.ffmpeg_path.as_deref(), "ffmpeg")?;
        let ffprobe = discover_single_binary(self.config.ffprobe_path.as_deref(), "ffprobe")?;
        Some(FfmpegBinaries { ffmpeg, ffprobe })
    }

    pub fn is_available(&self) -> bool {
        self.discover_binaries().is_some()
    }

    fn require_binaries(&self) -> Result<FfmpegBinaries, MediaLocalError> {
        self.discover_binaries()
            .ok_or_else(|| MediaLocalError::BackendUnavailable {
                detail: "ffmpeg/ffprobe binaries not found in configured path, ~/.warpin/bin/warpin-media-kit/, or PATH".to_string(),
            })
    }

    pub async fn probe_video(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<VideoProbe, MediaLocalError> {
        let bins = self.require_binaries()?;
        let canonical = canonicalize_media_input(path)?;
        let out = run_command_checked(
            &bins.ffprobe,
            &[
                "-v".to_string(),
                "error".to_string(),
                "-protocol_whitelist".to_string(),
                "file".to_string(),
                "-print_format".to_string(),
                "json".to_string(),
                "-show_format".to_string(),
                "-show_streams".to_string(),
                canonical.to_string_lossy().into_owned(),
            ],
            self.config.timeout,
            "ffprobe_video",
            cancel,
        )
        .await?;

        parse_ffprobe_video_json(&out)
    }

    pub async fn probe_audio(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<AudioProbe, MediaLocalError> {
        let bins = self.require_binaries()?;
        let canonical = canonicalize_media_input(path)?;
        let out = run_command_checked(
            &bins.ffprobe,
            &[
                "-v".to_string(),
                "error".to_string(),
                "-protocol_whitelist".to_string(),
                "file".to_string(),
                "-print_format".to_string(),
                "json".to_string(),
                "-show_format".to_string(),
                "-show_streams".to_string(),
                canonical.to_string_lossy().into_owned(),
            ],
            self.config.timeout,
            "ffprobe_audio",
            cancel,
        )
        .await?;

        parse_ffprobe_audio_json(&out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn extract_video_frames(
        &self,
        path: &Path,
        start_ms: u64,
        end_ms: u64,
        fps: f64,
        max_dim: u32,
        max_frames: usize,
        cancel: CancellationToken,
    ) -> Result<Vec<ExtractedFrame>, MediaLocalError> {
        if end_ms <= start_ms || max_frames == 0 {
            return Ok(Vec::new());
        }
        let bins = self.require_binaries()?;
        let canonical = canonicalize_media_input(path)?;
        let tmp_dir = tempfile::TempDir::new()?;
        let out_pattern = tmp_dir.path().join("frame_%05d.jpg");

        let start_sec = format!("{:.3}", start_ms as f64 / 1000.0);
        let dur_sec = format!("{:.3}", (end_ms - start_ms) as f64 / 1000.0);
        let vf = format!(
            "fps={fps:.6},scale='min({max_dim},iw)':'min({max_dim},ih)':force_original_aspect_ratio=decrease"
        );

        let _ = run_command_checked(
            &bins.ffmpeg,
            &[
                "-hide_banner".to_string(),
                "-loglevel".to_string(),
                "error".to_string(),
                "-nostdin".to_string(),
                "-protocol_whitelist".to_string(),
                "file".to_string(),
                "-ss".to_string(),
                start_sec,
                "-t".to_string(),
                dur_sec,
                "-i".to_string(),
                canonical.to_string_lossy().into_owned(),
                "-vf".to_string(),
                vf,
                "-frames:v".to_string(),
                max_frames.to_string(),
                "-q:v".to_string(),
                "4".to_string(),
                out_pattern.to_string_lossy().into_owned(),
            ],
            self.config.timeout,
            "ffmpeg_extract_frames",
            cancel,
        )
        .await?;

        let mut files: Vec<PathBuf> = std::fs::read_dir(tmp_dir.path())?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jpg"))
            .collect();
        files.sort();
        files.truncate(max_frames);

        let step_ms = if fps > 0.0 { 1000.0 / fps } else { 1000.0 };
        let mut frames = Vec::with_capacity(files.len());
        for (idx, file_path) in files.into_iter().enumerate() {
            let bytes = read_file_bounded(&file_path, MAX_EXTRACTED_FRAME_BYTES)?;
            if bytes.is_empty() {
                continue;
            }
            let (width, height) = jpeg_dimensions(&bytes).unwrap_or((0, 0));
            let timestamp_ms = start_ms.saturating_add((idx as f64 * step_ms).round() as u64);
            frames.push(ExtractedFrame {
                timestamp_ms,
                width,
                height,
                media_type: "image/jpeg".to_string(),
                bytes,
            });
        }
        Ok(frames)
    }

    pub async fn extract_audio_window(
        &self,
        path: &Path,
        start_ms: u64,
        end_ms: u64,
        cancel: CancellationToken,
    ) -> Result<AudioSlice, MediaLocalError> {
        if end_ms <= start_ms {
            return Err(MediaLocalError::InvalidWindow(
                "audio end_ms must be greater than start_ms".to_string(),
            ));
        }
        let bins = self.require_binaries()?;
        let canonical = canonicalize_media_input(path)?;
        let tmp_dir = tempfile::TempDir::new()?;
        let out_m4a = tmp_dir.path().join("slice.m4a");

        let start_sec = format!("{:.3}", start_ms as f64 / 1000.0);
        let dur_sec = format!("{:.3}", (end_ms - start_ms) as f64 / 1000.0);

        let _ = run_command_checked(
            &bins.ffmpeg,
            &[
                "-hide_banner".to_string(),
                "-loglevel".to_string(),
                "error".to_string(),
                "-nostdin".to_string(),
                "-protocol_whitelist".to_string(),
                "file".to_string(),
                "-ss".to_string(),
                start_sec,
                "-t".to_string(),
                dur_sec,
                "-i".to_string(),
                canonical.to_string_lossy().into_owned(),
                "-vn".to_string(),
                "-ac".to_string(),
                "1".to_string(),
                "-ar".to_string(),
                "16000".to_string(),
                "-c:a".to_string(),
                "aac".to_string(),
                "-b:a".to_string(),
                "32k".to_string(),
                "-y".to_string(),
                out_m4a.to_string_lossy().into_owned(),
            ],
            self.config.timeout,
            "ffmpeg_extract_audio",
            cancel,
        )
        .await?;

        let bytes = read_file_bounded(&out_m4a, MAX_EXTRACTED_AUDIO_BYTES)?;
        Ok(AudioSlice {
            start_ms,
            end_ms,
            format: "m4a".to_string(),
            media_type: "audio/mp4".to_string(),
            bytes,
        })
    }
}

fn canonicalize_media_input(path: &Path) -> Result<PathBuf, MediaLocalError> {
    if !path.exists() {
        return Err(MediaLocalError::FileNotFound(path.to_path_buf()));
    }
    std::fs::canonicalize(path).map_err(MediaLocalError::Io)
}

fn binary_name_for_platform(base: &str) -> String {
    #[cfg(windows)]
    {
        format!("{base}.exe")
    }
    #[cfg(not(windows))]
    {
        base.to_string()
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn discover_single_binary(configured: Option<&Path>, base: &str) -> Option<PathBuf> {
    if let Some(explicit) = configured
        && is_executable_file(explicit)
    {
        return Some(explicit.to_path_buf());
    }

    let bin_name = binary_name_for_platform(base);
    if let Some(home) = dirs::home_dir() {
        let kit_path = home
            .join(".warpin")
            .join("bin")
            .join("warpin-media-kit")
            .join(&bin_name);
        if is_executable_file(&kit_path) {
            return Some(kit_path);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(&bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, MediaLocalError> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: meta.len(),
            max_bytes,
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(1024 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

async fn read_stream_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    max_capture_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if captured.len() < max_capture_bytes {
            let keep = n.min(max_capture_bytes - captured.len());
            captured.extend_from_slice(&chunk[..keep]);
            if keep < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((captured, truncated))
}

async fn run_command_checked(
    program: &Path,
    args: &[String],
    timeout: Duration,
    operation: &'static str,
    cancel: CancellationToken,
) -> Result<Vec<u8>, MediaLocalError> {
    if cancel.is_cancelled() {
        return Err(MediaLocalError::Cancelled);
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| MediaLocalError::MediaProcessingFailed {
        backend: MediaBackendKind::Ffmpeg,
        detail: format!("failed to spawn {}: {err}", program.display()),
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let run_fut = async {
        let stdout_fut = async move {
            match stdout_pipe {
                Some(pipe) => read_stream_bounded(pipe, MAX_FFMPEG_STDOUT_BYTES).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let stderr_fut = async move {
            match stderr_pipe {
                Some(pipe) => read_stream_bounded(pipe, MAX_FFMPEG_STDERR_BYTES).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let (status_res, stdout_res, stderr_res) = tokio::join!(child.wait(), stdout_fut, stderr_fut);
        Ok::<_, std::io::Error>((status_res?, stdout_res?, stderr_res?))
    };

    let (status, (stdout, stdout_truncated), (stderr, _stderr_truncated)) = tokio::select! {
        _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
        res = tokio::time::timeout(timeout, run_fut) => {
            match res {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(err)) => {
                    return Err(MediaLocalError::MediaProcessingFailed {
                        backend: MediaBackendKind::Ffmpeg,
                        detail: format!("{operation} process error: {err}"),
                    });
                }
                Err(_) => {
                    return Err(MediaLocalError::Timeout {
                        operation,
                        timeout_secs: timeout.as_secs(),
                    });
                }
            }
        }
    };

    if !status.success() {
        let stderr_str = String::from_utf8_lossy(&stderr);
        let detail = stderr_str.trim();
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: if detail.is_empty() {
                format!("{operation} exited with status {status}")
            } else {
                format!("{operation} failed: {}", detail.chars().take(512).collect::<String>())
            },
        });
    }

    if stdout_truncated {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: format!("{operation} stdout exceeded {MAX_FFMPEG_STDOUT_BYTES} bytes limit"),
        });
    }

    Ok(stdout)
}

#[derive(Deserialize)]
struct FfprobeOutput {
    #[serde(default)]
    streams: Vec<FfprobeStream>,
    #[serde(default)]
    format: Option<FfprobeFormat>,
}

#[derive(Deserialize)]
struct FfprobeFormat {
    #[serde(default)]
    duration: Option<String>,
}

#[derive(Deserialize)]
struct FfprobeStream {
    #[serde(default)]
    codec_type: Option<String>,
    #[serde(default)]
    codec_name: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    r_frame_rate: Option<String>,
    #[serde(default)]
    avg_frame_rate: Option<String>,
    #[serde(default)]
    channels: Option<u32>,
    #[serde(default)]
    sample_rate: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

fn parse_ffprobe_rate(rate: Option<&str>) -> f64 {
    let Some(text) = rate.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0.0;
    };
    if let Some((num_s, den_s)) = text.split_once('/') {
        let Ok(num) = num_s.parse::<f64>() else {
            return 0.0;
        };
        let Ok(den) = den_s.parse::<f64>() else {
            return 0.0;
        };
        if den > 0.0 && num.is_finite() {
            return num / den;
        }
        return 0.0;
    }
    text.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0).unwrap_or(0.0)
}

fn parse_duration_ms(primary: Option<&str>, fallback: Option<&str>) -> u64 {
    for raw in [primary, fallback].into_iter().flatten() {
        if let Ok(sec) = raw.trim().parse::<f64>()
            && sec.is_finite()
            && sec >= 0.0
        {
            return (sec * 1000.0).round() as u64;
        }
    }
    0
}

pub(crate) fn parse_ffprobe_video_json(stdout: &[u8]) -> Result<VideoProbe, MediaLocalError> {
    let parsed: FfprobeOutput = serde_json::from_slice(stdout).map_err(|err| {
        MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: format!("failed to parse ffprobe JSON: {err}"),
        }
    })?;

    let video = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("video"))
        .ok_or_else(|| MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: "ffprobe found no video stream".to_string(),
        })?;
    let audio = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("audio"));

    let duration_ms = parse_duration_ms(
        parsed.format.as_ref().and_then(|f| f.duration.as_deref()),
        video.duration.as_deref(),
    );
    let avg_fps = parse_ffprobe_rate(video.avg_frame_rate.as_deref());
    let nominal_fps = if avg_fps > 0.0 {
        avg_fps
    } else {
        parse_ffprobe_rate(video.r_frame_rate.as_deref())
    };

    Ok(VideoProbe {
        duration_ms,
        width: video.width.unwrap_or(0),
        height: video.height.unwrap_or(0),
        nominal_fps,
        has_audio: audio.is_some(),
        video_codec: video.codec_name.clone(),
        audio_codec: audio.and_then(|a| a.codec_name.clone()),
        backend: MediaBackendKind::Ffmpeg,
    })
}

pub(crate) fn parse_ffprobe_audio_json(stdout: &[u8]) -> Result<AudioProbe, MediaLocalError> {
    let parsed: FfprobeOutput = serde_json::from_slice(stdout).map_err(|err| {
        MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: format!("failed to parse ffprobe JSON: {err}"),
        }
    })?;

    let audio = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("audio"))
        .ok_or_else(|| MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::Ffmpeg,
            detail: "ffprobe found no audio stream".to_string(),
        })?;

    let duration_ms = parse_duration_ms(
        parsed.format.as_ref().and_then(|f| f.duration.as_deref()),
        audio.duration.as_deref(),
    );
    let sample_rate_hz = audio
        .sample_rate
        .as_deref()
        .and_then(|s| s.trim().parse::<u32>().ok());

    Ok(AudioProbe {
        duration_ms,
        channels: audio.channels,
        sample_rate_hz,
        codec: audio.codec_name.clone(),
        backend: MediaBackendKind::Ffmpeg,
    })
}

/// Lightweight SOF marker parser to recover JPEG pixel dimensions without pulling a full decoder.
fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut i = 2usize;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        if matches!(
            marker,
            0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
        ) && seg_len >= 7
        {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((w, h));
        }
        i += seg_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ffprobe_video_and_audio_json_accurately() {
        let video_json = br#"{
            "streams": [
                {
                    "codec_type": "video",
                    "codec_name": "h264",
                    "width": 1920,
                    "height": 1080,
                    "avg_frame_rate": "30000/1001"
                },
                {
                    "codec_type": "audio",
                    "codec_name": "aac",
                    "channels": 2,
                    "sample_rate": "48000"
                }
            ],
            "format": {
                "duration": "12.500"
            }
        }"#;

        let vp = parse_ffprobe_video_json(video_json).unwrap();
        assert_eq!(vp.duration_ms, 12_500);
        assert_eq!(vp.width, 1920);
        assert_eq!(vp.height, 1080);
        assert!((vp.nominal_fps - 29.97002997).abs() < 0.01);
        assert!(vp.has_audio);
        assert_eq!(vp.video_codec.as_deref(), Some("h264"));
        assert_eq!(vp.audio_codec.as_deref(), Some("aac"));
        assert_eq!(vp.backend, MediaBackendKind::Ffmpeg);

        let ap = parse_ffprobe_audio_json(video_json).unwrap();
        assert_eq!(ap.duration_ms, 12_500);
        assert_eq!(ap.channels, Some(2));
        assert_eq!(ap.sample_rate_hz, Some(48_000));
        assert_eq!(ap.codec.as_deref(), Some("aac"));
    }

    #[tokio::test]
    async fn returns_backend_unavailable_cleanly_when_ffmpeg_is_missing() {
        let backend = FfmpegBackend::new(FfmpegConfig {
            ffmpeg_path: Some(PathBuf::from("/nonexistent/warpin-test/ffmpeg")),
            ffprobe_path: Some(PathBuf::from("/nonexistent/warpin-test/ffprobe")),
            timeout: Duration::from_secs(5),
        });
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // If system PATH has no ffmpeg/ffprobe, require_binaries fails cleanly with BackendUnavailable.
        if !backend.is_available() {
            let err = backend
                .probe_video(tmp.path(), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(matches!(err, MediaLocalError::BackendUnavailable { .. }));
        }
    }
}
