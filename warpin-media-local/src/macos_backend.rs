//! Zero-dependency macOS native media backend backed by `AVFoundation`, `CoreGraphics`,
//! `ImageIO`, and `PDFKit` (`objc/macos_media.m`).

use std::ffi::{CStr, CString, c_char};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::ptr;

use crate::error::MediaLocalError;
use crate::types::{
    AudioProbe, AudioSlice, ExtractedFrame, MediaBackendKind, PdfVisionProbe, RenderedPdfPage,
    VideoProbe,
};

const MAX_EXTRACTED_AUDIO_SLICE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB hard cap

#[repr(C)]
struct WarpinMacosVideoProbe {
    duration_ms: u64,
    width: u32,
    height: u32,
    nominal_fps: f64,
    has_audio: bool,
    video_codec: *mut c_char,
    audio_codec: *mut c_char,
}

#[repr(C)]
struct WarpinMacosAudioProbe {
    duration_ms: u64,
    channels: u32,
    sample_rate_hz: u32,
    codec: *mut c_char,
}

#[repr(C)]
struct WarpinMacosPdfProbe {
    page_count: u32,
    first_page_width_pt: f64,
    first_page_height_pt: f64,
}

#[repr(C)]
struct WarpinMacosFrame {
    timestamp_ms: u64,
    width: u32,
    height: u32,
    jpeg_bytes: *mut u8,
    jpeg_len: usize,
}

#[repr(C)]
struct WarpinMacosPdfPage {
    page_number: u32,
    width: u32,
    height: u32,
    jpeg_bytes: *mut u8,
    jpeg_len: usize,
}

unsafe extern "C" {
    fn warpin_media_free_string(s: *mut c_char);
    fn warpin_media_free_video_probe(p: *mut WarpinMacosVideoProbe);
    fn warpin_media_free_audio_probe(p: *mut WarpinMacosAudioProbe);
    fn warpin_media_free_frames(frames: *mut WarpinMacosFrame, count: usize);
    fn warpin_media_free_pdf_pages(pages: *mut WarpinMacosPdfPage, count: usize);

    fn warpin_macos_probe_video(
        path_utf8: *const c_char,
        out_probe: *mut WarpinMacosVideoProbe,
        out_err: *mut *mut c_char,
    ) -> bool;

    fn warpin_macos_extract_video_frames(
        path_utf8: *const c_char,
        timestamps_ms: *const u64,
        timestamp_count: usize,
        max_dim: u32,
        out_frames: *mut *mut WarpinMacosFrame,
        out_count: *mut usize,
        out_err: *mut *mut c_char,
    ) -> bool;

    fn warpin_macos_probe_audio(
        path_utf8: *const c_char,
        out_probe: *mut WarpinMacosAudioProbe,
        out_err: *mut *mut c_char,
    ) -> bool;

    fn warpin_macos_extract_audio_window(
        path_utf8: *const c_char,
        start_ms: u64,
        end_ms: u64,
        out_m4a_path_utf8: *const c_char,
        out_err: *mut *mut c_char,
    ) -> bool;

    fn warpin_macos_probe_pdf(
        path_utf8: *const c_char,
        out_probe: *mut WarpinMacosPdfProbe,
        out_err: *mut *mut c_char,
    ) -> bool;

    fn warpin_macos_render_pdf_pages(
        path_utf8: *const c_char,
        start_page_1idx: u32,
        end_page_1idx: u32,
        max_dim: u32,
        out_pages: *mut *mut WarpinMacosPdfPage,
        out_count: *mut usize,
        out_err: *mut *mut c_char,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_synthesize_test_mp4(
        out_path_utf8: *const c_char,
        width: u32,
        height: u32,
        fps: u32,
        duration_secs: u32,
        include_audio: bool,
        out_err: *mut *mut c_char,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_synthesize_test_hls_fmp4(
        out_dir_utf8: *const c_char,
        width: u32,
        height: u32,
        fps: u32,
        duration_secs: u32,
        fragment_secs: u32,
        include_audio: bool,
        out_segment_count: *mut u32,
        out_err: *mut *mut c_char,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_synthesize_test_pdf(
        out_path_utf8: *const c_char,
        page_count: u32,
        out_err: *mut *mut c_char,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_synthesize_test_pdf_with_box(
        out_path_utf8: *const c_char,
        page_count: u32,
        width_pt: f64,
        height_pt: f64,
        out_err: *mut *mut c_char,
    ) -> bool;
}

fn path_to_cstring(path: &Path) -> Result<CString, MediaLocalError> {
    let text = path
        .to_str()
        .ok_or_else(|| MediaLocalError::InvalidWindow("path is not valid UTF-8".to_string()))?;
    CString::new(text)
        .map_err(|_| MediaLocalError::InvalidWindow("path contains NUL byte".to_string()))
}

fn take_c_err(err_ptr: *mut c_char) -> String {
    if err_ptr.is_null() {
        return "macOS native media operation failed".to_string();
    }
    let msg = unsafe { CStr::from_ptr(err_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { warpin_media_free_string(err_ptr) };
    msg
}

fn optional_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .trim()
        .to_string();
    if text.is_empty() { None } else { Some(text) }
}

pub fn probe_video_macos(path: &Path) -> Result<VideoProbe, MediaLocalError> {
    let c_path = path_to_cstring(path)?;
    let mut raw = WarpinMacosVideoProbe {
        duration_ms: 0,
        width: 0,
        height: 0,
        nominal_fps: 0.0,
        has_audio: false,
        video_codec: ptr::null_mut(),
        audio_codec: ptr::null_mut(),
    };
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe { warpin_macos_probe_video(c_path.as_ptr(), &mut raw, &mut err_ptr) };
    if !ok {
        unsafe { warpin_media_free_video_probe(&mut raw) };
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    let video_codec = optional_c_str(raw.video_codec);
    let audio_codec = optional_c_str(raw.audio_codec);
    unsafe { warpin_media_free_video_probe(&mut raw) };

    Ok(VideoProbe {
        duration_ms: raw.duration_ms,
        width: raw.width,
        height: raw.height,
        nominal_fps: raw.nominal_fps,
        has_audio: raw.has_audio,
        video_codec,
        audio_codec,
        backend: MediaBackendKind::MacOsNative,
    })
}

pub fn extract_video_frames_macos(
    path: &Path,
    timestamps_ms: &[u64],
    max_dim: u32,
) -> Result<Vec<ExtractedFrame>, MediaLocalError> {
    if timestamps_ms.is_empty() {
        return Ok(Vec::new());
    }
    let c_path = path_to_cstring(path)?;
    let mut raw_frames: *mut WarpinMacosFrame = ptr::null_mut();
    let mut count: usize = 0;
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe {
        warpin_macos_extract_video_frames(
            c_path.as_ptr(),
            timestamps_ms.as_ptr(),
            timestamps_ms.len(),
            max_dim,
            &mut raw_frames,
            &mut count,
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    let mut out = Vec::with_capacity(count);
    if !raw_frames.is_null() && count > 0 {
        let slice = unsafe { std::slice::from_raw_parts(raw_frames, count) };
        for f in slice {
            if !f.jpeg_bytes.is_null() && f.jpeg_len > 0 {
                let bytes =
                    unsafe { std::slice::from_raw_parts(f.jpeg_bytes, f.jpeg_len) }.to_vec();
                out.push(ExtractedFrame {
                    timestamp_ms: f.timestamp_ms,
                    width: f.width,
                    height: f.height,
                    media_type: "image/jpeg".to_string(),
                    bytes,
                });
            }
        }
    }
    unsafe { warpin_media_free_frames(raw_frames, count) };
    Ok(out)
}

pub fn probe_audio_macos(path: &Path) -> Result<AudioProbe, MediaLocalError> {
    let c_path = path_to_cstring(path)?;
    let mut raw = WarpinMacosAudioProbe {
        duration_ms: 0,
        channels: 0,
        sample_rate_hz: 0,
        codec: ptr::null_mut(),
    };
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe { warpin_macos_probe_audio(c_path.as_ptr(), &mut raw, &mut err_ptr) };
    if !ok {
        unsafe { warpin_media_free_audio_probe(&mut raw) };
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    let codec = optional_c_str(raw.codec);
    unsafe { warpin_media_free_audio_probe(&mut raw) };

    Ok(AudioProbe {
        duration_ms: raw.duration_ms,
        channels: (raw.channels > 0).then_some(raw.channels),
        sample_rate_hz: (raw.sample_rate_hz > 0).then_some(raw.sample_rate_hz),
        codec,
        backend: MediaBackendKind::MacOsNative,
    })
}

pub fn extract_audio_window_macos(
    path: &Path,
    start_ms: u64,
    end_ms: u64,
) -> Result<AudioSlice, MediaLocalError> {
    let c_in = path_to_cstring(path)?;
    let tmp = tempfile::TempDir::new()?;
    let out_m4a = tmp.path().join("slice.m4a");
    let c_out = path_to_cstring(&out_m4a)?;
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe {
        warpin_macos_extract_audio_window(
            c_in.as_ptr(),
            start_ms,
            end_ms,
            c_out.as_ptr(),
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    let bytes = read_file_bounded(&out_m4a, MAX_EXTRACTED_AUDIO_SLICE_BYTES)?;
    Ok(AudioSlice {
        start_ms,
        end_ms,
        format: "m4a".to_string(),
        media_type: "audio/mp4".to_string(),
        bytes,
    })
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
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

pub fn probe_pdf_macos(path: &Path) -> Result<PdfVisionProbe, MediaLocalError> {
    let c_path = path_to_cstring(path)?;
    let mut raw = WarpinMacosPdfProbe {
        page_count: 0,
        first_page_width_pt: 0.0,
        first_page_height_pt: 0.0,
    };
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe { warpin_macos_probe_pdf(c_path.as_ptr(), &mut raw, &mut err_ptr) };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    Ok(PdfVisionProbe {
        page_count: raw.page_count,
        first_page_width_pt: (raw.first_page_width_pt > 0.0).then_some(raw.first_page_width_pt),
        first_page_height_pt: (raw.first_page_height_pt > 0.0).then_some(raw.first_page_height_pt),
        backend: MediaBackendKind::MacOsNative,
    })
}

pub fn render_pdf_pages_macos(
    path: &Path,
    start_page: u32,
    end_page: u32,
    max_dim: u32,
) -> Result<Vec<RenderedPdfPage>, MediaLocalError> {
    let c_path = path_to_cstring(path)?;
    let mut raw_pages: *mut WarpinMacosPdfPage = ptr::null_mut();
    let mut count: usize = 0;
    let mut err_ptr: *mut c_char = ptr::null_mut();

    let ok = unsafe {
        warpin_macos_render_pdf_pages(
            c_path.as_ptr(),
            start_page,
            end_page,
            max_dim,
            &mut raw_pages,
            &mut count,
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }

    let mut out = Vec::with_capacity(count);
    if !raw_pages.is_null() && count > 0 {
        let slice = unsafe { std::slice::from_raw_parts(raw_pages, count) };
        for p in slice {
            if !p.jpeg_bytes.is_null() && p.jpeg_len > 0 {
                let bytes =
                    unsafe { std::slice::from_raw_parts(p.jpeg_bytes, p.jpeg_len) }.to_vec();
                out.push(RenderedPdfPage {
                    page_number: p.page_number,
                    width: p.width,
                    height: p.height,
                    media_type: "image/jpeg".to_string(),
                    bytes,
                });
            }
        }
    }
    unsafe { warpin_media_free_pdf_pages(raw_pages, count) };
    Ok(out)
}

#[cfg(test)]
pub(crate) fn synthesize_test_mp4(
    out_path: &Path,
    width: u32,
    height: u32,
    fps: u32,
    duration_secs: u32,
    include_audio: bool,
) -> Result<(), MediaLocalError> {
    let c_out = path_to_cstring(out_path)?;
    let mut err_ptr: *mut c_char = ptr::null_mut();
    let ok = unsafe {
        warpin_macos_synthesize_test_mp4(
            c_out.as_ptr(),
            width,
            height,
            fps,
            duration_secs,
            include_audio,
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn synthesize_test_hls_fmp4(
    out_dir: &Path,
    width: u32,
    height: u32,
    fps: u32,
    duration_secs: u32,
    fragment_secs: u32,
    include_audio: bool,
) -> Result<u32, MediaLocalError> {
    let c_out = path_to_cstring(out_dir)?;
    let mut seg_count: u32 = 0;
    let mut err_ptr: *mut c_char = ptr::null_mut();
    let ok = unsafe {
        warpin_macos_synthesize_test_hls_fmp4(
            c_out.as_ptr(),
            width,
            height,
            fps,
            duration_secs,
            fragment_secs,
            include_audio,
            &mut seg_count,
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }
    Ok(seg_count)
}

#[cfg(test)]
pub(crate) fn synthesize_test_pdf(out_path: &Path, page_count: u32) -> Result<(), MediaLocalError> {
    let c_out = path_to_cstring(out_path)?;
    let mut err_ptr: *mut c_char = ptr::null_mut();
    let ok = unsafe { warpin_macos_synthesize_test_pdf(c_out.as_ptr(), page_count, &mut err_ptr) };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn synthesize_test_pdf_with_box(
    out_path: &Path,
    page_count: u32,
    width_pt: f64,
    height_pt: f64,
) -> Result<(), MediaLocalError> {
    let c_out = path_to_cstring(out_path)?;
    let mut err_ptr: *mut c_char = ptr::null_mut();
    let ok = unsafe {
        warpin_macos_synthesize_test_pdf_with_box(
            c_out.as_ptr(),
            page_count,
            width_pt,
            height_pt,
            &mut err_ptr,
        )
    };
    if !ok {
        return Err(MediaLocalError::MediaProcessingFailed {
            backend: MediaBackendKind::MacOsNative,
            detail: take_c_err(err_ptr),
        });
    }
    Ok(())
}
