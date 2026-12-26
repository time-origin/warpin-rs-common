use std::io::{Cursor, Read};

use crate::ExtractError;

pub const MAX_ZIP_COMPRESSION_RATIO: f64 = 100.0;
pub const MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const MAX_ZIP_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_ZIP_ENTRIES: usize = 1_024;
pub(crate) const RATIO_CHECK_MIN_BYTES: u64 = 16 * 1024;

pub(crate) fn check_zip_entry_bounds(
    name: &str,
    archive_len: u64,
    compressed: u64,
    uncompressed: u64,
) -> Result<(), ExtractError> {
    if compressed > archive_len {
        return Err(ExtractError::ZipBombDetected {
            reason: format!(
                "zip entry '{name}' forged compressed size ({compressed} bytes) exceeds archive size ({archive_len} bytes)"
            ),
        });
    }
    if uncompressed > MAX_ZIP_ENTRY_BYTES {
        return Err(ExtractError::ZipBombDetected {
            reason: format!(
                "zip entry '{name}' uncompressed size ({uncompressed} bytes) exceeds limit ({MAX_ZIP_ENTRY_BYTES} bytes)"
            ),
        });
    }
    if uncompressed > RATIO_CHECK_MIN_BYTES {
        let ratio = uncompressed as f64 / compressed.max(1) as f64;
        if ratio > MAX_ZIP_COMPRESSION_RATIO {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip entry '{name}' compression ratio ({ratio:.1}x) exceeds limit ({MAX_ZIP_COMPRESSION_RATIO:.0}x)"
                ),
            });
        }
    }
    Ok(())
}

fn entry_stream_cap(effective_compressed: u64, remaining_total: u64) -> u64 {
    let ratio_cap = effective_compressed
        .max(1)
        .saturating_mul(MAX_ZIP_COMPRESSION_RATIO as u64)
        .max(RATIO_CHECK_MIN_BYTES);
    MAX_ZIP_ENTRY_BYTES.min(ratio_cap).min(remaining_total)
}

/// Validates EVERY entry of a ZIP archive using O(1)-memory streaming decompression before
/// allowing downstream parsers (`quick-xml`, `calamine`, etc.) to allocate any buffers.
///
/// Defends against:
/// - Excessive entry count (`> MAX_ZIP_ENTRIES`)
/// - Forged `compressed_size > archive.len()` hiding a ratio bomb
/// - Forged `uncompressed_size` (header lies about small size while deflate stream expands)
/// - Per-entry size (`> MAX_ZIP_ENTRY_BYTES`) and total size (`> MAX_ZIP_TOTAL_BYTES`)
/// - Per-entry compression ratio (`> MAX_ZIP_COMPRESSION_RATIO`)
pub(crate) fn validate_zip_archive_guarded(bytes: &[u8]) -> Result<(), ExtractError> {
    let archive_len = bytes.len() as u64;
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| ExtractError::MalformedContent(format!("invalid ZIP archive: {e}")))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(ExtractError::ZipBombDetected {
            reason: format!(
                "zip archive contains {} entries (limit {MAX_ZIP_ENTRIES})",
                archive.len()
            ),
        });
    }

    let mut total_actual: u64 = 0;
    let mut scratch = [0u8; 8192];

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| ExtractError::MalformedContent(format!("zip entry read error: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| ExtractError::MalformedContent(format!("zip entry name error: {e}")))?
            .into_owned();
        let compressed = entry.compressed_size();
        let declared_uncompressed = entry.size();

        // Pre-check header claims (reject forged compressed_size and obvious bombs upfront)
        check_zip_entry_bounds(&name, archive_len, compressed, declared_uncompressed)?;
        if total_actual.saturating_add(declared_uncompressed) > MAX_ZIP_TOTAL_BYTES {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip archive total uncompressed size exceeds limit ({MAX_ZIP_TOTAL_BYTES} bytes)"
                ),
            });
        }

        // Stream-decompress into O(1) stack buffer capped by ratio + entry + remaining total budget
        let remaining_total = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_actual);
        let stream_cap = entry_stream_cap(compressed, remaining_total);
        let mut limited = entry.take(stream_cap.saturating_add(1));
        let mut actual_uncompressed: u64 = 0;

        loop {
            let n = limited.read(&mut scratch).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("declared uncompressed size") {
                    ExtractError::ZipBombDetected {
                        reason: format!(
                            "zip entry '{name}' stream exceeded spoofed header size: {msg}"
                        ),
                    }
                } else {
                    ExtractError::MalformedContent(format!(
                        "zip decompress failed for '{name}': {msg}"
                    ))
                }
            })?;
            if n == 0 {
                break;
            }
            actual_uncompressed = actual_uncompressed.saturating_add(n as u64);
            if actual_uncompressed > stream_cap {
                return Err(ExtractError::ZipBombDetected {
                    reason: format!(
                        "zip entry '{name}' decompressed stream exceeded safe cap ({stream_cap} bytes; compressed={compressed} bytes)"
                    ),
                });
            }
        }

        check_zip_entry_bounds(&name, archive_len, compressed, actual_uncompressed)?;
        total_actual = total_actual.saturating_add(actual_uncompressed);
        if total_actual > MAX_ZIP_TOTAL_BYTES {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip archive total uncompressed size ({total_actual} bytes) exceeds limit ({MAX_ZIP_TOTAL_BYTES} bytes)"
                ),
            });
        }
    }

    Ok(())
}

/// Validates the entire ZIP archive in O(1) memory, then reads one named entry with strict caps.
pub(crate) fn read_zip_entry_guarded(
    bytes: &[u8],
    target_name: &str,
) -> Result<Vec<u8>, ExtractError> {
    validate_zip_archive_guarded(bytes)?;

    let archive_len = bytes.len() as u64;
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| ExtractError::MalformedContent(format!("invalid ZIP archive: {e}")))?;

    let entry = archive.by_name(target_name).map_err(|_| {
        ExtractError::MalformedContent(format!("ZIP archive missing '{target_name}'"))
    })?;
    let compressed = entry.compressed_size();
    let stream_cap = entry_stream_cap(compressed, MAX_ZIP_TOTAL_BYTES);

    let mut limited = entry.take(stream_cap.saturating_add(1));
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        let n = limited.read(&mut scratch).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("declared uncompressed size") {
                ExtractError::ZipBombDetected {
                    reason: format!(
                        "zip entry '{target_name}' stream exceeded spoofed header size: {msg}"
                    ),
                }
            } else {
                ExtractError::MalformedContent(format!(
                    "ZIP decompress failed for '{target_name}': {msg}"
                ))
            }
        })?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > stream_cap {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip entry '{target_name}' exceeded safe stream cap ({stream_cap} bytes)"
                ),
            });
        }
        out.extend_from_slice(&scratch[..n]);
    }

    check_zip_entry_bounds(target_name, archive_len, compressed, out.len() as u64)?;
    Ok(out)
}
