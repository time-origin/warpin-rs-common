//! C-ABI v1 FFI entrypoints with panic guards, bounded 64 KiB input scanning,
//! and interior-NUL sanitization.

use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::protocol::{
    ERR_INTERNAL, ERR_INVALID_REQUEST, MAX_REQUEST_JSON_BYTES, dispatch_abi_version,
    dispatch_detect_platform, dispatch_guide_json, dispatch_open_settings_json,
    dispatch_probe_json, dispatch_request_json, encode_error,
};

/// Reads a NUL-terminated UTF-8 C string while scanning at most `max_len + 1` bytes.
///
/// Scanning byte-by-byte stops immediately at the first NUL byte (so short caller buffers
/// are never read past their terminator) and refuses inputs longer than `max_len` bytes
/// before JSON deserialization ever runs.
///
/// # Safety
/// If `ptr` is non-null, the caller must guarantee that memory starting at `ptr` is valid for
/// reads up to and including the first NUL byte or `max_len + 1` bytes, whichever comes first,
/// and is not mutated for the lifetime `'a`.
unsafe fn read_bounded_c_str<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("request_json pointer must not be null".to_string());
    }

    let base = ptr.cast::<u8>();
    let mut len = 0usize;
    while len <= max_len {
        // SAFETY: Caller guarantees memory is readable up to the first NUL byte or `max_len + 1` bytes.
        let byte = unsafe { *base.add(len) };
        if byte == 0 {
            // SAFETY: We observed `len` initialized non-NUL bytes starting at `base`.
            let bytes = unsafe { std::slice::from_raw_parts(base, len) };
            return std::str::from_utf8(bytes)
                .map_err(|err| format!("request_json is not valid UTF-8: {err}"));
        }
        len += 1;
    }

    Err(format!(
        "request_json exceeds maximum allowed size of {max_len} bytes"
    ))
}

/// Sanitizes any interior NUL bytes and converts `text` into a heap-allocated C string
/// pointer owned by the caller (must be freed via [`warpin_perm_string_free`]).
pub(crate) fn into_c_string_ptr(text: String) -> *mut c_char {
    let sanitized = if text.as_bytes().contains(&0) {
        text.replace('\0', "")
    } else {
        text
    };

    match CString::new(sanitized) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => CString::new(
            r#"{"ok":false,"error":{"code":"INTERNAL_ERROR","message":"c-string conversion failed"}}"#,
        )
        .expect("static fallback JSON contains no interior NUL bytes")
        .into_raw(),
    }
}

/// Runs a closure inside `catch_unwind` and converts the resulting JSON string to a C pointer.
pub(crate) fn ffi_json_boundary<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> String,
{
    let json = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(payload) => payload,
        Err(_) => encode_error(ERR_INTERNAL, "internal panic caught at FFI boundary"),
    };
    into_c_string_ptr(json)
}

/// Returns ABI and crate version metadata as a caller-owned JSON C string.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn warpin_perm_abi_version() -> *mut c_char {
    ffi_json_boundary(dispatch_abi_version)
}

/// Detects the current runtime OS platform and supported permissions as a caller-owned JSON C string.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn warpin_perm_detect_platform() -> *mut c_char {
    ffi_json_boundary(|| dispatch_detect_platform(None))
}

/// Probes the current authorization status for a permission.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
///
/// # Safety
/// If `request_json` is non-null, it must point to readable memory up to the first NUL byte
/// or `65_537` bytes, whichever comes first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warpin_perm_probe(request_json: *const c_char) -> *mut c_char {
    ffi_json_boundary(|| {
        // SAFETY: Upheld by caller contract; null pointers are rejected cleanly.
        match unsafe { read_bounded_c_str(request_json, MAX_REQUEST_JSON_BYTES) } {
            Ok(raw) => dispatch_probe_json(raw),
            Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
        }
    })
}

/// Generates localized, media-aware guidance for granting or working around a permission.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
///
/// # Safety
/// If `request_json` is non-null, it must point to readable memory up to the first NUL byte
/// or `65_537` bytes, whichever comes first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warpin_perm_guide(request_json: *const c_char) -> *mut c_char {
    ffi_json_boundary(|| {
        // SAFETY: Upheld by caller contract; null pointers are rejected cleanly.
        match unsafe { read_bounded_c_str(request_json, MAX_REQUEST_JSON_BYTES) } {
            Ok(raw) => dispatch_guide_json(raw),
            Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
        }
    })
}

/// Opens the sanctioned OS System Settings pane for a permission using the internal URI allowlist.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
///
/// # Safety
/// If `request_json` is non-null, it must point to readable memory up to the first NUL byte
/// or `65_537` bytes, whichever comes first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warpin_perm_open_settings(request_json: *const c_char) -> *mut c_char {
    ffi_json_boundary(|| {
        // SAFETY: Upheld by caller contract; null pointers are rejected cleanly.
        match unsafe { read_bounded_c_str(request_json, MAX_REQUEST_JSON_BYTES) } {
            Ok(raw) => dispatch_open_settings_json(raw),
            Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
        }
    })
}

/// Triggers a sanctioned native permission prompt when supported by the OS.
///
/// Always free the returned pointer via [`warpin_perm_string_free`].
///
/// # Safety
/// If `request_json` is non-null, it must point to readable memory up to the first NUL byte
/// or `65_537` bytes, whichever comes first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warpin_perm_request(request_json: *const c_char) -> *mut c_char {
    ffi_json_boundary(|| {
        // SAFETY: Upheld by caller contract; null pointers are rejected cleanly.
        match unsafe { read_bounded_c_str(request_json, MAX_REQUEST_JSON_BYTES) } {
            Ok(raw) => dispatch_request_json(raw),
            Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
        }
    })
}

/// Releases a NUL-terminated UTF-8 JSON C string previously returned by any `warpin_perm_*` call.
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by one of the `warpin_perm_*` functions
/// that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warpin_perm_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `ptr` came from `CString::into_raw` and has not been freed.
        let _ = unsafe { CString::from_raw(ptr) };
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn consume_c_ptr(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null(), "FFI entrypoint must return non-null JSON pointer");
        // SAFETY: `ptr` was returned by this library and is NUL-terminated UTF-8.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("FFI response must be valid UTF-8")
            .to_string();
        // SAFETY: Freeing once using the matching library free function.
        unsafe { warpin_perm_string_free(ptr) };
        text
    }

    #[test]
    fn interior_nul_bytes_are_sanitized_before_cstring_conversion() {
        let ptr = into_c_string_ptr("{\"ok\":true,\0\"x\":\"a\0b\"}".to_string());
        let text = consume_c_ptr(ptr);
        assert_eq!(text, "{\"ok\":true,\"x\":\"ab\"}");
    }

    #[test]
    fn panic_at_ffi_boundary_is_caught_and_returns_internal_error() {
        let ptr = ffi_json_boundary(|| panic!("synthetic ffi panic"));
        let text = consume_c_ptr(ptr);
        let val: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], ERR_INTERNAL);
    }

    #[test]
    fn bounded_scan_enforces_exact_64kib_cap_and_handles_unterminated_buffers() {
        // Exact 65,536 bytes + NUL terminator succeeds.
        let prefix = r#"{"permission":"camera","platformOverride":"linux""#;
        let suffix = "}";
        let pad_len = MAX_REQUEST_JSON_BYTES - prefix.len() - suffix.len();
        let exact_json = format!("{prefix}{}{suffix}", " ".repeat(pad_len));
        assert_eq!(exact_json.len(), MAX_REQUEST_JSON_BYTES);

        let exact_cstr = CString::new(exact_json).unwrap();
        // SAFETY: `exact_cstr` is a valid NUL-terminated string.
        let ok_text = consume_c_ptr(unsafe { warpin_perm_probe(exact_cstr.as_ptr()) });
        let ok_val: serde_json::Value = serde_json::from_str(&ok_text).unwrap();
        assert_eq!(ok_val["ok"], true);
        assert_eq!(ok_val["data"]["platform"], "linux");

        // 65,537 bytes (1 byte over cap) fails with INVALID_REQUEST.
        let over_json = format!("{prefix}{}{suffix}", " ".repeat(pad_len + 1));
        assert_eq!(over_json.len(), MAX_REQUEST_JSON_BYTES + 1);
        let over_cstr = CString::new(over_json).unwrap();
        // SAFETY: `over_cstr` is valid for reads across its full length.
        let over_text = consume_c_ptr(unsafe { warpin_perm_probe(over_cstr.as_ptr()) });
        let over_val: serde_json::Value = serde_json::from_str(&over_text).unwrap();
        assert_eq!(over_val["ok"], false);
        assert_eq!(over_val["error"]["code"], ERR_INVALID_REQUEST);
        assert!(
            over_val["error"]["message"]
                .as_str()
                .unwrap()
                .contains("65536")
        );

        // Buffer with NO NUL terminator at all (exactly MAX_REQUEST_JSON_BYTES + 1 readable bytes).
        let unterminated = vec![b'a'; MAX_REQUEST_JSON_BYTES + 1];
        // SAFETY: `unterminated` has MAX_REQUEST_JSON_BYTES + 1 readable bytes.
        let res = unsafe {
            read_bounded_c_str(
                unterminated.as_ptr().cast::<c_char>(),
                MAX_REQUEST_JSON_BYTES,
            )
        };
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("65536"));
    }

    #[test]
    fn bounded_scan_rejects_invalid_utf8_and_null_free_is_noop() {
        let invalid_utf8: [u8; 4] = [0xFF, 0xFE, 0xFD, 0x00];
        // SAFETY: NUL-terminated 4-byte buffer.
        let text = consume_c_ptr(unsafe {
            warpin_perm_probe(invalid_utf8.as_ptr().cast::<c_char>())
        });
        let val: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], ERR_INVALID_REQUEST);

        // SAFETY: Passing NULL to warpin_perm_string_free is always a safe no-op.
        unsafe { warpin_perm_string_free(std::ptr::null_mut()) };
    }
}
