/*
 * warpin_os_permissions.h — C-ABI v1 for warpin-os-permissions
 *
 * Pure, cross-language C-ABI dynamic library exposing cross-OS privacy
 * permission probing, localized guidance, sanctioned System Settings
 * deep-linking, and native permission prompting (macOS, Windows, HarmonyOS,
 * and Linux).
 *
 * JSON Envelope Contract (UTF-8, NUL-terminated):
 *   Success: {"ok":true,"data":<ResultJSON>}
 *   Failure: {"ok":false,"error":{"code":"<CODE>","message":"<msg>"}}
 *
 * Memory Ownership:
 *   - Every function returning `char *` allocates a NUL-terminated UTF-8 JSON
 *     string owned by the caller.
 *   - Always release non-NULL pointers by calling `warpin_perm_string_free(ptr)`.
 *   - NEVER pass returned pointers to libc `free()`.
 *   - Calling `warpin_perm_string_free(NULL)` is a safe no-op.
 *
 * Safety & Security Guarantees:
 *   - All entrypoints catch internal panics and never unwind across FFI.
 *   - JSON request inputs are bounded-scanned at 64 KiB (65,536 bytes) prior to
 *     parsing; NULL, invalid UTF-8, oversized, or malformed requests return
 *     {"ok":false,"error":{"code":"INVALID_REQUEST","message":"..."}}.
 *   - `warpin_perm_open_settings` strictly uses the internal hardcoded settings
 *     URI allowlist in `warpin-os-permissions` and never accepts arbitrary URIs.
 */

#ifndef WARPIN_OS_PERMISSIONS_H
#define WARPIN_OS_PERMISSIONS_H

#define WARPIN_OS_PERMISSIONS_ABI_VERSION "1"
#define WARPIN_OS_PERMISSIONS_MAX_REQUEST_BYTES 65536

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Returns ABI and component version metadata.
 *
 * Data JSON:
 *   {"abiVersion":"1","crateVersion":"0.1.0","component":"warpin-os-permissions"}
 */
char *warpin_perm_abi_version(void);

/**
 * Detects the current runtime OS platform and its supported permission kinds.
 *
 * Data JSON:
 *   {"platform":"mac_os","supportedPermissions":[...]}
 */
char *warpin_perm_detect_platform(void);

/**
 * Probes the current authorization status of a permission.
 *
 * Request JSON (max 65,536 UTF-8 bytes):
 *   {"permission":"<snake_case>","platformOverride?":"<mac_os|windows|harmony_os|linux|unknown>"}
 *
 * Data JSON:
 *   PermissionProbeResult
 */
char *warpin_perm_probe(const char *request_json);

/**
 * Builds localized, media-aware remediation guidance for a permission.
 *
 * Request JSON (max 65,536 UTF-8 bytes):
 *   {
 *     "permission":"<snake_case>",
 *     "appName":"<display name>",
 *     "locale?":"zh-CN",
 *     "fileName?":"<file name>",
 *     "mediaCategory?":"<image|document|video|audio|other>",
 *     "platformOverride?":"<mac_os|windows|harmony_os|linux|unknown>"
 *   }
 *
 * Data JSON:
 *   PermissionGuide
 */
char *warpin_perm_guide(const char *request_json);

/**
 * Opens the sanctioned OS System Settings pane for a permission using the
 * internal hardcoded URI allowlist (never accepts caller-supplied URIs).
 *
 * Request JSON (max 65,536 UTF-8 bytes):
 *   {"permission":"<snake_case>","platformOverride?":"<mac_os|windows|harmony_os|linux|unknown>"}
 *
 * Data JSON:
 *   OpenSettingsResult
 */
char *warpin_perm_open_settings(const char *request_json);

/**
 * Triggers a sanctioned native permission prompt when supported by the OS.
 *
 * Request JSON (max 65,536 UTF-8 bytes):
 *   {"permission":"<snake_case>","platformOverride?":"<mac_os|windows|harmony_os|linux|unknown>"}
 *
 * Data JSON:
 *   PermissionProbeResult
 */
char *warpin_perm_request(const char *request_json);

/**
 * Releases a NUL-terminated UTF-8 string returned by any `warpin_perm_*` call.
 * Passing NULL is a safe no-op.
 */
void warpin_perm_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* WARPIN_OS_PERMISSIONS_H */
