# warpin-os-permissions-ffi

Cross-language native distribution crate for [`warpin-os-permissions`](../warpin-os-permissions), providing:

1. **In-process C-ABI v1 dynamic library** (`libwarpin_os_permissions.{dylib,so,dll}` + `include/warpin_os_permissions.h`) usable from C, C++, Swift, Python (`ctypes`), Node (`koffi`/`ffi`), Go (`cgo`), and Java (Panama FFM).
2. **Short-lived synchronous CLI binary** (`warpin-os-permissions`) with zero daemon and zero listening ports (inherits the parent Responsible Process under macOS TCC).

## JSON Envelope Contract (Shared Across C-ABI & CLI)

- Success: `{"ok":true,"data":<ResultJSON>}`
- Failure: `{"ok":false,"error":{"code":"<CODE>","message":"<msg>"}}`

## C-ABI v1 Functions (`include/warpin_os_permissions.h`)

```c
char *warpin_perm_abi_version(void);
char *warpin_perm_detect_platform(void);
char *warpin_perm_probe(const char *request_json);
char *warpin_perm_guide(const char *request_json);
char *warpin_perm_open_settings(const char *request_json);
char *warpin_perm_request(const char *request_json);
void  warpin_perm_string_free(char *ptr);
```

### FFI Safety Invariants

- Every `extern "C"` entrypoint is wrapped in `std::panic::catch_unwind` and never unwinds across FFI.
- Incoming `request_json` inputs are bounded-scanned at 64 KiB (`65,536` bytes) before parsing; `NULL`, invalid UTF-8, oversized, malformed, or unknown-field JSON returns `{"ok":false,"error":{"code":"INVALID_REQUEST","message":"..."}}`.
- `warpin_perm_open_settings` strictly uses the internal hardcoded settings URI allowlist in `warpin-os-permissions` and never accepts caller-supplied URIs.
- Always release returned pointers via `warpin_perm_string_free(ptr)`; passing `NULL` is a safe no-op.

## Synchronous CLI Commands

All subcommands accept `--json` and always write the single-line JSON envelope to `stdout`.

```sh
warpin-os-permissions version [--json]
warpin-os-permissions detect-platform [--platform <os>] [--json]
warpin-os-permissions probe <permission> [--platform <os>] [--json]
warpin-os-permissions guide <permission> --app-name <name> [--locale zh-CN] [--file-name <f>] [--media-category <c>] [--platform <os>] [--json]
warpin-os-permissions open-settings <permission> [--platform <os>] [--json]
warpin-os-permissions request <permission> [--platform <os>] [--json]
```

### Exit Codes

- `0`: Success (`{"ok":true,"data":...}`)
- `1`: Runtime provider error (`UNSUPPORTED_PLATFORM`, `UNSUPPORTED_PERMISSION`, `OPEN_SETTINGS_FAILED`, `REQUEST_FAILED`, etc.)
- `2`: Invalid CLI arguments (`INVALID_REQUEST`)
