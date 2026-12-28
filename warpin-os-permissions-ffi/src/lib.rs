//! Cross-language C-ABI dynamic library (`cdylib` + `rlib`) and synchronous CLI
//! distribution crate for [`warpin_os_permissions_core`].
//!
//! Exposes a stable JSON-envelope C-ABI v1 (`libwarpin_os_permissions.{dylib,so,dll}`)
//! alongside a short-lived synchronous CLI (`warpin-os-permissions`) with zero UI-framework
//! or product coupling.

pub mod cli;
pub mod ffi;
pub mod protocol;

pub use cli::{CliOutcome, EXIT_INVALID_ARGS, EXIT_OK, EXIT_RUNTIME_ERROR, run_args, run_os_args};
pub use ffi::{
    warpin_perm_abi_version, warpin_perm_detect_platform, warpin_perm_guide,
    warpin_perm_open_settings, warpin_perm_probe, warpin_perm_request, warpin_perm_string_free,
};
pub use protocol::{
    ABI_VERSION, AbiVersionInfo, ApiErrorBody, COMPONENT_NAME, CRATE_VERSION, ERR_INTERNAL,
    ERR_INVALID_REQUEST, MAX_REQUEST_JSON_BYTES, PermissionActionRequest, PermissionGuideRequest,
};
