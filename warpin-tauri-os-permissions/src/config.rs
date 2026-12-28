//! Configuration and caller authorization hooks for `warpin-tauri-os-permissions`.

use std::fmt;
use std::sync::Arc;
use warpin_os_permissions::OsPermissionManager;

/// Tauri plugin registration name (`plugin:warpin-os-permissions|<cmd>`).
pub const PLUGIN_NAME: &str = "warpin-os-permissions";

/// Structured error code returned when an unauthorized window invokes a plugin command.
pub const ERR_CALLER_UNAUTHORIZED: &str = "CALLER_UNAUTHORIZED";

/// Caller authorization callback checked on every IPC command invocation.
pub type CallerCheckFn<R = tauri::Wry> =
    Arc<dyn Fn(&tauri::WebviewWindow<R>) -> Result<(), String> + Send + Sync>;

/// Configuration for the `"warpin-os-permissions"` Tauri v2 plugin.
pub struct TauriOsPermissionsConfig<R: tauri::Runtime = tauri::Wry> {
    caller_check: CallerCheckFn<R>,
    app_name: Option<String>,
    default_locale: String,
    manager: OsPermissionManager,
}

impl<R: tauri::Runtime> Clone for TauriOsPermissionsConfig<R> {
    fn clone(&self) -> Self {
        Self {
            caller_check: Arc::clone(&self.caller_check),
            app_name: self.app_name.clone(),
            default_locale: self.default_locale.clone(),
            manager: self.manager.clone(),
        }
    }
}

impl<R: tauri::Runtime> fmt::Debug for TauriOsPermissionsConfig<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TauriOsPermissionsConfig")
            .field("app_name", &self.app_name)
            .field("default_locale", &self.default_locale)
            .field("manager", &self.manager)
            .finish()
    }
}

impl<R: tauri::Runtime> Default for TauriOsPermissionsConfig<R> {
    fn default() -> Self {
        Self {
            caller_check: Arc::new(default_caller_check::<R>),
            app_name: None,
            default_locale: "en".to_string(),
            manager: OsPermissionManager::new(),
        }
    }
}

fn default_caller_check<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) -> Result<(), String> {
    if window.label() == "main" {
        Ok(())
    } else {
        Err(format!(
            "{ERR_CALLER_UNAUTHORIZED}: window '{}' is not authorized to invoke os-permissions commands",
            window.label()
        ))
    }
}

impl<R: tauri::Runtime> TauriOsPermissionsConfig<R> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the caller window authorization hook (default requires `window.label() == "main"`).
    pub fn with_caller_check(mut self, check: CallerCheckFn<R>) -> Self {
        self.caller_check = check;
        self
    }

    /// Sets the application display name used in generated permission guides.
    ///
    /// When omitted or blank, [`crate::init`] falls back to `tauri.conf.json`'s `productName`
    /// and then Cargo's package name.
    pub fn with_app_name(mut self, app_name: impl Into<String>) -> Self {
        let trimmed = app_name.into().trim().to_string();
        self.app_name = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// Sets the fallback locale used when a caller omits `locale` in `get_permission_guide`.
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        let trimmed = locale.into().trim().to_string();
        if !trimmed.is_empty() {
            self.default_locale = trimmed;
        }
        self
    }

    /// Supplies a pre-configured [`OsPermissionManager`] (for example with custom OS providers
    /// or a platform override).
    pub fn with_manager(mut self, manager: OsPermissionManager) -> Self {
        self.manager = manager;
        self
    }

    /// Verifies that the invoking `WebviewWindow` is permitted to run plugin commands.
    pub fn check_caller(&self, window: &tauri::WebviewWindow<R>) -> Result<(), String> {
        (self.caller_check)(window)
    }

    /// Returns the configured application display name, if set.
    pub fn app_name(&self) -> Option<&str> {
        self.app_name.as_deref()
    }

    /// Returns the fallback locale used when `get_permission_guide` omits `locale`.
    pub fn default_locale(&self) -> &str {
        &self.default_locale
    }

    /// Returns a reference to the managed [`OsPermissionManager`].
    pub fn manager(&self) -> &OsPermissionManager {
        &self.manager
    }

    pub(crate) fn with_fallback_app_name(mut self, fallback: impl Into<String>) -> Self {
        if self.app_name.is_none() {
            let trimmed = fallback.into().trim().to_string();
            if !trimmed.is_empty() {
                self.app_name = Some(trimmed);
            }
        }
        self
    }
}
