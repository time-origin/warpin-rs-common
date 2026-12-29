//! Optional macOS Seatbelt (`sandbox-exec`) write-guardrail profile generation.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Process isolation level applied when spawning a sandboxed process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    /// Isolated process group (`process_group(0)` on Unix / Job Object on Windows) + temp dirs.
    #[default]
    StandardProcessGroup,
    /// macOS `/usr/bin/sandbox-exec` profile denying writes to host sensitive directories
    /// (`~/.ssh`, `~/Library/Keychains`, `~/.gnupg`, `~/.aws`, and any caller-supplied paths)
    /// while permitting writes to `workdir` and the sandbox temporary directory.
    StrictSeatbeltMacOs,
}

/// Configuration used to synthesize a minimal macOS Seatbelt (SBPL) profile.
#[derive(Clone, Debug)]
pub struct SeatbeltProfileSpec {
    pub workdir: PathBuf,
    pub sandbox_temp_dir: PathBuf,
    pub extra_deny_write_paths: Vec<PathBuf>,
}

/// Default host sensitive directories protected against writes in [`IsolationMode::StrictSeatbeltMacOs`].
pub fn default_sensitive_deny_write_paths(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home_dir else {
        return Vec::new();
    };
    vec![
        home.join(".ssh"),
        home.join("Library").join("Keychains"),
        home.join(".gnupg"),
        home.join(".aws"),
    ]
}

/// Resolves symlinks for the deepest existing ancestor of `path` and re-attaches non-existent
/// trailing components so macOS `/var` -> `/private/var` and `/tmp` -> `/private/tmp` aliases
/// always match real kernel paths evaluated by Seatbelt.
pub fn resolve_realpath_lossy(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }

    let mut base = if cur.exists() {
        std::fs::canonicalize(&cur).unwrap_or(cur)
    } else {
        cur
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }

    // Normalize redundant `.` components cleanly.
    let mut normalized = PathBuf::new();
    for comp in base.components() {
        if !matches!(comp, Component::CurDir) {
            normalized.push(comp.as_os_str());
        }
    }
    normalized
}

fn escape_sbpl_path(path: &Path) -> Result<String, SandboxError> {
    let raw = path.to_str().ok_or_else(|| {
        SandboxError::SeatbeltFailed(format!(
            "path contains non-UTF-8 characters: {}",
            path.display()
        ))
    })?;
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(SandboxError::SeatbeltFailed(
            "path contains forbidden control characters for Seatbelt profile".to_string(),
        ));
    }
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(escaped)
}

fn collect_canonical_variants(paths: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for path in paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        let resolved = resolve_realpath_lossy(path);
        set.insert(resolved.clone());
        if path.is_absolute() && *path != resolved {
            set.insert(path.clone());
        }
    }
    set
}

/// Builds a deterministic SBPL v1 profile string.
///
/// Rule order ensures `(allow default)` permits normal compiler/toolchain execution, explicit
/// allows cover `workdir` and `sandbox_temp_dir`, and the final `(deny file-write* ...)` block
/// strictly wins for all sensitive host directories and caller-supplied `extra_deny_write_paths`.
pub fn build_seatbelt_profile(
    spec: &SeatbeltProfileSpec,
    home_dir: Option<&Path>,
) -> Result<String, SandboxError> {
    let allow_paths =
        collect_canonical_variants(&[spec.workdir.clone(), spec.sandbox_temp_dir.clone()]);

    let mut deny_inputs = default_sensitive_deny_write_paths(home_dir);
    deny_inputs.extend(spec.extra_deny_write_paths.iter().cloned());
    let deny_paths = collect_canonical_variants(&deny_inputs);

    let mut sbpl = String::from("(version 1)\n(allow default)\n");

    if !allow_paths.is_empty() {
        sbpl.push_str("(allow file-write*\n");
        for path in &allow_paths {
            let escaped = escape_sbpl_path(path)?;
            sbpl.push_str(&format!("    (subpath \"{escaped}\")\n"));
        }
        sbpl.push_str(")\n");
    }

    if !deny_paths.is_empty() {
        sbpl.push_str("(deny file-write*\n");
        for path in &deny_paths {
            let escaped = escape_sbpl_path(path)?;
            sbpl.push_str(&format!("    (subpath \"{escaped}\")\n"));
        }
        sbpl.push_str(")\n");
    }

    Ok(sbpl)
}

/// Path to the system `sandbox-exec` binary on macOS.
pub const MACOS_SANDBOX_EXEC_BIN: &str = "/usr/bin/sandbox-exec";

/// Writes a generated Seatbelt profile inside `sandbox_temp_dir` and returns its path.
#[cfg(target_os = "macos")]
pub fn materialize_seatbelt_profile(
    spec: &SeatbeltProfileSpec,
    home_dir: Option<&Path>,
) -> Result<PathBuf, SandboxError> {
    if !Path::new(MACOS_SANDBOX_EXEC_BIN).exists() {
        return Err(SandboxError::SeatbeltFailed(format!(
            "{MACOS_SANDBOX_EXEC_BIN} is not available on this host"
        )));
    }
    let profile = build_seatbelt_profile(spec, home_dir)?;
    let profile_path = spec.sandbox_temp_dir.join("warpin-seatbelt.sb");
    std::fs::write(&profile_path, profile).map_err(|err| {
        SandboxError::SeatbeltFailed(format!("failed to write Seatbelt profile: {err}"))
    })?;
    Ok(profile_path)
}

#[cfg(not(target_os = "macos"))]
pub fn materialize_seatbelt_profile(
    _spec: &SeatbeltProfileSpec,
    _home_dir: Option<&Path>,
) -> Result<PathBuf, SandboxError> {
    Err(SandboxError::SeatbeltFailed(
        "StrictSeatbeltMacOs isolation mode is only supported on macOS".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_contains_default_sensitive_and_extra_deny_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work dir");
        let sbx = tmp.path().join("sbx");
        let extra = tmp.path().join("secret");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::create_dir_all(&sbx).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let fake_home = PathBuf::from("/Users/example");
        let spec = SeatbeltProfileSpec {
            workdir: workdir.clone(),
            sandbox_temp_dir: sbx.clone(),
            extra_deny_write_paths: vec![extra.clone()],
        };
        let profile = build_seatbelt_profile(&spec, Some(&fake_home)).unwrap();
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(allow default)"));
        assert!(profile.contains("/Users/example/.ssh"));
        assert!(profile.contains("/Users/example/Library/Keychains"));
        assert!(profile.contains("/Users/example/.gnupg"));
        assert!(profile.contains("/Users/example/.aws"));
        assert!(profile.contains(&resolve_realpath_lossy(&extra).display().to_string()));
        assert!(profile.contains(&resolve_realpath_lossy(&workdir).display().to_string()));
        // Deny block must appear after allow block so deny wins for protected paths.
        let allow_pos = profile.find("(allow file-write*").unwrap();
        let deny_pos = profile.find("(deny file-write*").unwrap();
        assert!(deny_pos > allow_pos);
    }
}
