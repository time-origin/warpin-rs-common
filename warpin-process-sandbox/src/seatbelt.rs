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

/// Lexically normalizes `.` and `..` components on an absolute path without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Never pop past RootDir or Prefix.
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves symlinks for the deepest existing ancestor of `path` and re-attaches non-existent
/// trailing components with `.` / `..` collapsed so macOS `/var` -> `/private/var` and
/// `/tmp` -> `/private/tmp` aliases always match real kernel paths evaluated by Seatbelt.
pub fn resolve_realpath_lossy(path: &Path) -> PathBuf {
    let lexical = normalize_lexical(path);
    if let Ok(canon) = std::fs::canonicalize(&lexical) {
        return canon;
    }

    let mut cur = lexical;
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

    normalize_lexical(&base)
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

fn anchor_to_base(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn collect_canonical_variants(paths: &[PathBuf], base_for_relative: &Path) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for raw in paths {
        if raw.as_os_str().is_empty() {
            continue;
        }
        let anchored = anchor_to_base(raw, base_for_relative);
        let lexical = normalize_lexical(&anchored);
        let resolved = resolve_realpath_lossy(&lexical);
        set.insert(resolved.clone());
        if lexical.is_absolute() && lexical != resolved {
            set.insert(lexical);
        }
    }
    set
}

/// Builds a deterministic SBPL v1 profile string.
///
/// Relative `extra_deny_write_paths` are anchored against `spec.workdir` and `..` segments are
/// lexically collapsed before canonicalizing existing ancestors so macOS `sandbox-exec` enforces
/// every rule reliably even for non-existent paths.
pub fn build_seatbelt_profile(
    spec: &SeatbeltProfileSpec,
    home_dir: Option<&Path>,
) -> Result<String, SandboxError> {
    let workdir_abs = if spec.workdir.is_absolute() {
        spec.workdir.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(&spec.workdir)
    };
    let allow_paths = collect_canonical_variants(
        &[workdir_abs.clone(), spec.sandbox_temp_dir.clone()],
        &workdir_abs,
    );

    let mut deny_inputs = default_sensitive_deny_write_paths(home_dir);
    deny_inputs.extend(spec.extra_deny_write_paths.iter().cloned());
    let deny_paths = collect_canonical_variants(&deny_inputs, &workdir_abs);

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
    fn seatbelt_profile_normalizes_dotdot_and_relative_deny_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("work dir");
        let sbx = tmp.path().join("sbx");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::create_dir_all(&sbx).unwrap();

        let fake_home = PathBuf::from("/Users/example");
        let spec = SeatbeltProfileSpec {
            workdir: workdir.clone(),
            sandbox_temp_dir: sbx.clone(),
            extra_deny_write_paths: vec![
                PathBuf::from("sub/../relative-secret"),
                tmp.path().join("nonexistent/a/../b/secret"),
            ],
        };
        let profile = build_seatbelt_profile(&spec, Some(&fake_home)).unwrap();
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("/Users/example/.ssh"));
        assert!(profile.contains("/Users/example/Library/Keychains"));
        assert!(profile.contains("/Users/example/.gnupg"));
        assert!(profile.contains("/Users/example/.aws"));
        assert!(
            !profile.contains("/../"),
            "SBPL profile must not contain unresolved '..' segments:\n{profile}"
        );
        let expected_rel = resolve_realpath_lossy(&workdir.join("relative-secret"));
        assert!(profile.contains(&expected_rel.display().to_string()));
        let expected_nonexistent = resolve_realpath_lossy(&tmp.path().join("nonexistent/b/secret"));
        assert!(profile.contains(&expected_nonexistent.display().to_string()));

        let allow_pos = profile.find("(allow file-write*").unwrap();
        let deny_pos = profile.find("(deny file-write*").unwrap();
        assert!(deny_pos > allow_pos);
    }
}
