//! Zero-dependency synchronous CLI parser and dispatcher emitting the exact same
//! `{"ok":true,"data":...}` / `{"ok":false,"error":...}` JSON envelope as the C-ABI.

use std::ffi::OsString;

use warpin_os_permissions_core::{OsPermissionKind, OsPlatform, PermissionContext};

use crate::protocol::{
    ERR_INVALID_REQUEST, build_manager, dispatch_abi_version, dispatch_detect_platform,
    encode_error, encode_ok, encode_permission_error, parse_permission, parse_platform,
};

/// Exit code for successful command execution.
pub const EXIT_OK: u8 = 0;

/// Exit code for runtime provider errors (`UNSUPPORTED_PLATFORM`, `UNSUPPORTED_PERMISSION`, etc.).
pub const EXIT_RUNTIME_ERROR: u8 = 1;

/// Exit code for invalid CLI arguments (`INVALID_REQUEST`).
pub const EXIT_INVALID_ARGS: u8 = 2;

const VALID_SUBCOMMANDS: &str = "version, detect-platform, probe, guide, open-settings, request";

/// Result of running a CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutcome {
    pub exit_code: u8,
    pub stdout: String,
}

impl CliOutcome {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: EXIT_OK,
            stdout,
        }
    }

    fn runtime_error(stdout: String) -> Self {
        Self {
            exit_code: EXIT_RUNTIME_ERROR,
            stdout,
        }
    }

    fn invalid_args(message: impl AsRef<str>) -> Self {
        Self {
            exit_code: EXIT_INVALID_ARGS,
            stdout: encode_error(ERR_INVALID_REQUEST, message.as_ref()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    Version,
    DetectPlatform {
        platform: Option<OsPlatform>,
    },
    Probe {
        permission: OsPermissionKind,
        platform: Option<OsPlatform>,
    },
    Guide {
        permission: OsPermissionKind,
        app_name: String,
        locale: Option<String>,
        file_name: Option<String>,
        media_category: Option<String>,
        platform: Option<OsPlatform>,
    },
    OpenSettings {
        permission: OsPermissionKind,
        platform: Option<OsPlatform>,
    },
    Request {
        permission: OsPermissionKind,
        platform: Option<OsPlatform>,
    },
}

/// Executes the CLI from OS arguments (including `argv[0]`).
pub fn run_os_args<I, S>(args: I) -> CliOutcome
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let mut utf8_args = Vec::new();
    for raw in iter {
        match raw.into().into_string() {
            Ok(s) => utf8_args.push(s),
            Err(_) => {
                return CliOutcome::invalid_args("CLI argument contains invalid UTF-8");
            }
        }
    }

    run_args(&utf8_args)
}

/// Executes the CLI from argument slices (excluding `argv[0]`).
pub fn run_args(args: &[String]) -> CliOutcome {
    match parse_command(args) {
        Ok(cmd) => execute_command(cmd),
        Err(msg) => CliOutcome::invalid_args(msg),
    }
}

fn take_flag_value(
    flag: &str,
    inline_val: Option<&str>,
    args: &[String],
    idx: &mut usize,
) -> Result<String, String> {
    if let Some(val) = inline_val {
        return Ok(val.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for option '{flag}'"))
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((name, val)) => (name, Some(val)),
        None => (arg, None),
    }
}

fn parse_command(args: &[String]) -> Result<Command, String> {
    // Allow leading `--json` before the subcommand as a convenience.
    let mut start = 0usize;
    while let Some(arg) = args.get(start) {
        if arg == "--json" {
            start += 1;
        } else {
            break;
        }
    }

    let Some(subcmd) = args.get(start) else {
        return Err(format!(
            "missing subcommand: expected one of {VALID_SUBCOMMANDS}"
        ));
    };

    let rest = &args[start + 1..];
    match subcmd.as_str() {
        "version" => parse_version(rest),
        "detect-platform" => parse_detect_platform(rest),
        "probe" => {
            let (permission, platform) = parse_permission_action("probe", rest)?;
            Ok(Command::Probe {
                permission,
                platform,
            })
        }
        "guide" => parse_guide(rest),
        "open-settings" => {
            let (permission, platform) = parse_permission_action("open-settings", rest)?;
            Ok(Command::OpenSettings {
                permission,
                platform,
            })
        }
        "request" => {
            let (permission, platform) = parse_permission_action("request", rest)?;
            Ok(Command::Request {
                permission,
                platform,
            })
        }
        other => Err(format!(
            "unknown subcommand '{other}': expected one of {VALID_SUBCOMMANDS}"
        )),
    }
}

fn parse_version(args: &[String]) -> Result<Command, String> {
    for arg in args {
        if arg == "--json" {
            continue;
        }
        return Err(format!("unexpected argument '{arg}' for subcommand 'version'"));
    }
    Ok(Command::Version)
}

fn parse_detect_platform(args: &[String]) -> Result<Command, String> {
    let mut platform: Option<OsPlatform> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--json" {
            idx += 1;
            continue;
        }
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "--platform" => {
                let raw = take_flag_value("--platform", inline_val, args, &mut idx)?;
                platform = Some(parse_platform(&raw)?);
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{arg}' for subcommand 'detect-platform'"
                ));
            }
        }
        idx += 1;
    }
    Ok(Command::DetectPlatform { platform })
}

fn parse_permission_action(
    subcmd: &str,
    args: &[String],
) -> Result<(OsPermissionKind, Option<OsPlatform>), String> {
    let mut permission: Option<OsPermissionKind> = None;
    let mut platform: Option<OsPlatform> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--json" {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            let (flag, inline_val) = split_flag(arg);
            match flag {
                "--platform" => {
                    let raw = take_flag_value("--platform", inline_val, args, &mut idx)?;
                    platform = Some(parse_platform(&raw)?);
                }
                _ => {
                    return Err(format!(
                        "unknown option '{arg}' for subcommand '{subcmd}'"
                    ));
                }
            }
        } else if permission.is_none() {
            permission = Some(parse_permission(arg)?);
        } else {
            return Err(format!(
                "unexpected extra positional argument '{arg}' for subcommand '{subcmd}'"
            ));
        }
        idx += 1;
    }

    let permission = permission.ok_or_else(|| {
        format!("missing required <permission> argument for subcommand '{subcmd}'")
    })?;

    Ok((permission, platform))
}

fn parse_guide(args: &[String]) -> Result<Command, String> {
    let mut permission: Option<OsPermissionKind> = None;
    let mut app_name: Option<String> = None;
    let mut locale: Option<String> = None;
    let mut file_name: Option<String> = None;
    let mut media_category: Option<String> = None;
    let mut platform: Option<OsPlatform> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--json" {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            let (flag, inline_val) = split_flag(arg);
            match flag {
                "--app-name" => {
                    app_name = Some(take_flag_value("--app-name", inline_val, args, &mut idx)?);
                }
                "--locale" => {
                    locale = Some(take_flag_value("--locale", inline_val, args, &mut idx)?);
                }
                "--file-name" => {
                    file_name = Some(take_flag_value("--file-name", inline_val, args, &mut idx)?);
                }
                "--media-category" => {
                    media_category = Some(take_flag_value(
                        "--media-category",
                        inline_val,
                        args,
                        &mut idx,
                    )?);
                }
                "--platform" => {
                    let raw = take_flag_value("--platform", inline_val, args, &mut idx)?;
                    platform = Some(parse_platform(&raw)?);
                }
                _ => {
                    return Err(format!("unknown option '{arg}' for subcommand 'guide'"));
                }
            }
        } else if permission.is_none() {
            permission = Some(parse_permission(arg)?);
        } else {
            return Err(format!(
                "unexpected extra positional argument '{arg}' for subcommand 'guide'"
            ));
        }
        idx += 1;
    }

    let permission = permission
        .ok_or_else(|| "missing required <permission> argument for subcommand 'guide'".to_string())?;

    Ok(Command::Guide {
        permission,
        app_name: app_name.unwrap_or_default(),
        locale,
        file_name,
        media_category,
        platform,
    })
}

fn execute_command(cmd: Command) -> CliOutcome {
    match cmd {
        Command::Version => CliOutcome::ok(dispatch_abi_version()),
        Command::DetectPlatform { platform } => CliOutcome::ok(dispatch_detect_platform(platform)),
        Command::Probe {
            permission,
            platform,
        } => {
            let result = build_manager(platform).probe(permission);
            CliOutcome::ok(encode_ok(&result))
        }
        Command::Guide {
            permission,
            app_name,
            locale,
            file_name,
            media_category,
            platform,
        } => {
            let mut ctx = PermissionContext::new(app_name);
            if let Some(loc) = locale.filter(|s| !s.trim().is_empty()) {
                ctx = ctx.with_locale(loc);
            }
            if let Some(file) = file_name.filter(|s| !s.trim().is_empty()) {
                ctx = ctx.with_file_name(file);
            }
            if let Some(cat) = media_category.filter(|s| !s.trim().is_empty()) {
                ctx = ctx.with_media_category(cat);
            }
            let result = build_manager(platform).guide(permission, &ctx);
            CliOutcome::ok(encode_ok(&result))
        }
        Command::OpenSettings {
            permission,
            platform,
        } => match build_manager(platform).open_settings(permission) {
            Ok(result) => CliOutcome::ok(encode_ok(&result)),
            Err(err) => CliOutcome::runtime_error(encode_permission_error(&err)),
        },
        Command::Request {
            permission,
            platform,
        } => match build_manager(platform).request_permission(permission) {
            Ok(result) => CliOutcome::ok(encode_ok(&result)),
            Err(err) => CliOutcome::runtime_error(encode_permission_error(&err)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn cli_exit_codes_distinguish_ok_invalid_args_and_runtime_errors() {
        let ok = run_args(&s(&["version", "--json"]));
        assert_eq!(ok.exit_code, EXIT_OK);
        let ok_val: serde_json::Value = serde_json::from_str(&ok.stdout).unwrap();
        assert_eq!(ok_val["ok"], true);
        assert_eq!(ok_val["data"]["abiVersion"], "1");

        let bad_args = run_args(&s(&["probe", "not_a_permission", "--json"]));
        assert_eq!(bad_args.exit_code, EXIT_INVALID_ARGS);
        let bad_val: serde_json::Value = serde_json::from_str(&bad_args.stdout).unwrap();
        assert_eq!(bad_val["ok"], false);
        assert_eq!(bad_val["error"]["code"], ERR_INVALID_REQUEST);

        let missing_subcmd = run_args(&[]);
        assert_eq!(missing_subcmd.exit_code, EXIT_INVALID_ARGS);

        let injected_flag = run_args(&s(&[
            "open-settings",
            "full_disk_access",
            "--settings-uri",
            "https://evil.example.com",
        ]));
        assert_eq!(injected_flag.exit_code, EXIT_INVALID_ARGS);

        let runtime_err = run_args(&s(&[
            "open-settings",
            "microphone",
            "--platform",
            "linux",
            "--json",
        ]));
        assert_eq!(runtime_err.exit_code, EXIT_RUNTIME_ERROR);
        let err_val: serde_json::Value = serde_json::from_str(&runtime_err.stdout).unwrap();
        assert_eq!(err_val["ok"], false);
        assert_eq!(err_val["error"]["code"], "UNSUPPORTED_PLATFORM");
    }

    #[test]
    fn cli_supports_equals_flag_syntax_and_leading_json_flag() {
        let out = run_args(&s(&[
            "--json",
            "guide",
            "app_data_containers",
            "--app-name=SampleApp",
            "--locale=zh-CN",
            "--file-name=invoice.pdf",
            "--media-category=document",
            "--platform=mac_os",
        ]));
        assert_eq!(out.exit_code, EXIT_OK);
        let val: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(val["ok"], true);
        assert_eq!(val["data"]["platform"], "mac_os");
        assert!(val["data"]["summary"].as_str().unwrap().contains("SampleApp"));
        assert!(val["data"]["summary"].as_str().unwrap().contains("invoice.pdf"));
    }
}
