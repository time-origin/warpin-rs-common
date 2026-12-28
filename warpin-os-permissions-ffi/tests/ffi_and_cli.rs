//! End-to-end integration tests for `warpin-os-permissions-ffi` C-ABI and CLI binary.

use std::ffi::{CStr, CString, c_char};
use std::process::Command;

use serde_json::Value;
use warpin_os_permissions::{
    ABI_VERSION, COMPONENT_NAME, CRATE_VERSION, ERR_INVALID_REQUEST, MAX_REQUEST_JSON_BYTES,
    warpin_perm_abi_version, warpin_perm_detect_platform, warpin_perm_guide,
    warpin_perm_open_settings, warpin_perm_probe, warpin_perm_request, warpin_perm_string_free,
};

fn take_c_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "C-ABI function must never return NULL");
    // SAFETY: Pointer was allocated by `warpin_os_permissions` as NUL-terminated UTF-8.
    let raw = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("C-ABI response must be valid UTF-8")
        .to_string();
    // SAFETY: Release pointer once with matching free function.
    unsafe { warpin_perm_string_free(ptr) };
    serde_json::from_str(&raw).unwrap_or_else(|err| panic!("invalid JSON '{raw}': {err}"))
}

fn call_c_with_str(f: unsafe extern "C" fn(*const c_char) -> *mut c_char, req: &str) -> Value {
    let cstr = CString::new(req).expect("test request should not contain interior NUL");
    // SAFETY: `cstr` is NUL-terminated UTF-8.
    let ptr = unsafe { f(cstr.as_ptr()) };
    take_c_json(ptr)
}

fn run_cli(args: &[&str]) -> (i32, Value, String) {
    let bin = env!("CARGO_BIN_EXE_warpin-os-permissions");
    let output = Command::new(bin)
        .args(args)
        .output()
        .expect("failed to execute warpin-os-permissions binary");
    let code = output.status.code().expect("process terminated by signal");
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains('\n'),
        "CLI stdout must emit a single-line JSON envelope, got: {stdout:?}"
    );
    let json: Value = serde_json::from_str(trimmed)
        .unwrap_or_else(|err| panic!("CLI stdout was not valid JSON ({err}): {stdout:?}"));
    (code, json, stderr)
}

#[test]
fn c_abi_version_and_detect_platform_match_frozen_envelope() {
    let version = take_c_json(warpin_perm_abi_version());
    assert_eq!(version["ok"], true);
    assert_eq!(version["data"]["abiVersion"], ABI_VERSION);
    assert_eq!(version["data"]["crateVersion"], CRATE_VERSION);
    assert_eq!(version["data"]["component"], COMPONENT_NAME);

    let detected = take_c_json(warpin_perm_detect_platform());
    assert_eq!(detected["ok"], true);
    assert!(detected["data"]["platform"].is_string());
    assert!(detected["data"]["supportedPermissions"].is_array());
    #[cfg(target_os = "macos")]
    {
        assert_eq!(detected["data"]["platform"], "mac_os");
        assert_eq!(
            detected["data"]["supportedPermissions"]
                .as_array()
                .unwrap()
                .len(),
            10
        );
    }

    // Freeing NULL repeatedly is always a safe no-op.
    // SAFETY: NULL is explicitly documented as a safe no-op.
    unsafe {
        warpin_perm_string_free(std::ptr::null_mut());
        warpin_perm_string_free(std::ptr::null_mut());
    }
}

#[test]
fn c_abi_rejects_null_invalid_utf8_oversized_malformed_and_injected_uri_inputs() {
    let fns: [(&str, unsafe extern "C" fn(*const c_char) -> *mut c_char); 4] = [
        ("probe", warpin_perm_probe),
        ("guide", warpin_perm_guide),
        ("open_settings", warpin_perm_open_settings),
        ("request", warpin_perm_request),
    ];

    let invalid_utf8: [u8; 5] = [0x80, 0xFF, 0xFE, 0xC3, 0x00];
    let oversized = format!(
        "{{\"permission\":\"camera\",\"pad\":\"{}\"}}",
        "x".repeat(MAX_REQUEST_JSON_BYTES)
    );
    assert!(oversized.len() > MAX_REQUEST_JSON_BYTES);
    let oversized_cstr = CString::new(oversized).unwrap();

    for (name, func) in fns {
        // 1. NULL pointer
        // SAFETY: NULL is explicitly handled and rejected cleanly.
        let null_res = take_c_json(unsafe { func(std::ptr::null()) });
        assert_eq!(null_res["ok"], false, "{name} null");
        assert_eq!(null_res["error"]["code"], ERR_INVALID_REQUEST, "{name} null");

        // 2. Invalid UTF-8
        // SAFETY: NUL-terminated buffer.
        let utf8_res = take_c_json(unsafe { func(invalid_utf8.as_ptr().cast::<c_char>()) });
        assert_eq!(utf8_res["ok"], false, "{name} invalid utf8");
        assert_eq!(
            utf8_res["error"]["code"], ERR_INVALID_REQUEST,
            "{name} invalid utf8"
        );

        // 3. Oversized (> 64 KiB)
        // SAFETY: Valid NUL-terminated buffer exceeding cap.
        let over_res = take_c_json(unsafe { func(oversized_cstr.as_ptr()) });
        assert_eq!(over_res["ok"], false, "{name} oversized");
        assert_eq!(
            over_res["error"]["code"], ERR_INVALID_REQUEST,
            "{name} oversized"
        );

        // 4. Malformed JSON
        let bad_json = call_c_with_str(func, "{not-valid-json");
        assert_eq!(bad_json["ok"], false, "{name} malformed");
        assert_eq!(
            bad_json["error"]["code"], ERR_INVALID_REQUEST,
            "{name} malformed"
        );

        // 5. Missing required permission field
        let missing = call_c_with_str(func, "{}");
        assert_eq!(missing["ok"], false, "{name} missing permission");
        assert_eq!(
            missing["error"]["code"], ERR_INVALID_REQUEST,
            "{name} missing permission"
        );

        // 6. Unknown permission enum value
        let bad_perm = call_c_with_str(func, r#"{"permission":"root_shell"}"#);
        assert_eq!(bad_perm["ok"], false, "{name} unknown permission");
        assert_eq!(
            bad_perm["error"]["code"], ERR_INVALID_REQUEST,
            "{name} unknown permission"
        );

        // 7. Arbitrary settingsUri injection MUST be rejected
        let injected = call_c_with_str(
            func,
            r#"{"permission":"full_disk_access","settingsUri":"file:///etc/passwd"}"#,
        );
        assert_eq!(injected["ok"], false, "{name} settingsUri injection");
        assert_eq!(
            injected["error"]["code"], ERR_INVALID_REQUEST,
            "{name} settingsUri injection"
        );
    }
}

#[test]
fn c_abi_probe_guide_open_settings_and_request_work_across_all_four_os_overrides() {
    // 1. macOS override: probe & guide (silent, no GUI popups)
    let mac_probe = call_c_with_str(
        warpin_perm_probe,
        r#"{"permission":"camera","platformOverride":"mac_os"}"#,
    );
    assert_eq!(mac_probe["ok"], true);
    assert_eq!(mac_probe["data"]["platform"], "mac_os");
    assert_eq!(mac_probe["data"]["permission"], "camera");
    assert_eq!(mac_probe["data"]["status"], "not_determined");

    let mac_req_unsupported = call_c_with_str(
        warpin_perm_request,
        r#"{"permission":"camera","platformOverride":"mac_os"}"#,
    );
    assert_eq!(mac_req_unsupported["ok"], false);
    #[cfg(target_os = "macos")]
    assert_eq!(
        mac_req_unsupported["error"]["code"],
        "UNSUPPORTED_PERMISSION"
    );

    // 2. Windows override: probe, guide, open_settings, request
    let win_probe = call_c_with_str(
        warpin_perm_probe,
        r#"{"permission":"app_data_containers","platformOverride":"windows"}"#,
    );
    assert_eq!(win_probe["ok"], true);
    assert_eq!(win_probe["data"]["platform"], "windows");
    assert_eq!(win_probe["data"]["status"], "not_applicable");

    let win_guide = call_c_with_str(
        warpin_perm_guide,
        r#"{"permission":"microphone","appName":"DemoApp","locale":"zh-CN","platformOverride":"windows"}"#,
    );
    assert_eq!(win_guide["ok"], true);
    assert_eq!(win_guide["data"]["platform"], "windows");
    assert_eq!(
        win_guide["data"]["settingsUri"],
        "ms-settings:privacy-microphone"
    );
    assert_eq!(win_guide["data"]["canOpenSettings"], true);

    let win_open_na = call_c_with_str(
        warpin_perm_open_settings,
        r#"{"permission":"app_data_containers","platformOverride":"windows"}"#,
    );
    assert_eq!(win_open_na["ok"], false);
    assert_eq!(win_open_na["error"]["code"], "UNSUPPORTED_PERMISSION");

    #[cfg(not(target_os = "windows"))]
    {
        let win_open_cross = call_c_with_str(
            warpin_perm_open_settings,
            r#"{"permission":"microphone","platformOverride":"windows"}"#,
        );
        assert_eq!(win_open_cross["ok"], false);
        assert_eq!(win_open_cross["error"]["code"], "UNSUPPORTED_PLATFORM");

        let win_req_cross = call_c_with_str(
            warpin_perm_request,
            r#"{"permission":"microphone","platformOverride":"windows"}"#,
        );
        assert_eq!(win_req_cross["ok"], false);
        assert_eq!(win_req_cross["error"]["code"], "UNSUPPORTED_PLATFORM");
    }

    // 3. HarmonyOS override: probe, guide with OHOS descriptors, open_settings, request
    let ohos_probe = call_c_with_str(
        warpin_perm_probe,
        r#"{"permission":"camera","platformOverride":"harmony_os"}"#,
    );
    assert_eq!(ohos_probe["ok"], true);
    assert_eq!(ohos_probe["data"]["platform"], "harmony_os");
    assert_eq!(ohos_probe["data"]["status"], "not_determined");

    let ohos_guide = call_c_with_str(
        warpin_perm_guide,
        r#"{"permission":"files_and_folders","appName":"DemoApp","locale":"zh-CN","mediaCategory":"image","platformOverride":"harmony_os"}"#,
    );
    assert_eq!(ohos_guide["ok"], true);
    assert_eq!(ohos_guide["data"]["platform"], "harmony_os");
    assert!(
        ohos_guide["data"]["summary"]
            .as_str()
            .unwrap()
            .contains("ohos.permission.READ_IMAGEVIDEO")
    );

    let ohos_open = call_c_with_str(
        warpin_perm_open_settings,
        r#"{"permission":"camera","platformOverride":"harmony_os"}"#,
    );
    assert_eq!(ohos_open["ok"], false);
    assert_eq!(ohos_open["error"]["code"], "UNSUPPORTED_PLATFORM");

    let ohos_req = call_c_with_str(
        warpin_perm_request,
        r#"{"permission":"camera","platformOverride":"harmony_os"}"#,
    );
    assert_eq!(ohos_req["ok"], false);
    assert_eq!(ohos_req["error"]["code"], "UNSUPPORTED_PLATFORM");

    // 4. Linux override: probe, guide, open_settings, request
    let linux_probe = call_c_with_str(
        warpin_perm_probe,
        r#"{"permission":"microphone","platformOverride":"linux"}"#,
    );
    assert_eq!(linux_probe["ok"], true);
    assert_eq!(linux_probe["data"]["platform"], "linux");
    assert_eq!(linux_probe["data"]["status"], "not_applicable");

    let linux_guide = call_c_with_str(
        warpin_perm_guide,
        r#"{"permission":"microphone","appName":"DemoApp","locale":"en","platformOverride":"linux"}"#,
    );
    assert_eq!(linux_guide["ok"], true);
    assert_eq!(linux_guide["data"]["platform"], "linux");
    assert_eq!(linux_guide["data"]["actionKind"], "unsupported");

    let linux_open = call_c_with_str(
        warpin_perm_open_settings,
        r#"{"permission":"microphone","platformOverride":"linux"}"#,
    );
    assert_eq!(linux_open["ok"], false);
    assert_eq!(linux_open["error"]["code"], "UNSUPPORTED_PLATFORM");

    let linux_req = call_c_with_str(
        warpin_perm_request,
        r#"{"permission":"microphone","platformOverride":"linux"}"#,
    );
    assert_eq!(linux_req["ok"], false);
    assert_eq!(linux_req["error"]["code"], "UNSUPPORTED_PLATFORM");
}

#[test]
fn c_abi_and_cli_guides_differentiate_pdf_vs_jpg_media_category_tips() {
    for locale in ["zh-CN", "en"] {
        // PDF document MUST NOT tell user to copy/paste with Cmd+V.
        let pdf_c = call_c_with_str(
            warpin_perm_guide,
            &format!(
                r#"{{"permission":"app_data_containers","appName":"SampleApp","locale":"{locale}","fileName":"quarterly.pdf","mediaCategory":"document","platformOverride":"mac_os"}}"#
            ),
        );
        assert_eq!(pdf_c["ok"], true);
        let pdf_tips: Vec<&str> = pdf_c["data"]["fallbackTips"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let pdf_joined = pdf_tips.join(" ");
        assert!(
            !pdf_joined.contains("Cmd+V") && !pdf_joined.contains("粘贴"),
            "PDF guide ({locale}) must never suggest Cmd+V paste: {pdf_joined}"
        );
        assert!(
            pdf_c["data"]["summary"]
                .as_str()
                .unwrap()
                .contains("quarterly.pdf")
        );

        // JPG image MUST include copy/paste with Cmd+V tip.
        let jpg_c = call_c_with_str(
            warpin_perm_guide,
            &format!(
                r#"{{"permission":"app_data_containers","appName":"SampleApp","locale":"{locale}","fileName":"photo.jpg","mediaCategory":"image","platformOverride":"mac_os"}}"#
            ),
        );
        assert_eq!(jpg_c["ok"], true);
        let jpg_tips: Vec<&str> = jpg_c["data"]["fallbackTips"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let jpg_joined = jpg_tips.join(" ");
        assert!(
            jpg_joined.contains("Cmd+V"),
            "JPG guide ({locale}) must include Cmd+V tip: {jpg_joined}"
        );
        if locale == "zh-CN" {
            assert!(jpg_joined.contains("粘贴"));
        }

        // Verify CLI produces the exact same JSON payload for both PDF and JPG!
        let (pdf_code, pdf_cli, pdf_err) = run_cli(&[
            "guide",
            "app_data_containers",
            "--app-name",
            "SampleApp",
            "--locale",
            locale,
            "--file-name",
            "quarterly.pdf",
            "--media-category",
            "document",
            "--platform",
            "mac_os",
            "--json",
        ]);
        assert_eq!(pdf_code, 0);
        assert!(pdf_err.is_empty());
        assert_eq!(pdf_cli, pdf_c);

        let (jpg_code, jpg_cli, jpg_err) = run_cli(&[
            "guide",
            "app_data_containers",
            "--app-name",
            "SampleApp",
            "--locale",
            locale,
            "--file-name",
            "photo.jpg",
            "--media-category",
            "image",
            "--platform",
            "mac_os",
            "--json",
        ]);
        assert_eq!(jpg_code, 0);
        assert!(jpg_err.is_empty());
        assert_eq!(jpg_cli, jpg_c);
    }

    // Also verify extension-inferred mediaCategory (omitting explicit mediaCategory).
    let inferred_pdf = call_c_with_str(
        warpin_perm_guide,
        r#"{"permission":"app_data_containers","appName":"SampleApp","locale":"zh-CN","fileName":"manual.pdf","platformOverride":"mac_os"}"#,
    );
    let inferred_pdf_tips = inferred_pdf["data"]["fallbackTips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!inferred_pdf_tips.contains("Cmd+V") && !inferred_pdf_tips.contains("粘贴"));

    let inferred_jpg = call_c_with_str(
        warpin_perm_guide,
        r#"{"permission":"app_data_containers","appName":"SampleApp","locale":"zh-CN","fileName":"photo.jpg","platformOverride":"mac_os"}"#,
    );
    let inferred_jpg_tips = inferred_jpg["data"]["fallbackTips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(inferred_jpg_tips.contains("Cmd+V") && inferred_jpg_tips.contains("粘贴"));
}

#[test]
fn cli_all_six_subcommands_exit_codes_and_json_envelope_parity() {
    // 1. version (with and without --json)
    let (code, ver_json, stderr) = run_cli(&["version", "--json"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(ver_json, take_c_json(warpin_perm_abi_version()));

    let (code_plain, ver_plain, _) = run_cli(&["version"]);
    assert_eq!(code_plain, 0);
    assert_eq!(ver_plain, ver_json);

    // 2. detect-platform (host + all 4 OS overrides)
    let (code, host_detect, stderr) = run_cli(&["detect-platform", "--json"]);
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(host_detect, take_c_json(warpin_perm_detect_platform()));

    for (os, expected_count) in [
        ("mac_os", 10usize),
        ("windows", 4usize),
        ("harmony_os", 4usize),
        ("linux", 0usize),
    ] {
        let (code, val, err) = run_cli(&["detect-platform", "--platform", os, "--json"]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(val["ok"], true);
        assert_eq!(val["data"]["platform"], os);
        assert_eq!(
            val["data"]["supportedPermissions"]
                .as_array()
                .unwrap()
                .len(),
            expected_count
        );
    }

    // 3. probe across platforms
    let (code, probe_val, err) = run_cli(&["probe", "camera", "--platform", "windows", "--json"]);
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert_eq!(probe_val["ok"], true);
    assert_eq!(probe_val["data"]["platform"], "windows");
    assert_eq!(probe_val["data"]["permission"], "camera");
    assert_eq!(probe_val["data"]["status"], "not_determined");

    // 4. guide with all flags
    let (code, guide_val, err) = run_cli(&[
        "guide",
        "files_and_folders",
        "--app-name",
        "ExampleTool",
        "--locale",
        "zh-CN",
        "--file-name",
        "notes.pdf",
        "--media-category",
        "document",
        "--platform",
        "harmony_os",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert_eq!(guide_val["ok"], true);
    assert_eq!(guide_val["data"]["platform"], "harmony_os");
    assert!(
        guide_val["data"]["summary"]
            .as_str()
            .unwrap()
            .contains("ohos.permission.READ_WRITE_DOCUMENTS_DIRECTORY")
    );

    // 5. open-settings runtime errors -> exit code 1
    let (code, open_err, stderr) =
        run_cli(&["open-settings", "microphone", "--platform", "linux", "--json"]);
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    assert_eq!(open_err["ok"], false);
    assert_eq!(open_err["error"]["code"], "UNSUPPORTED_PLATFORM");

    let (code, open_na, _) = run_cli(&[
        "open-settings",
        "app_data_containers",
        "--platform",
        "windows",
        "--json",
    ]);
    assert_eq!(code, 1);
    assert_eq!(open_na["ok"], false);
    assert_eq!(open_na["error"]["code"], "UNSUPPORTED_PERMISSION");

    // 6. request runtime errors -> exit code 1
    let (code, req_err, stderr) =
        run_cli(&["request", "camera", "--platform", "harmony_os", "--json"]);
    assert_eq!(code, 1);
    assert!(stderr.is_empty());
    assert_eq!(req_err["ok"], false);
    assert_eq!(req_err["error"]["code"], "UNSUPPORTED_PLATFORM");

    // 7. Invalid CLI arguments -> exit code 2 + INVALID_REQUEST
    let invalid_cases: &[&[&str]] = &[
        &[],
        &["unknown-cmd"],
        &["version", "extra"],
        &["detect-platform", "--platform", "invalid_os"],
        &["detect-platform", "--platform"],
        &["probe"],
        &["probe", "bogus_perm"],
        &["probe", "camera", "extra"],
        &["guide"],
        &["guide", "camera", "--app-name"],
        &["guide", "camera", "--unknown-flag", "x"],
        &[
            "open-settings",
            "full_disk_access",
            "--settings-uri",
            "https://evil.example.com",
        ],
        &["request", "camera", "--platform", "beos"],
    ];

    for args in invalid_cases {
        let (code, val, stderr) = run_cli(args);
        assert_eq!(code, 2, "expected exit code 2 for args {args:?}");
        assert!(stderr.is_empty(), "expected empty stderr for args {args:?}");
        assert_eq!(val["ok"], false, "expected ok=false for args {args:?}");
        assert_eq!(
            val["error"]["code"], ERR_INVALID_REQUEST,
            "expected INVALID_REQUEST for args {args:?}"
        );
    }
}
