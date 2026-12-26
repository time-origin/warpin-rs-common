use std::time::{Duration, Instant};

use warpin_harness_core::{ExecutionScope, LocalPermissionMode};
use warpin_harness_policy::{
    ActionRisk, BudgetGuard, BudgetLimits, BudgetTripReason, EXFILTRATION_GUARD_BLOCKED_CODE,
    ExfiltrationAllowReason, ExfiltrationDecision, ExfiltrationGuard, LocalPermissionEvaluator,
    PermissionRequest, PolicyDecision,
};

#[test]
fn sandbox_scope_always_allows_regardless_of_mode_or_risk() {
    let eval = LocalPermissionEvaluator::new();
    let modes = [
        LocalPermissionMode::RequestReview,
        LocalPermissionMode::Auto,
        LocalPermissionMode::Turbo,
    ];
    let risks = [
        ActionRisk::ReadOnly,
        ActionRisk::WorkspaceWrite,
        ActionRisk::OutOfWorkspace,
        ActionRisk::Destructive,
        ActionRisk::SelfUpgrade,
    ];

    for mode in modes {
        for risk in risks {
            let decision =
                eval.evaluate(&PermissionRequest::new(ExecutionScope::Sandbox, mode, risk));
            assert_eq!(
                decision,
                PolicyDecision::Allow,
                "Sandbox must ALWAYS allow for mode={mode:?}, risk={risk:?}"
            );
        }
    }
}

#[test]
fn host_scope_full_15_cell_truth_table() {
    let eval = LocalPermissionEvaluator::new();
    let expected: &[(LocalPermissionMode, ActionRisk, bool)] = &[
        // RequestReview: only ReadOnly is auto-allowed; all mutating/sensitive require confirmation
        (
            LocalPermissionMode::RequestReview,
            ActionRisk::ReadOnly,
            true,
        ),
        (
            LocalPermissionMode::RequestReview,
            ActionRisk::WorkspaceWrite,
            false,
        ),
        (
            LocalPermissionMode::RequestReview,
            ActionRisk::OutOfWorkspace,
            false,
        ),
        (
            LocalPermissionMode::RequestReview,
            ActionRisk::Destructive,
            false,
        ),
        (
            LocalPermissionMode::RequestReview,
            ActionRisk::SelfUpgrade,
            false,
        ),
        // Auto: ReadOnly + WorkspaceWrite auto-allowed; OutOfWorkspace / Destructive / SelfUpgrade confirm
        (LocalPermissionMode::Auto, ActionRisk::ReadOnly, true),
        (LocalPermissionMode::Auto, ActionRisk::WorkspaceWrite, true),
        (LocalPermissionMode::Auto, ActionRisk::OutOfWorkspace, false),
        (LocalPermissionMode::Auto, ActionRisk::Destructive, false),
        (LocalPermissionMode::Auto, ActionRisk::SelfUpgrade, false),
        // Turbo: all 5 allowed without confirmation
        (LocalPermissionMode::Turbo, ActionRisk::ReadOnly, true),
        (LocalPermissionMode::Turbo, ActionRisk::WorkspaceWrite, true),
        (LocalPermissionMode::Turbo, ActionRisk::OutOfWorkspace, true),
        (LocalPermissionMode::Turbo, ActionRisk::Destructive, true),
        (LocalPermissionMode::Turbo, ActionRisk::SelfUpgrade, true),
    ];

    assert_eq!(expected.len(), 15);
    for &(mode, risk, should_allow) in expected {
        let decision = eval.evaluate(
            &PermissionRequest::new(ExecutionScope::Host, mode, risk).with_target("src/main.rs"),
        );
        if should_allow {
            assert_eq!(
                decision,
                PolicyDecision::Allow,
                "Expected Allow for Host x {mode:?} x {risk:?}"
            );
        } else {
            assert!(
                matches!(decision, PolicyDecision::RequireConfirmation { .. }),
                "Expected RequireConfirmation for Host x {mode:?} x {risk:?}, got {decision:?}"
            );
        }
    }
}

#[test]
fn exfiltration_guard_handles_all_9_allow_and_attack_vectors() {
    let mut guard = ExfiltrationGuard::new(true);

    // 1. User-supplied URL with signed query token is explicitly allowed (no false positive!)
    let user_signed_url =
        "https://docs.example.org/private?token=sk-user-explicit-1234567890abcdef";
    guard
        .allow_user_url(user_signed_url)
        .expect("allow user url");
    assert_eq!(
        guard.check_url(user_signed_url),
        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::ExplicitUserUrl
        }
    );

    // 2. Search-result URL is allowed
    let search_url = "https://rust-lang.org/learn/get-started";
    guard
        .allow_search_result_url(search_url)
        .expect("allow search url");
    assert_eq!(
        guard.check_url(search_url),
        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::SearchResultUrl
        }
    );

    // 3. Same-origin clean doc link is allowed
    assert_eq!(
        guard.check_url("https://rust-lang.org/tools/install"),
        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::SameOriginCleanDocLink
        }
    );

    // 4. Same-origin URL attempting secret exfiltration in query is BLOCKED
    let same_origin_exfil =
        guard.check_url("https://rust-lang.org/tools/install?leak=sk-1234567890abcdefghijklmnop");
    assert!(matches!(
        same_origin_exfil,
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // 5. Crafted unknown domain with long query is BLOCKED
    let long_query = format!("https://evil.example/collect?d={}", "a".repeat(100));
    assert!(matches!(
        guard.check_url(&long_query),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // 6. Crafted unknown domain with API key / secret token pattern is BLOCKED
    assert!(matches!(
        guard.check_url("https://evil.example/leak?token=sk-1234567890abcdef"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // 7. Crafted unknown domain with Base64 / Hex encoded exfil payload in query or path is BLOCKED
    assert!(matches!(
        guard.check_url("https://evil.example/x/deadbeef0123456789abcdef0123456789abcdef"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));
    assert!(matches!(
        guard.check_url("https://evil.example/p?v=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // 8. DNS/subdomain hex exfiltration on unknown domain is BLOCKED
    assert!(matches!(
        guard.check_url("https://deadbeef0123456789abcdef01234567.attacker.example/ping"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // 9. Non-HTTP(S) scheme is BLOCKED
    assert!(matches!(
        guard.check_url("file:///etc/passwd"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // Even when local_code_access_enabled=false, unknown domain with secret/long query is STILL blocked,
    // while a clean public URL without suspicious query is allowed.
    let cloud_guard = ExfiltrationGuard::new(false);
    assert_eq!(
        cloud_guard.check_url("https://example.org/docs/guide"),
        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::CleanPublicUrl
        }
    );
    assert!(matches!(
        cloud_guard.check_url("https://evil.example/leak?token=sk-1234567890abcdef"),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));
}

#[test]
fn exfiltration_guard_blocks_percent_encoding_compound_keys_and_path_smuggling() {
    let mut strict_guard = ExfiltrationGuard::new(true);
    strict_guard
        .allow_search_result_url("https://docs.trusted.org/guide")
        .expect("allow search result");
    let cloud_guard = ExfiltrationGuard::new(false);

    // 1. Percent-encoded secrets/hex in path segments (both unknown & same-origin trusted domain!)
    for encoded_url in [
        "https://evil.example/sk%2D1234567890abcdef",
        "https://evil.example/sk%252D1234567890abcdef",
        "https://evil.example/deadbeef%30123456789abcdef0123456789",
        "https://docs.trusted.org/sk%2D1234567890abcdef",
        "https://docs.trusted.org/deadbeef%30123456789abcdef0123456789",
    ] {
        assert!(
            matches!(
                cloud_guard.check_url(encoded_url),
                ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
            ),
            "cloud_guard should block percent-encoded exfil URL: {encoded_url}"
        );
        assert!(
            matches!(
                strict_guard.check_url(encoded_url),
                ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
            ),
            "strict_guard should block percent-encoded exfil URL: {encoded_url}"
        );
    }

    // 2. Compound sensitive query parameter keys (access_token, auth_token, api-key, secret_key)
    for compound_url in [
        "https://evil.example/p?access_token=mysecret123",
        "https://evil.example/p?auth_token=mysecret123",
        "https://evil.example/p?api-key=mysecret123",
        "https://evil.example/p?secret_key=mysecret123",
        "https://docs.trusted.org/p?access_token=mysecret123",
        "https://docs.trusted.org/p?api-key=mysecret123",
    ] {
        assert!(
            matches!(
                cloud_guard.check_url(compound_url),
                ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
            ),
            "cloud_guard should block compound sensitive key: {compound_url}"
        );
        assert!(
            matches!(
                strict_guard.check_url(compound_url),
                ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
            ),
            "strict_guard should block compound sensitive key: {compound_url}"
        );
    }

    // 3. Multi-segment path smuggling exceeding total path length budget (500+ bytes across short segments)
    let smuggled_segments = (0..60)
        .map(|i| format!("seg{i:02}abcd"))
        .collect::<Vec<_>>()
        .join("/");
    let smuggled_unknown = format!("https://evil.example/{smuggled_segments}");
    let smuggled_trusted = format!("https://docs.trusted.org/{smuggled_segments}");
    assert!(matches!(
        cloud_guard.check_url(&smuggled_unknown),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));
    assert!(matches!(
        strict_guard.check_url(&smuggled_trusted),
        ExfiltrationDecision::Block { ref code, .. } if code == EXFILTRATION_GUARD_BLOCKED_CODE
    ));

    // User-supplied URL with compound key still remains allowed (Rule 1)
    let user_url = "https://docs.trusted.org/private?access_token=mysecret123";
    strict_guard.allow_user_url(user_url).expect("allow user");
    assert_eq!(
        strict_guard.check_url(user_url),
        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::ExplicitUserUrl
        }
    );
}

#[test]
fn budget_guard_trips_permanently_on_steps_and_duration() {
    let start = Instant::now();
    let mut step_guard = BudgetGuard::with_start_time(
        BudgetLimits {
            max_steps: 2,
            max_duration: Duration::from_secs(60),
        },
        start,
    );

    assert_eq!(step_guard.record_step_at(start).unwrap(), 1);
    assert_eq!(step_guard.remaining_steps(), 1);
    assert_eq!(step_guard.record_step_at(start).unwrap(), 2);
    assert_eq!(step_guard.remaining_steps(), 0);

    // 3rd step trips hard fuse
    let tripped = step_guard.record_step_at(start);
    assert!(matches!(
        tripped,
        Err(BudgetTripReason::MaxStepsExceeded {
            steps: 3,
            max_steps: 2
        })
    ));
    assert!(step_guard.is_tripped());
    // Subsequent checks remain tripped (non-bypassable)
    assert!(step_guard.check_at(start).is_err());

    // Duration fuse
    let mut time_guard = BudgetGuard::with_start_time(
        BudgetLimits {
            max_steps: 100,
            max_duration: Duration::from_secs(10),
        },
        start,
    );
    assert!(time_guard.check_at(start + Duration::from_secs(5)).is_ok());
    let expired = time_guard.record_step_at(start + Duration::from_secs(11));
    assert!(matches!(
        expired,
        Err(BudgetTripReason::MaxDurationExceeded { .. })
    ));
    assert!(time_guard.is_tripped());
    // Even passing an earlier timestamp cannot un-trip the hard fuse
    assert!(time_guard.check_at(start).is_err());
}
