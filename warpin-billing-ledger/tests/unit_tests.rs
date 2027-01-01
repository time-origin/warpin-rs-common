use chrono::{TimeZone, Utc};
use uuid::Uuid;
use warpin_billing_ledger::{
    BillingRegion, BillingWallet, LedgerError, QuotaPeriodType, REDEMPTION_ALPHABET,
    WalletStatus, compute_quota_window, generate_redemption_code, mask_redemption_code,
    migration_sqls, normalize_redemption_code,
};
use warpin_metering::{CurrencyCode, MicroCredits};

#[test]
fn migrations_are_bundled_in_order() {
    let scripts = migration_sqls();
    assert_eq!(scripts.len(), 3);
    assert_eq!(scripts[0].version, "001");
    assert_eq!(scripts[1].version, "002");
    assert_eq!(scripts[2].version, "003");
    assert!(scripts[0].sql.contains("CREATE EXTENSION IF NOT EXISTS btree_gist"));
    assert!(scripts[0].sql.contains("billing_quota_usage_windows"));
    assert!(scripts[2].sql.contains("trg_billing_ledger_entries_immutable"));
    assert!(scripts[2].sql.contains("trg_billing_ledger_postings_same_tx"));
    assert!(scripts[2].sql.contains("trg_billing_ledger_postings_balanced"));
    assert!(scripts[2].sql.contains("trg_billing_price_rules_immutable"));
}

#[test]
fn money_fields_serialize_strictly_as_decimal_strings_above_js_safe_int() {
    let huge = MicroCredits::new(9_007_199_254_740_993_123_i64);
    let wallet = BillingWallet {
        wallet_id: Uuid::nil(),
        tenant_id: "tenant-precision".to_string(),
        billing_region: BillingRegion::Global,
        country_code: "US".to_string(),
        preferred_currency: CurrencyCode::usd(),
        default_timezone: "UTC".to_string(),
        status: WalletStatus::Active,
        available_micro_credits: huge,
        frozen_micro_credits: MicroCredits::new(123_456_789_012_345_678),
        debt_micro_credits: MicroCredits::ZERO,
        credit_limit_micro_credits: MicroCredits::ZERO,
        version: 1,
        created_at: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
        updated_at: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
    };

    let json = serde_json::to_value(&wallet).unwrap();
    assert_eq!(
        json["available_micro_credits"],
        serde_json::Value::String("9007199254740993123".to_string())
    );
    assert_eq!(
        json["frozen_micro_credits"],
        serde_json::Value::String("123456789012345678".to_string())
    );

    let decoded: BillingWallet = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.available_micro_credits, huge);
}

#[test]
fn redemption_code_generator_excludes_ambiguous_chars_and_roundtrips() {
    let forbidden = ['0', 'O', '1', 'I', 'L'];
    for _ in 0..500 {
        let code = generate_redemption_code("ANC").unwrap();
        assert_eq!(code.len(), 23); // ANC-XXXX-XXXX-XXXX-XXXX
        let parts: Vec<&str> = code.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0], "ANC");
        for segment in &parts[1..] {
            assert_eq!(segment.len(), 4);
            for ch in segment.chars() {
                assert!(!forbidden.contains(&ch), "forbidden char {ch} in {code}");
                assert!(REDEMPTION_ALPHABET.contains(&(ch as u8)));
            }
        }

        // Normalize lowercase with extra whitespace/missing dashes
        let messy = format!("  {}  ", code.to_lowercase().replace('-', " "));
        let normalized = normalize_redemption_code(&messy, "ANC").unwrap();
        assert_eq!(normalized, code);

        let masked = mask_redemption_code(&code);
        assert!(masked.starts_with(&format!("ANC-{}-****-****-", parts[1])));
        assert!(masked.ends_with(parts[4]));
    }

    // Reject ambiguous characters explicitly
    assert!(normalize_redemption_code("ANC-0000-2345-6789-ABCD", "ANC").is_err());
    assert!(normalize_redemption_code("ANC-OOOO-2345-6789-ABCD", "ANC").is_err());
    assert!(normalize_redemption_code("ANC-1111-2345-6789-ABCD", "ANC").is_err());
    assert!(normalize_redemption_code("ANC-IIII-2345-6789-ABCD", "ANC").is_err());
    assert!(normalize_redemption_code("ANC-LLLL-2345-6789-ABCD", "ANC").is_err());
}

#[test]
fn quota_window_computation_handles_timezones_and_month_boundaries() {
    // 2027-01-31 15:59:00 UTC == 2027-01-31 23:59:00 Asia/Shanghai (still January in Shanghai!)
    let jan31_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 15, 59, 0).unwrap();
    let m_win = compute_quota_window(QuotaPeriodType::Monthly, "Asia/Shanghai", jan31_shanghai).unwrap();
    assert_eq!(
        m_win.window_start_utc,
        Utc.with_ymd_and_hms(2026, 12, 31, 16, 0, 0).unwrap()
    );
    assert_eq!(
        m_win.window_end_utc,
        Some(Utc.with_ymd_and_hms(2027, 1, 31, 16, 0, 0).unwrap())
    );

    // 6 minutes later: 2027-01-31 16:05:00 UTC == 2027-02-01 00:05:00 Asia/Shanghai (February!)
    let feb01_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 16, 5, 0).unwrap();
    let feb_win = compute_quota_window(QuotaPeriodType::Monthly, "Asia/Shanghai", feb01_shanghai).unwrap();
    assert_eq!(
        feb_win.window_start_utc,
        Utc.with_ymd_and_hms(2027, 1, 31, 16, 0, 0).unwrap()
    );
    assert_eq!(
        feb_win.window_end_utc,
        Some(Utc.with_ymd_and_hms(2027, 2, 28, 16, 0, 0).unwrap())
    );

    // Total window has epoch start and no end
    let total_win = compute_quota_window(QuotaPeriodType::Total, "UTC", jan31_shanghai).unwrap();
    assert_eq!(total_win.window_start_utc, chrono::DateTime::<Utc>::UNIX_EPOCH);
    assert_eq!(total_win.window_end_utc, None);

    // DST transition day in America/New_York (2027-03-14 springs forward 02:00 -> 03:00)
    let dst_day = Utc.with_ymd_and_hms(2027, 3, 14, 12, 0, 0).unwrap();
    let d_win = compute_quota_window(QuotaPeriodType::Daily, "America/New_York", dst_day).unwrap();
    assert_eq!(
        d_win.window_start_utc,
        Utc.with_ymd_and_hms(2027, 3, 14, 5, 0, 0).unwrap()
    );
    assert_eq!(
        d_win.window_end_utc,
        Some(Utc.with_ymd_and_hms(2027, 3, 15, 4, 0, 0).unwrap()) // 23-hour DST day
    );
}

#[test]
fn error_http_status_and_code_mappings_match_spec() {
    let e402 = LedgerError::InsufficientTenantCredits {
        available: MicroCredits::ZERO,
        requested: MicroCredits::new(100),
    };
    assert_eq!(e402.http_status_code(), 402);
    assert_eq!(e402.error_code(), "INSUFFICIENT_TENANT_CREDITS");

    let e409 = LedgerError::IdempotencyConflict {
        idempotency_key: "k1".to_string(),
    };
    assert_eq!(e409.http_status_code(), 409);
    assert_eq!(e409.error_code(), "IDEMPOTENCY_CONFLICT");

    let e_self = LedgerError::SelfApprovalForbidden {
        request_id: Uuid::nil(),
        actor_id: "admin-a".to_string(),
    };
    assert_eq!(e_self.http_status_code(), 409);
    assert_eq!(e_self.error_code(), "SELF_APPROVAL_FORBIDDEN");
}
