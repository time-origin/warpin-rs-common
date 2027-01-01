use std::collections::BTreeMap;

use chrono::{Duration, Utc};
use futures::future::join_all;
use warpin_billing_ledger::redemption::{
    CreateRedemptionBatchRequest, RedeemCodeRequest, create_batch_and_codes, redeem_code,
    revoke_batch,
};
use warpin_billing_ledger::wallet::get_wallet;
use warpin_billing_ledger::{
    BillingRegion, BucketType, HmacKeyRing, LedgerError, run_retryable_tx,
};

use super::common::{assert_reconciled, mc, setup_tenant_with_credits, test_pool};

/// T18: 100 concurrent redemptions by the SAME tenant across 10 distinct valid codes from a batch
/// with `max_per_tenant = 1`:
/// - EXACTLY 1 redemption succeeds
/// - Remaining 99 return `BatchTenantLimitReached` (409) or `CodeAlreadyRedeemed` (409)
/// - Wallet increases by EXACTLY 1x face value (500 Credits)
/// - `billing_redemption_tenant_counts.redeemed_count == 1`
#[tokio::test]
async fn t18_100_concurrent_redemptions_across_10_codes_respect_max_per_tenant() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t18-redeem", 0, now).await;
    let key_ring = HmacKeyRing::single(1, b"super-secret-redemption-hmac-key-v1".to_vec()).unwrap();

    let mut tx = pool.begin().await.unwrap();
    let created = create_batch_and_codes(
        &mut tx,
        &key_ring,
        CreateRedemptionBatchRequest {
            name: "T18 Promo".to_string(),
            code_prefix: "ANC".to_string(),
            bucket_type: BucketType::ExpiringBonus,
            credit_amount_micro_credits: mc(500),
            credit_valid_days: Some(30),
            total_codes: 10,
            max_per_tenant: 1,
            allowed_regions: vec![BillingRegion::Cn, BillingRegion::Global],
            expires_at: Some(now + Duration::days(7)),
            created_by: "admin".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let batch_id = created.batch.batch_id;
    let codes: Vec<String> = created
        .plaintext_codes
        .into_iter()
        .map(|c| c.plaintext_code)
        .collect();
    assert_eq!(codes.len(), 10);

    let tasks = (0..100).map(|i| {
        let pool = pool.clone();
        let key_ring = key_ring.clone();
        let tenant_id = wallet.tenant_id.clone();
        let code = codes[i % 10].clone();
        async move {
            let idem = format!("t18-attempt-{i}");
            run_retryable_tx(&pool, move |tx| {
                let key_ring = key_ring.clone();
                let tenant_id = tenant_id.clone();
                let code = code.clone();
                let idem = idem.clone();
                Box::pin(async move {
                    redeem_code(
                        tx,
                        &key_ring,
                        RedeemCodeRequest {
                            tenant_id,
                            user_id: Some("owner".to_string()),
                            idempotency_key: idem,
                            raw_code: code,
                            code_prefix: "ANC".to_string(),
                            now,
                        },
                    )
                    .await
                })
            })
            .await
        }
    });

    let results = join_all(tasks).await;
    let mut succeeded = 0usize;
    let mut limit_or_used = 0usize;
    for res in results {
        match res {
            Ok(out) => {
                assert!(!out.idempotent_replay);
                assert_eq!(out.credited_micro_credits, mc(500));
                succeeded += 1;
            }
            Err(
                err @ (LedgerError::BatchTenantLimitReached { .. }
                | LedgerError::CodeAlreadyRedeemed),
            ) => {
                assert_eq!(err.http_status_code(), 409);
                limit_or_used += 1;
            }
            Err(other) => panic!("unexpected error in T18: {other:?}"),
        }
    }

    assert_eq!(succeeded, 1, "EXACTLY 1 redemption must succeed");
    assert_eq!(limit_or_used, 99, "remaining 99 must return 409 limit/used");

    let mut tx = pool.begin().await.unwrap();
    let final_wallet = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(final_wallet.available_micro_credits, mc(500));

    let count: i32 = sqlx::query_scalar(
        "SELECT redeemed_count FROM billing_redemption_tenant_counts WHERE batch_id = $1 AND tenant_id = $2",
    )
    .bind(batch_id)
    .bind(&wallet.tenant_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(count, 1);
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}

/// T19: Redemption idempotency & digest conflict + key rotation + batch revocation:
/// 1. Retry same `idempotency_key` + same code -> returns idempotent success without double credit.
/// 2. Retry same `idempotency_key` + DIFFERENT code -> returns `409 IDEMPOTENCY_CONFLICT`.
/// 3. Key rotation (`key_version` 1 -> 2) still redeems codes created under v1.
/// 4. Revoked batch rejects remaining active codes.
#[tokio::test]
async fn t19_redemption_idempotency_conflict_key_rotation_and_revocation() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet_a = setup_tenant_with_credits(&pool, "t19-a", 0, now).await;
    let wallet_b = setup_tenant_with_credits(&pool, "t19-b", 0, now).await;

    let ring_v1 = HmacKeyRing::single(1, b"redemption-hmac-secret-version-1!".to_vec()).unwrap();

    let mut tx = pool.begin().await.unwrap();
    let batch = create_batch_and_codes(
        &mut tx,
        &ring_v1,
        CreateRedemptionBatchRequest {
            name: "T19 Batch".to_string(),
            code_prefix: "ANC".to_string(),
            bucket_type: BucketType::PermanentBonus,
            credit_amount_micro_credits: mc(300),
            credit_valid_days: None,
            total_codes: 3,
            max_per_tenant: 2,
            allowed_regions: vec![BillingRegion::Cn],
            expires_at: None,
            created_by: "admin".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let code1 = &batch.plaintext_codes[0].plaintext_code;
    let code2 = &batch.plaintext_codes[1].plaintext_code;
    let code3 = &batch.plaintext_codes[2].plaintext_code;

    // First redemption succeeds
    let mut tx = pool.begin().await.unwrap();
    let first = redeem_code(
        &mut tx,
        &ring_v1,
        RedeemCodeRequest {
            tenant_id: wallet_a.tenant_id.clone(),
            user_id: Some("owner-a".to_string()),
            idempotency_key: "redeem-idem-1".to_string(),
            raw_code: code1.clone(),
            code_prefix: "ANC".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    assert!(!first.idempotent_replay);
    assert_eq!(first.wallet.available_micro_credits, mc(300));

    // Retry with SAME idempotency_key + SAME code -> idempotent replay (NOT CodeAlreadyRedeemed!)
    let replay = redeem_code(
        &mut tx,
        &ring_v1,
        RedeemCodeRequest {
            tenant_id: wallet_a.tenant_id.clone(),
            user_id: Some("owner-a".to_string()),
            idempotency_key: "redeem-idem-1".to_string(),
            raw_code: code1.to_lowercase(), // normalization matches!
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(2),
        },
    )
    .await
    .unwrap();
    assert!(replay.idempotent_replay);
    assert_eq!(replay.ledger_entry_id, first.ledger_entry_id);
    assert_eq!(replay.wallet.available_micro_credits, mc(300));

    // Retry with SAME idempotency_key + DIFFERENT code -> 409 IDEMPOTENCY_CONFLICT!
    let conflict = redeem_code(
        &mut tx,
        &ring_v1,
        RedeemCodeRequest {
            tenant_id: wallet_a.tenant_id.clone(),
            user_id: Some("owner-a".to_string()),
            idempotency_key: "redeem-idem-1".to_string(),
            raw_code: code2.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(3),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(conflict, LedgerError::IdempotencyConflict { .. }));
    assert_eq!(conflict.http_status_code(), 409);
    tx.commit().await.unwrap();

    // Rotate active key to version 2 while keeping v1 in ring -> code2 still redeems cleanly!
    let mut keys = BTreeMap::new();
    keys.insert(1, b"redemption-hmac-secret-version-1!".to_vec());
    keys.insert(2, b"redemption-hmac-secret-version-2!".to_vec());
    let ring_v2 = HmacKeyRing {
        active_key_version: 2,
        keys,
    };

    let mut tx = pool.begin().await.unwrap();
    let rotated = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet_b.tenant_id.clone(),
            user_id: Some("owner-b".to_string()),
            idempotency_key: "redeem-b-1".to_string(),
            raw_code: code2.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(4),
        },
    )
    .await
    .unwrap();
    assert_eq!(rotated.wallet.available_micro_credits, mc(300));

    // Revoke batch -> code3 MUST fail with RedemptionBatchInactive
    revoke_batch(&mut tx, batch.batch.batch_id, now + Duration::seconds(5))
        .await
        .unwrap();
    let rev_err = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet_b.tenant_id.clone(),
            user_id: Some("owner-b".to_string()),
            idempotency_key: "redeem-b-2".to_string(),
            raw_code: code3.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(6),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rev_err, LedgerError::RedemptionBatchInactive { .. }));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet_a.tenant_id).await;
    assert_reconciled(&pool, &wallet_b.tenant_id).await;
}

/// T19b (P2 hardening): Idempotent retry of the same `(idempotency_key, raw_code)` succeeds
/// seamlessly across HMAC key rotations (`v1 -> v2`, and even `v2 -> v3` with `v2` removed while
/// the code's minting key `v1` remains in the ring), whereas retrying the same `idempotency_key`
/// with a different or nonexistent code still returns `409 IDEMPOTENCY_CONFLICT`.
#[tokio::test]
async fn t19b_redemption_idempotent_retry_succeeds_across_hmac_key_rotation() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t19b-rot-idem", 0, now).await;

    let ring_v1 = HmacKeyRing::single(1, b"redemption-hmac-secret-version-1!".to_vec()).unwrap();

    let mut keys_v2 = BTreeMap::new();
    keys_v2.insert(1, b"redemption-hmac-secret-version-1!".to_vec());
    keys_v2.insert(2, b"redemption-hmac-secret-version-2!".to_vec());
    let ring_v2 = HmacKeyRing {
        active_key_version: 2,
        keys: keys_v2,
    };

    let mut keys_v3 = BTreeMap::new();
    keys_v3.insert(1, b"redemption-hmac-secret-version-1!".to_vec());
    keys_v3.insert(3, b"redemption-hmac-secret-version-3!".to_vec());
    let ring_v3 = HmacKeyRing {
        active_key_version: 3,
        keys: keys_v3,
    };

    let mut tx = pool.begin().await.unwrap();
    let batch = create_batch_and_codes(
        &mut tx,
        &ring_v1,
        CreateRedemptionBatchRequest {
            name: "T19b Rotation Batch".to_string(),
            code_prefix: "ANC".to_string(),
            bucket_type: BucketType::PermanentBonus,
            credit_amount_micro_credits: mc(300),
            credit_valid_days: None,
            total_codes: 2,
            max_per_tenant: 2,
            allowed_regions: vec![BillingRegion::Cn],
            expires_at: None,
            created_by: "admin".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let code1 = &batch.plaintext_codes[0].plaintext_code;
    let code2 = &batch.plaintext_codes[1].plaintext_code;

    // 1. Initial redemption of code1 under ring_v1
    let mut tx = pool.begin().await.unwrap();
    let first = redeem_code(
        &mut tx,
        &ring_v1,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-1".to_string(),
            raw_code: code1.clone(),
            code_prefix: "ANC".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    assert!(!first.idempotent_replay);
    assert_eq!(first.wallet.available_micro_credits, mc(300));

    // 2. Rotate active key v1 -> v2, then retry SAME (idempotency_key, raw_code):
    // MUST succeed idempotently (NOT false 409 IDEMPOTENCY_CONFLICT)!
    let replay_after_rotation = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-1".to_string(),
            raw_code: code1.to_lowercase(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(5),
        },
    )
    .await
    .unwrap();
    assert!(replay_after_rotation.idempotent_replay);
    assert_eq!(replay_after_rotation.ledger_entry_id, first.ledger_entry_id);
    assert_eq!(replay_after_rotation.code_id, first.code_id);
    assert_eq!(replay_after_rotation.bucket_id, first.bucket_id);
    assert_eq!(replay_after_rotation.wallet.available_micro_credits, mc(300));

    // 3. Same idempotency_key with a DIFFERENT valid code under ring_v2 -> 409 IDEMPOTENCY_CONFLICT
    let diff_code_err = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-1".to_string(),
            raw_code: code2.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(6),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(diff_code_err, LedgerError::IdempotencyConflict { .. }));
    assert_eq!(diff_code_err.http_status_code(), 409);

    // 4. Same idempotency_key with an unknown valid-format code -> 409 IDEMPOTENCY_CONFLICT
    let bogus_code_err = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-1".to_string(),
            raw_code: "ANC-2222-2222-2222-2222".to_string(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(7),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(bogus_code_err, LedgerError::IdempotencyConflict { .. }));
    assert_eq!(bogus_code_err.http_status_code(), 409);

    // 5. Redeem v1-minted code2 initially under ring_v2, then rotate to ring_v3 (v2 removed!):
    // retry still succeeds idempotently because digest is bound to code2's immutable (code_id, code_hash).
    let second = redeem_code(
        &mut tx,
        &ring_v2,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-2".to_string(),
            raw_code: code2.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(8),
        },
    )
    .await
    .unwrap();
    assert!(!second.idempotent_replay);
    assert_eq!(second.wallet.available_micro_credits, mc(600));

    let replay_v3 = redeem_code(
        &mut tx,
        &ring_v3,
        RedeemCodeRequest {
            tenant_id: wallet.tenant_id.clone(),
            user_id: Some("owner".to_string()),
            idempotency_key: "t19b-idem-2".to_string(),
            raw_code: code2.clone(),
            code_prefix: "ANC".to_string(),
            now: now + Duration::seconds(9),
        },
    )
    .await
    .unwrap();
    assert!(replay_v3.idempotent_replay);
    assert_eq!(replay_v3.ledger_entry_id, second.ledger_entry_id);
    assert_eq!(replay_v3.wallet.available_micro_credits, mc(600));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
