use chrono::Utc;
use warpin_billing_ledger::adjustment::{
    ApproveAdjustmentRequest, CreateAdjustmentRequest, approve_and_execute_adjustment,
    create_adjustment_request, reject_adjustment_request,
};
use warpin_billing_ledger::{AdjustmentDirection, AdjustmentStatus, BucketType, LedgerError};

use super::common::{assert_reconciled, mc, setup_tenant_with_credits, test_pool};

/// T26: Dual-admin manual adjustment approval:
/// 1. Self-approval blocked by BOTH app check (`SelfApprovalForbidden`, 409) AND direct SQL
///    `CHECK (approved_by IS NULL OR approved_by <> requested_by)`.
/// 2. Payload digest mismatch blocked by `AdjustmentPayloadMismatch` (409).
/// 3. Second admin approves with matching digest -> atomically credits wallet & posts `ADJUSTMENT` entry.
/// 4. Rejection flow cleanly marks `REJECTED` without altering wallet balances.
#[tokio::test]
async fn t26_dual_admin_adjustment_blocks_self_approval_and_payload_mismatch() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t26-adj", 500, now).await;

    // Admin A submits a +300 Credit adjustment request
    let mut tx = pool.begin().await.unwrap();
    let req = create_adjustment_request(
        &mut tx,
        CreateAdjustmentRequest {
            idempotency_key: format!("adj-t26-{}", wallet.tenant_id),
            tenant_id: wallet.tenant_id.clone(),
            direction: AdjustmentDirection::Credit,
            bucket_type: BucketType::PermanentBonus,
            amount_micro_credits: mc(300),
            expires_at: None,
            related_event_id: None,
            reason: "SLA outage credit compensation".to_string(),
            requested_by: "admin-alice".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(req.status, AdjustmentStatus::PendingApproval);
    tx.commit().await.unwrap();

    // 1a. App-level self-approval check blocks admin-alice
    let mut tx = pool.begin().await.unwrap();
    let self_err = approve_and_execute_adjustment(
        &mut tx,
        ApproveAdjustmentRequest {
            request_id: req.request_id,
            approved_by: "admin-alice".to_string(),
            expected_payload_digest: req.payload_digest.clone(),
            decision_note: Some("trying to self-approve".to_string()),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(self_err, LedgerError::SelfApprovalForbidden { .. }));
    assert_eq!(self_err.http_status_code(), 409);
    assert_eq!(self_err.error_code(), "SELF_APPROVAL_FORBIDDEN");
    tx.rollback().await.unwrap();

    // 1b. Direct SQL UPDATE bypassing app layer is ALSO blocked by PostgreSQL CHECK constraint!
    let db_check_err = sqlx::query(
        "UPDATE billing_adjustment_requests SET approved_by = requested_by WHERE request_id = $1",
    )
    .bind(req.request_id)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        matches!(db_check_err, sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23514")),
        "expected PostgreSQL CHECK violation 23514 on self-approval, got: {db_check_err:?}"
    );

    // 2. Second admin with mismatched payload_digest is blocked with AdjustmentPayloadMismatch
    let mut tx = pool.begin().await.unwrap();
    let mismatch_err = approve_and_execute_adjustment(
        &mut tx,
        ApproveAdjustmentRequest {
            request_id: req.request_id,
            approved_by: "admin-bob".to_string(),
            expected_payload_digest: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            decision_note: None,
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        mismatch_err,
        LedgerError::AdjustmentPayloadMismatch { .. }
    ));
    assert_eq!(mismatch_err.http_status_code(), 409);
    tx.rollback().await.unwrap();

    // 3. Second admin approves with exact digest -> executes cleanly!
    let mut tx = pool.begin().await.unwrap();
    let approved = approve_and_execute_adjustment(
        &mut tx,
        ApproveAdjustmentRequest {
            request_id: req.request_id,
            approved_by: "admin-bob".to_string(),
            expected_payload_digest: req.payload_digest.clone(),
            decision_note: Some("verified incident ticket #42".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(approved.request.status, AdjustmentStatus::ApprovedExecuted);
    assert_eq!(approved.request.approved_by.as_deref(), Some("admin-bob"));
    assert_eq!(approved.wallet.available_micro_credits, mc(800));

    // 4. Create a second request and reject it -> status REJECTED, balance unchanged
    let req2 = create_adjustment_request(
        &mut tx,
        CreateAdjustmentRequest {
            idempotency_key: format!("adj-t26-rej-{}", wallet.tenant_id),
            tenant_id: wallet.tenant_id.clone(),
            direction: AdjustmentDirection::Debit,
            bucket_type: BucketType::Paid,
            amount_micro_credits: mc(200),
            expires_at: None,
            related_event_id: None,
            reason: "erroneous duplicate request".to_string(),
            requested_by: "admin-alice".to_string(),
            now,
        },
    )
    .await
    .unwrap();

    let rejected = reject_adjustment_request(
        &mut tx,
        req2.request_id,
        "admin-bob",
        Some("duplicate".to_string()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(rejected.status, AdjustmentStatus::Rejected);
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
