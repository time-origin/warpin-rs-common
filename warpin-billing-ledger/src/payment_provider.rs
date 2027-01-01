//! Frozen V2 `PaymentProvider` async trait contract for domestic (CN) and global (MoR/gateway)
//! payment aggregator adapters (`warpin-payment` in Phase B5).

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use warpin_metering::{CurrencyCode, FiatMicros};

use crate::models::{BillingRegion, DisputeStatus, PaymentStatus, RefundStatus};

/// Errors produced by external payment gateway adapters.
#[derive(Debug, Error)]
pub enum PaymentProviderError {
    #[error("webhook signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("malformed provider payload: {0}")]
    InvalidPayload(String),

    #[error("order not found at provider: {0}")]
    OrderNotFound(String),

    #[error("provider request rejected: {0}")]
    ProviderRejected(String),

    #[error("provider transport unavailable: {0}")]
    Unavailable(String),
}

/// Request to create an external checkout / payment intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCheckoutRequest {
    pub order_no: String,
    pub tenant_id: String,
    pub billing_region: BillingRegion,
    pub merchant_account: String,
    pub environment: String,
    pub currency: CurrencyCode,
    pub gross_amount_fiat_micros: FiatMicros,
    pub tax_amount_fiat_micros: FiatMicros,
    pub description: String,
    pub return_url: Option<String>,
    pub cancel_url: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

/// Checkout session returned by the external payment provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutSession {
    pub provider: String,
    pub provider_trade_no: Option<String>,
    pub checkout_url: Option<String>,
    pub client_secret: Option<String>,
    pub qr_code_payload: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub raw_response: serde_json::Value,
}

/// Normalized snapshot returned by active order queries (supports lookup by `order_no` or `provider_trade_no`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderOrderSnapshot {
    pub provider: String,
    pub merchant_account: String,
    pub environment: String,
    pub order_no: String,
    pub provider_trade_no: Option<String>,
    pub currency: CurrencyCode,
    pub gross_amount_fiat_micros: FiatMicros,
    pub channel_fee_fiat_micros: FiatMicros,
    pub payment_status: PaymentStatus,
    pub refund_status: RefundStatus,
    pub dispute_status: DisputeStatus,
    pub paid_at: Option<DateTime<Utc>>,
    pub raw_payload: serde_json::Value,
}

/// Normalized event produced after verifying raw HTTP webhook bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedPaymentWebhook {
    pub provider: String,
    pub merchant_account: String,
    pub environment: String,
    pub event_type: String,
    pub provider_event_id: String,
    pub order_no: Option<String>,
    pub provider_trade_no: Option<String>,
    pub currency: Option<CurrencyCode>,
    pub amount_fiat_micros: Option<FiatMicros>,
    pub channel_fee_fiat_micros: Option<FiatMicros>,
    pub payment_status: Option<PaymentStatus>,
    pub refund_status: Option<RefundStatus>,
    pub dispute_status: Option<DisputeStatus>,
    pub occurred_at: DateTime<Utc>,
    pub raw_payload: serde_json::Value,
}

/// Request to initiate a provider-side refund (V2 Phase B5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitiateRefundRequest {
    pub refund_no: String,
    pub order_no: String,
    pub provider_trade_no: String,
    pub merchant_account: String,
    pub currency: CurrencyCode,
    pub refund_amount_fiat_micros: FiatMicros,
    pub reason: String,
}

/// Result of a provider-side refund initiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRefundSnapshot {
    pub provider: String,
    pub refund_no: String,
    pub provider_refund_id: Option<String>,
    pub refund_status: RefundStatus,
    pub raw_response: serde_json::Value,
}

/// Frozen V2 payment provider contract.
///
/// Implementations MUST verify webhook signatures over raw unparsed HTTP body bytes
/// and support querying by both merchant `order_no` and provider `provider_trade_no`.
#[async_trait]
pub trait PaymentProvider: Send + Sync {
    /// Stable provider identifier (e.g. `"wechat_pay"`, `"alipay"`, `"stripe"`, `"airwallex"`).
    fn provider_name(&self) -> &'static str;

    /// Creates a hosted checkout session or payment intent for a recharge order.
    async fn create_checkout(
        &self,
        req: CreateCheckoutRequest,
    ) -> Result<CheckoutSession, PaymentProviderError>;

    /// Queries the authoritative order status by merchant `order_no` (for lost-response recovery).
    async fn query_order_by_order_no(
        &self,
        order_no: &str,
    ) -> Result<ProviderOrderSnapshot, PaymentProviderError>;

    /// Queries the authoritative order status by external `provider_trade_no`.
    async fn query_order_by_trade_no(
        &self,
        provider_trade_no: &str,
    ) -> Result<ProviderOrderSnapshot, PaymentProviderError>;

    /// Verifies cryptographic signature on raw HTTP body bytes and parses a normalized webhook event.
    async fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<NormalizedPaymentWebhook, PaymentProviderError>;

    /// Initiates a refund at the external payment provider (V2 Phase B5).
    async fn initiate_refund(
        &self,
        req: InitiateRefundRequest,
    ) -> Result<ProviderRefundSnapshot, PaymentProviderError>;
}
