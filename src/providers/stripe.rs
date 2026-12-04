use super::{
    DispatchResult, EgressClient, ExecutionKind, PolicyDecision, ProviderAdapter, ProviderStatus,
};
use crate::custody::CustodyBackend;
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const STRIPE_REFUND: &str = "stripe.refund.create.v1";
pub const STRIPE_ORIGIN: &str = "https://api.stripe.com";

/// ISO-4217 zero-decimal currencies in Stripe where smallest unit == 1 whole unit (not 1/100).
const ZERO_DECIMAL_CURRENCIES: &[&str] = &[
    "bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "ugx", "vnd", "vuv",
    "xaf", "xof", "xpf",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripeRefund {
    pub charge: String,
    /// Amount in the currency's smallest minor unit (e.g. cents for `usd`, yen for `jpy`).
    pub amount_cents: u64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional caller-chosen logical operation key so retries after a lost network response
    /// deduplicate to the same Signet attempt and Stripe `Idempotency-Key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripeRefundGrantTarget {
    /// Cumulative cap per charge AND per call in the currency's smallest minor unit.
    pub max_amount_cents: u64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_above_cents: Option<u64>,
}

fn validate_charge_id(charge: &str) -> Result<()> {
    ensure!(
        charge.starts_with("ch_")
            && charge.len() >= 4
            && charge.len() <= 80
            && charge[3..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid Stripe charge identifier (expected ch_...)"
    );
    Ok(())
}

fn validate_currency(currency: &str) -> Result<()> {
    ensure!(
        currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_lowercase()),
        "currency must be a 3-letter lowercase ISO code (e.g. usd)"
    );
    Ok(())
}

fn validate_idempotency_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty()
            && key.len() <= 80
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid Stripe idempotency_key"
    );
    Ok(())
}

fn format_minor_amount(amount: u64, currency: &str) -> String {
    let upper = currency.to_ascii_uppercase();
    if ZERO_DECIMAL_CURRENCIES.contains(&currency) {
        format!("{amount} {upper}")
    } else {
        format!("{}.{:02} {upper}", amount / 100, amount % 100)
    }
}

impl StripeRefund {
    pub fn parse(args: Value) -> Result<Self> {
        let parsed: Self = serde_json::from_value(args)?;
        validate_charge_id(&parsed.charge)?;
        ensure!(
            (1..=100_000_000).contains(&parsed.amount_cents),
            "invalid refund amount_cents"
        );
        validate_currency(&parsed.currency)?;
        if let Some(reason) = &parsed.reason {
            ensure!(
                matches!(
                    reason.as_str(),
                    "duplicate" | "fraudulent" | "requested_by_customer"
                ),
                "invalid Stripe refund reason"
            );
        }
        if let Some(idem) = &parsed.idempotency_key {
            validate_idempotency_key(idem)?;
        }
        Ok(parsed)
    }

    /// Read-only pre-flight lookup URL (`GET /v1/charges/{id}`) verifying the charge's actual
    /// currency and cumulative `amount_refunded` at Stripe BEFORE mutating anything.
    pub fn charge_lookup_request(
        &self,
        client: &reqwest::Client,
        origin: &url::Url,
    ) -> Result<reqwest::Request> {
        validate_charge_id(&self.charge)?;
        let path = format!("/v1/charges/{}", self.charge);
        let destination = origin.join(&path)?;
        ensure!(
            destination.origin() == origin.origin()
                && destination.path() == path
                && destination.query().is_none()
                && destination.fragment().is_none(),
            "disallowed Stripe lookup target"
        );
        Ok(client
            .get(destination)
            .header("User-Agent", "signet-core")
            .build()?)
    }

    pub fn unauthenticated_request(
        &self,
        client: &reqwest::Client,
        origin: &url::Url,
        attempt_id: &str,
    ) -> Result<reqwest::Request> {
        let path = "/v1/refunds";
        let destination = origin.join(path)?;
        ensure!(
            destination.origin() == origin.origin()
                && destination.path() == path
                && destination.query().is_none()
                && destination.fragment().is_none(),
            "disallowed Stripe egress target"
        );
        let effective_key = self.idempotency_key.as_deref().unwrap_or(attempt_id);
        validate_idempotency_key(effective_key)?;

        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("charge", &self.charge);
        form.append_pair("amount", &self.amount_cents.to_string());
        if let Some(reason) = &self.reason {
            form.append_pair("reason", reason);
        }
        let body = form.finish();

        Ok(client
            .post(destination)
            .header("User-Agent", "signet-core")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header("Idempotency-Key", format!("signet-{effective_key}"))
            .body(body)
            .build()?)
    }

    pub fn authorized_request(
        &self,
        client: &reqwest::Client,
        api_key: &str,
        attempt_id: &str,
    ) -> Result<reqwest::Request> {
        let origin = url::Url::parse(STRIPE_ORIGIN)?;
        let mut req = self.unauthenticated_request(client, &origin, attempt_id)?;
        let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {api_key}"))?;
        value.set_sensitive(true);
        req.headers_mut()
            .insert(reqwest::header::AUTHORIZATION, value);
        Ok(req)
    }
}

pub struct StripeRefundAdapter;

#[async_trait]
impl ProviderAdapter for StripeRefundAdapter {
    fn operation(&self) -> &'static str {
        STRIPE_REFUND
    }

    fn provider_kind(&self) -> &'static str {
        "stripe"
    }

    fn mode(&self) -> ExecutionKind {
        ExecutionKind::ModeAEgress
    }

    fn description(&self) -> &'static str {
        "Issue an owner-bounded Stripe refund after verifying charge currency and cumulative cap"
    }

    fn args_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "charge": { "type": "string", "pattern": "^ch_[A-Za-z0-9_]+$" },
                "amount_cents": { "type": "integer", "minimum": 1, "maximum": 100000000 },
                "currency": { "type": "string", "pattern": "^[a-z]{3}$" },
                "reason": {
                    "type": "string",
                    "enum": ["duplicate", "fraudulent", "requested_by_customer"]
                },
                "idempotency_key": { "type": "string", "pattern": "^[A-Za-z0-9._-]{1,80}$" }
            },
            "required": ["charge", "amount_cents", "currency"]
        })
    }

    fn grant_target_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "max_amount_cents": { "type": "integer", "minimum": 1, "maximum": 100000000 },
                "currency": { "type": "string", "pattern": "^[a-z]{3}$" },
                "charge": { "type": "string", "pattern": "^ch_[A-Za-z0-9_]+$" },
                "step_up_above_cents": { "type": "integer", "minimum": 0, "maximum": 100000000 }
            },
            "required": ["max_amount_cents", "currency"]
        })
    }

    fn validate_args(&self, args: &Value) -> Result<()> {
        StripeRefund::parse(args.clone()).map(|_| ())
    }

    fn validate_grant_target(&self, target: &Value) -> Result<()> {
        let policy: StripeRefundGrantTarget = serde_json::from_value(target.clone())?;
        ensure!(
            (1..=100_000_000).contains(&policy.max_amount_cents),
            "invalid max_amount_cents"
        );
        validate_currency(&policy.currency)?;
        if let Some(charge) = &policy.charge {
            validate_charge_id(charge)?;
        }
        if let Some(threshold) = policy.step_up_above_cents {
            ensure!(
                threshold <= policy.max_amount_cents,
                "step_up_above_cents cannot exceed max_amount_cents"
            );
        }
        Ok(())
    }

    fn evaluate_grant(&self, grant_target: &Value, args: &Value) -> Result<PolicyDecision> {
        let policy: StripeRefundGrantTarget = serde_json::from_value(grant_target.clone())?;
        let call = StripeRefund::parse(args.clone())?;
        ensure!(call.currency == policy.currency, "currency outside grant");
        ensure!(
            call.amount_cents <= policy.max_amount_cents,
            "amount exceeds grant max_amount_cents"
        );
        if let Some(expected_charge) = &policy.charge {
            ensure!(&call.charge == expected_charge, "charge outside grant");
        }
        let dynamic_step_up = policy
            .step_up_above_cents
            .is_some_and(|threshold| call.amount_cents > threshold);
        Ok(PolicyDecision {
            dynamic_step_up,
            idempotency_key: call.idempotency_key,
            resource_key: Some(call.charge),
            amount_minor: Some(i64::try_from(call.amount_cents)?),
            max_resource_minor: Some(i64::try_from(policy.max_amount_cents)?),
        })
    }

    fn summarize_args(&self, args: &Value) -> Result<Value> {
        let call = StripeRefund::parse(args.clone())?;
        Ok(json!({
            "operation": STRIPE_REFUND,
            "charge": call.charge,
            "amount_cents": call.amount_cents,
            "amount_formatted": format_minor_amount(call.amount_cents, &call.currency),
            "currency": call.currency,
            "reason": call.reason,
            "idempotency_key": call.idempotency_key,
        }))
    }

    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        attempt_id: &str,
        grant_target: &Value,
        args: &Value,
        _remaining_seconds: u64,
    ) -> Result<DispatchResult> {
        let policy: StripeRefundGrantTarget = serde_json::from_value(grant_target.clone())?;
        let call = StripeRefund::parse(args.clone())?;
        let origin = egress.resolve_origin(STRIPE_ORIGIN)?;

        // 1. Pre-flight verification BEFORE mutating Stripe: fetch the charge directly from
        //    `/v1/charges/{charge}` to verify its actual currency and cumulative `amount_refunded`!
        //    If currency mismatches or cumulative refunds on this charge exceed `max_amount_cents`,
        //    we return `ProviderStatus(409)` so no refund is ever sent.
        let mut lookup_req = call.charge_lookup_request(egress.client(), &origin)?;
        custody
            .inject_bearer(handle, "stripe", &mut lookup_req)
            .await?;
        let lookup_reply = egress
            .client()
            .execute(lookup_req)
            .await
            .map_err(|_| anyhow!("charge preflight failed before mutation"))?;
        let lookup_status = lookup_reply.status().as_u16();
        if lookup_status != 200 {
            return Err(ProviderStatus(lookup_status).into());
        }
        let charge_doc: Value = lookup_reply.json().await?;
        let actual_currency = charge_doc["currency"]
            .as_str()
            .ok_or_else(|| anyhow!("missing currency on Stripe charge"))?;
        if !actual_currency.eq_ignore_ascii_case(&policy.currency)
            || !actual_currency.eq_ignore_ascii_case(&call.currency)
        {
            return Err(ProviderStatus(409).into());
        }
        let already_refunded = charge_doc["amount_refunded"].as_u64().unwrap_or(0);
        if already_refunded.saturating_add(call.amount_cents) > policy.max_amount_cents {
            return Err(ProviderStatus(409).into());
        }

        // 2. Now that actual charge currency and cumulative cap are verified, dispatch the refund.
        let mut req = call.unauthenticated_request(egress.client(), &origin, attempt_id)?;
        custody.inject_bearer(handle, "stripe", &mut req).await?;

        let reply = egress
            .client()
            .execute(req)
            .await
            .map_err(|_| anyhow!("provider outcome uncertain"))?;
        let status = reply.status().as_u16();
        if status != 200 {
            return Err(ProviderStatus(status).into());
        }
        let body: Value = reply.json().await?;
        let refund_id = body["id"]
            .as_str()
            .ok_or_else(|| anyhow!("missing Stripe refund id"))?;
        let refund_status = body["status"].as_str().unwrap_or("succeeded");
        if let Some(resp_currency) = body["currency"].as_str()
            && !resp_currency.eq_ignore_ascii_case(&call.currency)
        {
            bail!("provider currency mismatch");
        }
        Ok(DispatchResult {
            payload: json!({
                "refund_id": refund_id,
                "charge": call.charge,
                "amount_cents": call.amount_cents,
                "currency": call.currency,
                "status": refund_status,
            }),
            provider_status: Some(status),
        })
    }
}
