use super::{
    AdapterMeta, CapabilityAdapter, DispatchBounds, DispatchResult, EgressClient,
    EnforcementBoundary, ProviderStatus,
};
use crate::custody::CustodyBackend;
use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const STRIPE_REFUND: &str = "stripe.refund.create.v1";
pub const STRIPE_ORIGIN: &str = "https://api.stripe.com";

const TWO_DECIMAL_CURRENCIES: &[&str] = &["usd", "eur", "gbp", "cad", "aud", "nzd", "chf", "sgd"];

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
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripeRefundGrantTarget {
    /// Per-call and per-charge cumulative cap in the currency's smallest minor unit.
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
            && key.len() <= 128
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
        Ok(parsed)
    }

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
            .header("User-Agent", "signet")
            .build()?)
    }

    pub fn unauthenticated_request(
        &self,
        client: &reqwest::Client,
        origin: &url::Url,
        idempotency_key: &str,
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
        validate_idempotency_key(idempotency_key)?;

        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("charge", &self.charge);
        form.append_pair("amount", &self.amount_cents.to_string());
        if let Some(reason) = &self.reason {
            form.append_pair("reason", reason);
        }
        let body = form.finish();

        Ok(client
            .post(destination)
            .header("User-Agent", "signet")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header("Idempotency-Key", format!("signet-{idempotency_key}"))
            .body(body)
            .build()?)
    }
}

pub struct StripeRefundAdapter;

#[async_trait]
impl CapabilityAdapter for StripeRefundAdapter {
    fn operation(&self) -> &'static str {
        STRIPE_REFUND
    }

    fn sample_arguments(&self) -> Option<Value> {
        Some(
            json!({"charge":"ch_example","currency":"usd","amount_cents":500,"reason":"duplicate"}),
        )
    }
    fn provider_kind(&self) -> &'static str {
        "stripe"
    }

    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: EnforcementBoundary::WalletExecuted,
            supports_idempotency_key: true,
            budget_field: Some("amount_cents".into()),
        }
    }

    fn description(&self) -> &'static str {
        "Issue an owner-bounded Stripe refund after verifying charge currency and cumulative cap"
    }

    fn input_schema(&self) -> Value {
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
                }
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

    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "refund_id": { "type": "string" },
                "charge": { "type": "string" },
                "amount_cents": { "type": "integer" },
                "currency": { "type": "string" },
                "status": { "type": "string" }
            },
            "required": ["refund_id", "charge", "amount_cents", "currency", "status"]
        })
    }

    fn invocation_target(&self, args: &Value) -> Result<Value> {
        let call = StripeRefund::parse(args.clone())?;
        Ok(
            json!({"charge":call.charge,"currency":call.currency,"max_amount_cents":call.amount_cents}),
        )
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

    fn approval_threshold(&self, target: &Value) -> Result<Option<super::ApprovalThreshold>> {
        let field = "step_up_above_cents";
        target
            .get(field)
            .map(|v| {
                Ok(super::ApprovalThreshold {
                    field,
                    amount: v.as_i64().context("invalid approval threshold")?,
                })
            })
            .transpose()
    }

    fn money_display(&self, unit: &str) -> Option<crate::pdp::MoneyDisplay> {
        let code = unit.strip_suffix("_MINOR")?;
        let currency = code.to_ascii_lowercase();
        let digits = if ZERO_DECIMAL_CURRENCIES.contains(&currency.as_str()) {
            0
        } else if TWO_DECIMAL_CURRENCIES.contains(&currency.as_str()) {
            2
        } else {
            return None;
        };
        Some(crate::pdp::MoneyDisplay {
            currency: code.to_owned(),
            digits,
        })
    }

    fn money_metadata(&self) -> Value {
        // Only advertise scales we can vouch for. All other currencies
        // retain the explicit integer-unit contract in native documents.
        let mut units = json!({});
        for currency in TWO_DECIMAL_CURRENCIES.iter().chain(ZERO_DECIMAL_CURRENCIES) {
            let code = currency.to_ascii_uppercase();
            let digits = if ZERO_DECIMAL_CURRENCIES.contains(currency) {
                0
            } else {
                2
            };
            units[*currency] =
                json!({"currency":code,"digits":digits,"unit":format!("{code}_MINOR")});
        }
        json!({"selector":"currency","units":units})
    }

    fn budget_unit(&self, args: &Value) -> Result<String> {
        let currency = args["currency"].as_str().context("missing currency")?;
        validate_currency(currency)?;
        Ok(format!("{}_MINOR", currency.to_ascii_uppercase()))
    }

    fn audit_target(&self, target: &Value) -> Option<String> {
        let charge = target.get("charge")?.as_str()?;
        validate_charge_id(charge).ok()?;
        Some(format!("stripe:charge:{charge}"))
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
        }))
    }

    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        idempotency_key: Option<&str>,
        grant_target: &Value,
        args: &Value,
        bounds: DispatchBounds,
    ) -> Result<DispatchResult> {
        let (req, call) = self
            .prepare_refund(custody, egress, handle, idempotency_key, grant_target, args)
            .await
            .context(super::BeforeDispatch("pre_dispatch_failure"))?;
        egress.begin_dispatch().await?;
        let reply = egress
            .client()
            .execute(req)
            .await
            .map_err(|_| anyhow!("provider outcome uncertain"))?;
        let status = reply.status().as_u16();
        if status != 200 {
            return Err(ProviderStatus(status).into());
        }
        let body: Value = super::bounded_json_with_limit(reply, bounds.max_response_bytes).await?;
        let refund_id = body["id"]
            .as_str()
            .ok_or_else(|| anyhow!("missing Stripe refund id"))?;
        let refund_status = body["status"].as_str().unwrap_or("succeeded");
        if let Some(resp_currency) = body["currency"].as_str()
            && !resp_currency.eq_ignore_ascii_case(&call.currency)
        {
            bail!("provider currency mismatch");
        }
        // Strict output allowlist projection (strips customer PII, card metadata, headers).
        Ok(DispatchResult {
            payload: json!({
                "refund_id": refund_id,
                "charge": call.charge,
                "amount_cents": call.amount_cents,
                "currency": call.currency,
                "status": refund_status,
            }),
            provider_status: Some(status),
            artifact_expires_at: None,
        })
    }
}

impl StripeRefundAdapter {
    async fn prepare_refund(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        idempotency_key: Option<&str>,
        grant_target: &Value,
        args: &Value,
    ) -> Result<(reqwest::Request, StripeRefund)> {
        let policy: StripeRefundGrantTarget = serde_json::from_value(grant_target.clone())?;
        let call = StripeRefund::parse(args.clone())?;
        let origin = egress.resolve_origin(STRIPE_ORIGIN)?;
        let idem =
            idempotency_key.ok_or_else(|| anyhow!("missing deterministic idempotency_key"))?;

        // 1. Pre-flight verification BEFORE mutating Stripe: fetch the charge from `/v1/charges/{charge}`
        //    to verify actual currency and cumulative `amount_refunded`.
        let mut lookup_req = call.charge_lookup_request(egress.client(), &origin)?;
        custody
            .inject_bearer(handle, "stripe", &mut lookup_req)
            .await?;
        egress.check_dispatch().await?;
        let lookup_reply = egress
            .client()
            .execute(lookup_req)
            .await
            .map_err(|_| anyhow!("charge preflight failed before mutation"))?;
        let lookup_status = lookup_reply.status().as_u16();
        if lookup_status != 200 {
            return Err(ProviderStatus(lookup_status).into());
        }
        let charge_doc: Value = super::bounded_json(lookup_reply).await?;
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

        // 2. Dispatch refund with deterministic Idempotency-Key (`SHA-256(wallet_scid || iss || request_id)`).
        let mut req = call.unauthenticated_request(egress.client(), &origin, idem)?;
        custody.inject_bearer(handle, "stripe", &mut req).await?;

        Ok((req, call))
    }
}

pub(super) const VERIFY_URL: &str = "https://api.stripe.com/v1/balance";
pub(super) async fn verify_mode(
    handle: &str,
    custody: &dyn CustodyBackend,
    egress: &EgressClient,
) -> Result<&'static str> {
    let mut req = egress.client().get(VERIFY_URL).build()?;
    custody
        .inject_http_auth(handle, "stripe", "bearer", &mut req, egress)
        .await?;
    let response = egress.send_preflight(req).await?;
    ensure!(response.status().is_success(), "mode check unavailable");
    let value = super::bounded_json(response).await?;
    ensure!(value["object"] == "balance", "unexpected mode response");
    match value["livemode"].as_bool() {
        Some(false) => Ok("sandbox"),
        Some(true) => Ok("live"),
        None => bail!("missing mode"),
    }
}
