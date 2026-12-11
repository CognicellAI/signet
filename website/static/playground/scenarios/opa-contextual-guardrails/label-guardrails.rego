# Based on policies/library/label-guardrails.rego: require approval in production.
package signet.policy

default decision := {"verdict": "allow"}

decision := {
    "verdict": "step_up",
    "reason_code": "production_access",
    "obligations": {"max_approval_ttl_secs": 120},
} if {
    input.context.wallet_labels.environment == "production"
}
