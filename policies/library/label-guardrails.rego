# v1. Require approval for named production writes.
# Expects wallet_labels.environment == "production" or agent_labels.environment == "production".
# No obligations. Cases: fixtures/library.json, label-guardrails group.
package signet.policy

default decision := {"verdict": "allow"}

mutations := {"stripe.refund.create.v1", "github.issue.comment.v1"}

production if input.context.wallet_labels.environment == "production"
production if input.context.agent_labels.environment == "production"

decision := {"verdict": "step_up", "reason_code": "production_write"} if {
    production
    input.action.op in mutations
}
