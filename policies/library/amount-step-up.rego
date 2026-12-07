# v1. Review requests over 1,000 budget units and deny requests over 10,000.
# Budget units are operation-specific (e.g. cents for Stripe refunds).
# Null budget amounts do not trigger this rule. No labels or obligations.
# Cases: fixtures/library.json, amount-step-up group.
package signet.policy

default decision := {"verdict": "allow"}

review_threshold := 1000
hard_ceiling := 10000

decision := {"verdict": "step_up", "reason_code": "amount_needs_review"} if {
    is_number(input.resource.budget_amount)
    input.resource.budget_amount > review_threshold
    input.resource.budget_amount <= hard_ceiling
}

decision := {"verdict": "deny", "reason_code": "amount_ceiling_exceeded"} if {
    is_number(input.resource.budget_amount)
    input.resource.budget_amount > hard_ceiling
}
