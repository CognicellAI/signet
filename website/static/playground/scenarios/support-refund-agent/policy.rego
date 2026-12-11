# Based on policies/library/amount-step-up.rego; review above $30.
package signet.policy

default decision := {"verdict": "allow"}
decision := {"verdict": "step_up", "reason_code": "amount_needs_review"} if {
    is_number(input.resource.budget_amount)
    input.resource.budget_amount > 3000
    input.resource.budget_amount <= 10000
}
decision := {"verdict": "deny", "reason_code": "amount_ceiling_exceeded"} if {
    is_number(input.resource.budget_amount)
    input.resource.budget_amount > 10000
}
