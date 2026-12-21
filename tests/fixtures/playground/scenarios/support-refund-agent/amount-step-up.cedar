@effect("step_up")
@reason("amount_needs_review")
forbid(principal, action, resource)
when {
    (context.cost.amount > 3000) &&
    !context.approved_step_ups.contains("amount-step-up@1")
};
