@effect("step_up")
@reason("production_write")
forbid(principal, action, resource)
when {
    ([Action::"stripe.refund.create.v1", Action::"github.issue.comment.v1"].contains(action) && (context.wallet_labels.contains("environment=production") || context.agent_labels.contains("environment=production"))) &&
    !context.approved_step_ups.contains("label-guardrails@1")
};
