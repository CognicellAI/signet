@effect("step_up")
@reason("production_access")
forbid(principal, action, resource)
when {
    context.wallet_labels.contains("environment=production") &&
    !context.approved_step_ups.contains("label-guardrails@1")
};
