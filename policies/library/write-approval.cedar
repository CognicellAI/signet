@effect("step_up")
@reason("write_approval")
forbid(principal, action, resource)
when {
    ([Action::"stripe.refund.create.v1", Action::"github.issue.comment.v1"].contains(action)) &&
    !context.approved_step_ups.contains("write-approval@1")
};
