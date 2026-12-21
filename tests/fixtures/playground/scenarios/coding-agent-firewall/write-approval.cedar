@effect("step_up")
@reason("write_needs_approval")
forbid(principal, action, resource)
when {
    ([Action::"slack.chat.post.v1", Action::"github.issue.comment.v1"].contains(action)) &&
    !context.approved_step_ups.contains("write-approval@1")
};
