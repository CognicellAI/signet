# v1. Require approval for an explicit list of write operations.
# Tune the operation set; action.phase describes grant request vs. invocation.
# No labels or obligations. Cases: fixtures/library.json, write-approval group.
package signet.policy

default decision := {"verdict": "allow"}

mutations := {"stripe.refund.create.v1", "github.issue.comment.v1"}

decision := {"verdict": "step_up", "reason_code": "write_needs_approval"} if {
    input.action.op in mutations
}
