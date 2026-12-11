# Based on policies/library/write-approval.rego, with the Slack write added.
package signet.policy

default decision := {"verdict": "allow"}
mutations := {"github.issue.comment.v1", "slack.chat.post.v1"}
decision := {"verdict": "step_up", "reason_code": "write_needs_approval"} if {
    input.action.op in mutations
}
