# v1. Deny calls without an exact approved application origin.
# Replace the example origin before installation. No labels or obligations.
# Cases: fixtures/library.json, origin-allowlist group.
package signet.policy

default decision := {"verdict": "allow"}

allowed_origins := {"https://app.example"}

approved_origin if input.subject.app_origin in allowed_origins

decision := {"verdict": "deny", "reason_code": "unapproved_app_origin"} if {
    not approved_origin
}
