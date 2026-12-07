# v1. Deny all requests while wallet_labels.incident == "active".
# The label is a string token. Clear it to lift the pause. No obligations.
# Cases: fixtures/library.json, incident-kill-switch group.
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "deny", "reason_code": "incident_active"} if {
    input.context.wallet_labels.incident == "active"
}
