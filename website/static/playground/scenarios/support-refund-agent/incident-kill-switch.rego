# Based on policies/library/incident-kill-switch.rego.
package signet.policy

default decision := {"verdict": "allow"}
decision := {"verdict": "deny", "reason_code": "incident_active"} if {
    input.context.wallet_labels.incident == "active"
}
