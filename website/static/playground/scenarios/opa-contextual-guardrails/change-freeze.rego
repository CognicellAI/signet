# Deny all access while a change freeze label is active.
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "deny", "reason_code": "change_freeze_active"} if {
    input.context.wallet_labels.change_freeze == "active"
}
