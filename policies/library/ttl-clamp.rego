# v1. Cap target-enforced artifacts at 30 seconds.
# No labels required. The max_ttl_secs obligation narrows the granted lifetime.
# Cases: fixtures/library.json, ttl-clamp group.
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "allow", "obligations": {"max_ttl_secs": 30}} if {
    input.action.enforcement_boundary.type == "target_enforced"
}
