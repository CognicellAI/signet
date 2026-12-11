# Based on policies/library/ttl-clamp.rego: narrow presigned link lifetime to 30s.
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "allow", "obligations": {"max_ttl_secs": 30}} if {
    input.action.enforcement_boundary.type == "target_enforced"
}
