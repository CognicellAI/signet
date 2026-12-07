# v1. Deny operations on Saturday and Sunday UTC.
# No labels or obligations. Cases: fixtures/library.json, weekend-freeze group.
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "deny", "reason_code": "weekend_freeze"} if {
    input.context.weekday_utc in {5, 6}
}
