# v1. Require approval outside 09:00–17:00 Monday–Friday UTC.
# No labels required. Approval expires after at most 120 seconds.
# Cases: fixtures/library.json, office-hours group.
package signet.policy

default decision := {"verdict": "allow"}

outside_hours if input.context.hour_utc < 9
outside_hours if input.context.hour_utc >= 17
outside_hours if input.context.weekday_utc in {5, 6}

decision := {
    "verdict": "step_up",
    "reason_code": "outside_office_hours",
    "obligations": {"max_approval_ttl_secs": 120},
} if outside_hours
