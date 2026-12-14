@effect("step_up")
@reason("outside_office_hours")
forbid(principal, action, resource)
when {
    (context.hour_utc < 9 || context.hour_utc >= 17 || context.weekday_utc >= 5) &&
    !context.approved_step_ups.contains("office-hours@1")
};
