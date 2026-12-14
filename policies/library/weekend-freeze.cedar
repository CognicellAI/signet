@reason("weekend")
forbid(principal, action, resource)
when {
    context.weekday_utc >= 5
};
