@reason("amount_ceiling_exceeded")
forbid(principal, action, resource)
when {
    context.cost.amount > 10000
};
