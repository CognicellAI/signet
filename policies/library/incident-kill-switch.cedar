@reason("incident_active")
forbid(principal, action, resource)
when {
    context.wallet_labels.contains("incident=active")
};
