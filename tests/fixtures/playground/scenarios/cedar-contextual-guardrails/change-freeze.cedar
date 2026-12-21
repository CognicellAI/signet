@reason("change_freeze_active")
forbid(principal, action, resource)
when { context.wallet_labels.contains("change_freeze=active") };
