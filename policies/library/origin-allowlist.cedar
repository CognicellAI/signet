@reason("unapproved_app_origin")
forbid(principal, action, resource)
when {
    context.app_origin != "https://app.example"
};
