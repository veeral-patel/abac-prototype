// Users can only access/delete resources they own
permit(
    principal,
    action in [Action::"GetResource", Action::"DeleteResource", Action::"ListResources"],
    resource
) when {
    resource.owner == principal
};

// Users can always create resources (they become the owner)
permit(
    principal,
    action == Action::"CreateResource",
    resource
);

// --- Column-level security ---

// Anyone can read unprotected columns
permit(
    principal,
    action == Action::"ReadColumn",
    resource
) when {
    !resource.protected
};

// Admins can read all protected columns
permit(
    principal,
    action == Action::"ReadColumn",
    resource
) when {
    resource.protected && principal.role == "admin"
};

// Editors can additionally read the cost column
permit(
    principal,
    action == Action::"ReadColumn",
    resource == Column::"cost"
) when {
    principal.role == "editor"
};
