permit(principal, action, resource)
when {
    principal == resource.owner && principal.tier == "admin"
};

permit(principal, action == Broker::Action::"artifact.read", resource)
when {
    principal == resource.owner && principal.tier == "reader"
};
