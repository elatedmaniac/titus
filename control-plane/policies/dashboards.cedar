permit (
    principal,
    action == DashboardAccess::Action::"open",
    resource is DashboardAccess::Dashboard
)
when {
    [DashboardAccess::Dashboard::"qdrant", DashboardAccess::Dashboard::"neo4j", DashboardAccess::Dashboard::"dev", DashboardAccess::Dashboard::"agent"].contains(resource)
    && principal == resource.owner && principal.tier == "admin"
};
