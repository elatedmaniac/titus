// Qdrant, Neo4j and the dev console: the owner, at the live admin tier.
permit (
    principal,
    action == DashboardAccess::Action::"open",
    resource is DashboardAccess::Dashboard
)
when {
    [DashboardAccess::Dashboard::"qdrant", DashboardAccess::Dashboard::"neo4j", DashboardAccess::Dashboard::"dev"].contains(resource)
    && principal == resource.owner && principal.tier == "admin"
};

// The agent host (settings and tickets pages, the API, uploads): anyone on the roster.
// This is the door only. Behind it the bot admits each request as that person
// (discord-bot/app/local_api.py, `_identity`: rostered, linked, role held) and scopes what
// they reach; the owner-only routes (logs, traces, rules) check the owner there.
permit (
    principal,
    action == DashboardAccess::Action::"open",
    resource == DashboardAccess::Dashboard::"agent"
)
when {
    ["reader", "operator", "admin"].contains(principal.tier)
};
