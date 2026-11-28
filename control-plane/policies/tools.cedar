// One ladder: reader < operator < admin. A tool names the lowest tier that may
// invoke it; Cedar strings have no order, so each rung is spelled out.
permit (
    principal,
    action == ToolAccess::Action::"invoke",
    resource is ToolAccess::Tool
)
when { resource.min_tier == "reader" && ["reader", "operator", "admin"].contains(principal.tier) };

permit (
    principal,
    action == ToolAccess::Action::"invoke",
    resource is ToolAccess::Tool
)
when { resource.min_tier == "operator" && ["operator", "admin"].contains(principal.tier) };

permit (
    principal,
    action == ToolAccess::Action::"invoke",
    resource is ToolAccess::Tool
)
when { resource.min_tier == "admin" && principal.tier == "admin" };

// Private research (DMs) offers only tools that keep to the caller's own corpus;
// shared graph and ticket state stays out whatever the tier.
forbid (
    principal,
    action == ToolAccess::Action::"invoke",
    resource is ToolAccess::Tool
)
when { context.private && !resource.private_ok };
