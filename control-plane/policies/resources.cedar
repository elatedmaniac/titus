// Global tier and resource assignment are both required.
permit(principal, action == Action::"inspect", resource)
when { ["reader", "operator", "admin"].contains(principal.tier) &&
       (principal.id == resource.owner || ["reader", "writer"].contains(principal.role)) };
permit(principal, action == Action::"read", resource)
when { ["reader", "operator", "admin"].contains(principal.tier) &&
       (principal.id == resource.owner || ["reader", "writer"].contains(principal.role)) };
permit(principal, action == Action::"write", resource)
when { ["operator", "admin"].contains(principal.tier) &&
       (principal.id == resource.owner || ["writer"].contains(principal.role)) };
permit(principal, action == Action::"manage", resource)
when { ["operator", "admin"].contains(principal.tier) && principal.id == resource.owner };
permit(principal, action == Action::"operate", resource)
when { ["operator", "admin"].contains(principal.tier) && principal.id == resource.owner };

permit(principal, action == Action::"provision", resource)
when { ["operator", "admin"].contains(principal.tier) && principal.id == resource.owner };
