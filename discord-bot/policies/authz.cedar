
// ── tools: may this person call this tool? (discord-bot) ────────────────────

permit(
  principal in Group::"reader",
  action == Action::"invoke",
  resource in ToolGroup::"reader"
);

permit(
  principal in Group::"operator",
  action == Action::"invoke",
  resource in ToolGroup::"operator"
);

permit(
  principal in Group::"admin",
  action == Action::"invoke",
  resource in ToolGroup::"admin"
);

// ── corpus: may this person do this to this document? (docling) ─────────────

permit(
  principal in Group::"reader",
  action == Action::"read",
  resource
);

permit(
  principal in Group::"operator",
  action == Action::"ingest",
  resource
);

permit(
  principal in Group::"operator",
  action in [Action::"delete", Action::"reingest"],
  resource
) when { resource has ingested_by && resource.ingested_by == principal.email };

permit(
  principal in Group::"admin",
  action in [Action::"delete", Action::"reingest"],
  resource
);

permit(
  principal in Group::"admin",
  action == Action::"admin",
  resource
);

// ── sandbox: may this person use this session? (ds-kernel) ──────────────────

// The door. No resource condition: `execute` creates the session as often as it
// joins one, so there is nothing to own yet.
permit(
  principal in Group::"operator",
  action == Action::"execute",
  resource
);

permit(
  principal in Group::"operator",
  action in [Action::"save", Action::"store"],
  resource
) when {
  (resource has owner && resource.owner == principal.email) ||
  (resource has participants && resource.participants.contains(principal.email))
};

permit(
  principal in Group::"operator",
  action == Action::"destroy",
  resource
) when { resource has owner && resource.owner == principal.email };

permit(
  principal in Group::"admin",
  action == Action::"destroy",
  resource
);
