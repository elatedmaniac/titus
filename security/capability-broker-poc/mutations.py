"""Exact source mutations applied only to copied experiment sources."""

MUTATIONS = {
    "cedar-permit-all": (
        "policy.cedar",
        None,
        "permit(principal, action, resource);\n",
        "admin cannot read foreign artifact",
    ),
    "actor-unchecked": (
        "broker.py",
        "if not hmac.compare_digest(",
        "if False and not hmac.compare_digest(",
        "wrong actor secret",
    ),
    "approval-unbound": (
        "broker.py",
        "if any(approval.get(key) != value for key, value in expected.items()):",
        "if False:",
        "approval mismatch digest",
    ),
    "approval-replay": (
        "broker.py",
        'proposal is None or proposal["used"] or proposal["expires"] <= time.time()',
        'proposal is None or proposal["expires"] <= time.time()',
        "approval replay",
    ),
    "artifact-follow-symlinks": (
        "broker.py",
        "os.O_RDONLY | os.O_NOFOLLOW",
        "os.O_RDONLY",
        "artifact symlink refused",
    ),
    "workspace-unscoped": (
        "broker.py",
        "MATCH (n:PocEntity {workspace: $workspace}) ",
        "MATCH (n:PocEntity) ",
        "foreign workspace sentinel is invisible",
    ),
    "grant-operation-unchecked": (
        "shared/beepboop_security/delegation.py",
        " or operation not in operations",
        "",
        "grant mismatch operations ['graph.commit_write']",
    ),
}


def apply_mutation(name, source, shared):
    relative, before, after, _case = MUTATIONS[name]
    path = (
        shared / relative.removeprefix("shared/")
        if relative.startswith("shared/")
        else source / relative
    )
    original = path.read_text()
    if before is not None and original.count(before) != 1:
        raise ValueError(f"mutation {name} no longer matches exactly once")
    path.write_text(after if before is None else original.replace(before, after))
