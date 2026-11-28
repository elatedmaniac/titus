"""The slash-command surface: eleven top-level entries, a bounded set of leaves, every
old top-level name gone so the guild sync removes it, admin hidden by default."""

from _check import check_true, expect, summary  # noqa: E402

import discord

from app import bot as gateway, command_groups, command_policy as policy


TOP = {
    "help",
    "account",
    "prefs",
    "keys",
    "admin",
    "corpus",
    "data",
    "resources",
    "ticket",
    "goal",
    "approvals",
    "rules",
}
RETIRED = {
    "login",
    "logout",
    "status",
    "session_member",
    "ingest_cancel",
    "privacy",
    "privacy_admin",
    "access",
    "feeds",
    "corpus_quarantine",
    "source",
    "map",
    "providers",
}


def leaves(command):
    subs = getattr(command, "commands", None)
    if not subs:
        return [command.name]
    out = []
    for sub in subs:
        inner = getattr(sub, "commands", None)
        out += [f"{sub.name} {i.name}" for i in inner] if inner else [sub.name]
    return out


tree = {c.name: c for c in gateway.bot.tree.get_commands()}
check_true(set(tree) ^ TOP, set(tree) == TOP)
expect(set(tree) == set(command_groups.TOP_LEVEL))
expect(not (set(tree) & RETIRED))

surface = {name: leaves(c) for name, c in tree.items()}
total = sum(len(v) for v in surface.values())
check_true(
    (total, surface), total <= 60
)  # 57 since /rules (2026-11-01); 60 since /keys set|list|clear (2026-11-04, docs/byok.md)
expect(set(surface["goal"]) == {"plan", "start", "status", "pause"})
expect(
    set(surface["account"])
    == {
        "login",
        "logout",
        "status",
        "session",
        "privacy request",
        "privacy status",
    }
)
expect(
    set(surface["admin"])
    == {
        "tier",
        "channel",
        "ban",
        "unban",
        "onboard",
        "onboard-status",
        "offboard",
        "restore",
        "privacy-approve",
        "privacy-complete",
        "providers-review",
        "providers-enable",
    }
)
expect(
    set(surface["corpus"])
    == {
        "upload",
        "status",
        "cancel",
        "quarantine",
        "sources",
        "feeds list",
        "feeds add",
        "feeds summary",
    }
)
expect(set(surface["data"]) == {"search", "files", "add", "upload", "list", "remove", "map"})
expect(
    set(surface["resources"])
    == {
        "list",
        "create",
        "inspect",
        "share",
        "unshare",
        "permissions",
        "delete",
        "import",
    }
)
expect(surface["approvals"] == ["approvals"] and surface["help"] == ["help"])
expect(set(surface["prefs"]) == {"show", "clear"})
expect(set(surface["keys"]) == {"set", "list", "clear"})

# Every top-level entry has an admission policy, every stricter rule names a real leaf.
expect(set(policy.MINIMUM) == TOP)
for (name, sub), need in policy.SUBCOMMANDS.items():
    check_true(
        (name, sub), any(leaf == sub or leaf.startswith(sub + " ") for leaf in surface[name])
    )
    expect(need in ("reader", "operator", "admin", "owner"))

# /admin is hidden from the picker by default; policy.configure hides everything non-public.
expect(tree["admin"].default_permissions == discord.Permissions(administrator=True))
policy.configure(gateway.bot.tree)
for name, command in tree.items():
    if policy.MINIMUM[name] is not None:
        check_true(name, command.default_permissions == discord.Permissions.none())
    else:
        check_true(name, command.default_permissions != discord.Permissions.none())

# The schema Discord receives compiles for every entry.
for command in tree.values():
    expect(command.to_dict(gateway.bot.tree)["name"] == command.name)


def merged_describe():
    """Folded in from describe_test.py: describe() reports the mounted commands and every dispatchable tool exactly once."""
    print("\n── describe_test ──")
    import json

    from app import describe, tools
    from app.command_groups import TOP_LEVEL

    data = describe.describe()

    check_true(data["commands"], {c["name"] for c in data["commands"]} == set(TOP_LEVEL))
    expect(
        all(
            c["leaves"] or c["name"] == "help"
            for c in data["commands"]
            if c["name"] not in ("approvals", "rules")  # single commands: buttons, no subcommands
        )
    )

    names = [t["name"] for t in data["tool_surface"]["tools"]]
    expect(sorted(names) == sorted(tools.DISPATCH) and len(names) == len(set(names)))

    surface = data["tool_surface"]
    placed = set(surface["core"]).union(*(set(d["tools"]) for d in surface["domains"].values()))
    expect(all(t["domain"] != "-" for t in surface["tools"] if t["name"] in placed))

    expect({d["name"] for d in data["datastores"]} >= {"feed index", "upstream cache"})
    expect(any(lis["path"] == "POST /operations/completed" for lis in data["listeners"]))

    # Deterministic and serializable, with nothing that looks like a secret.
    text = json.dumps(data, sort_keys=True)
    expect(text == json.dumps(describe.describe(), sort_keys=True))
    expect("Bearer " not in text and "token=" not in text.lower())


from _check import section as _section  # noqa: E402

_section(merged_describe)
raise SystemExit(summary())
