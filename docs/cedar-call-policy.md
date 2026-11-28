# Cedar call policy

`discord-bot/policies/calls.cedar` restates the live tool-call checks in
`app/tools.py` (`access_denial`, `authorize`) as one Cedar policy. The principal is
`DiscordUser::"<discord id>"`, a member of its tier group, so every call, short or
unattended, walks back to a person. Feed-poller runs act for `feed_owner_id`.

`call_policy` (config.yaml) has three settings. `shadow` decides each call under the
policy and logs the verdict beside the live one, never changing a call. `enforce` (live
since 2026-10-28) makes the policy's deny final: a call it forbids is refused before any
hook runs, and a policy that cannot be evaluated refuses the call. A call it permits
goes on to the live hooks, which still hold the approval cards, and is logged the same
way, so a disagreement stays visible.

```mermaid
flowchart LR
    A[authorize] --> I[read inputs before the hooks] --> C[Cedar: call, then skip_approval]
    C -->|deny, enforce| R[refused: Failure names the policies]
    C -->|allow or ask, or shadow| H[before hooks + approvals: live verdict]
    H --> L[cedar_shadow log line + discord_bot_cedar_shadow_total]
```

Verdicts: `deny` (`call` refused), `allow` (`call` and `skip_approval` permitted),
`ask` (`call` permitted, `skip_approval` not). A declined card counts as `ask`.

## Reviewing the shadow

```sh
docker logs discord-bot 2>&1 | grep cedar_shadow | grep 'agree=False'
curl -s http://172.20.0.21:9102/metrics | grep cedar_shadow   # may need the metrics token
```

A disagreement shows `by=<hook>`, which is either a gap in the policy or a per-tool
precheck that the policy does not model yet (e.g. a size-dependent `dataset_fetch` card).

## Enforcement record

Shadow traffic before the switch: 22 calls on 2026-10-27, every one agreeing. The
deny paths (above tier, revoked, outside the agent role, private research, curator-only,
over budget) and the fail-closed path are covered by `tests/boot/call_shadow_test.py`
rather than by live traffic. An enforced deny is logged as `live=deny by=cedar`, so
`grep 'by=cedar'` lists every call the policy, not the live checks, refused.

The first enforced run of the claims eval's natural step refused every call: that process
drives the tools in-process and had never loaded the call policy, so each decision raised
and enforcement failed closed, as designed. `callauthz.decide` now loads the policy on first
use (a policy that fails validation still raises and still refuses). Any new in-process
harness gets the same behaviour for free; a burst of `by=cedar cedar=error` lines is the sign.

`authz.cedar` (email principal, shared with docling and ds-kernel) is unchanged.
