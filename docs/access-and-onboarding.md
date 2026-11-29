# Access, onboarding and offboarding

<!-- kind: runbook -->

How a person is invited, signs in, is banned or removed, and how Discord shows each tier only
its own commands. The commands and the tier each one needs are listed in [SYSTEM.md](SYSTEM.md).

## Tiers

Titus access uses tiers **Reader < Operator < Admin**, plus an **owner** check for
the public corpus curator. The exact command surface (8 groups), the tier each
command needs, and the bot's tool domains are generated from the code in
[`docs/SYSTEM.md`](SYSTEM.md). Decisions (approve, run, release, close) are
buttons on list cards, never ids pasted to the agent. Slash commands are
server-only; DM setup buttons and plain-text research remain available.

## Onboarding

Onboarding (`/admin onboard user tier email`) sends one private **Get started**
link by DM and a private receipt to the inviting admin; it posts no channel
announcement. Give the invitee's Google address: the link then completes on
sign-in for that address alone and any other address is refused. Without it the
browser asks the invitee to confirm the accounts before binding them. If DMs are blocked,
the admin asks the invited user to run `/login` for their own private link.
The private receipt and `/admin onboard-status` show a non-secret invitation ID,
recipient, Discord origin, UTC creation/expiry, delivery result and lifecycle
state. Reissued invitations keep their earlier records as superseded.
Users complete Google sign-in, a Cloudflare second factor (biometrics, a
security key or an authenticator app) in the browser; an invited address links on sign-in, and other first links and every re-link ask for confirmation. If Cloudflare enrollment ends in its launcher, reopen the same
private link. Links last 24 hours and are single-use; `/login` remains the server recovery command.
Admins use `/admin onboard-status` to see delivery and linking history; the inviting
admin receives the existing completion DM. Google/MFA screens are outside the
application timeline, so an issued link is not evidence of a browser visit.

## Bans

`/admin ban` records a persistent application ban, revokes credentials and job
authority, removes membership, and queues Cloudflare logout. Role cleanup retries
automatically. `/admin unban` removes the block without restoring access: issue
a fresh `/admin onboard` invitation. `/logout` remains sign-out, while
`/admin offboard` removes eligibility without a persistent ban. Bans are distinct
from Discord server bans and from personal data-erasure requests.

## Full offboarding

The owner can request full offboarding with `/admin offboard` and
`remove_identity:true`. This revokes local credentials/jobs, blocks Access
re-registration, revokes Cloudflare sessions, deletes the specified MFA
registrations, and deletes the Access user. The command requires confirmation;
`/admin onboard-status` shows each step and safe retry errors. Cloudflare does not expose
a documented MFA-list API: supply `mfa_devices` as comma-separated device IDs
from Zero Trust → Users → MFA devices, or `none` only after checking the inventory.
Without this inventory the worker pauses before deleting an existing identity.
It never deletes passkeys or TOTP entries stored on the user's own devices.

Configure `CF_OFFBOARD_GROUP_ID` and `CF_OFFBOARD_APP_IDS`; every allow policy on
those applications must exclude the dedicated **Titus offboarded identities**
group. `CF_INVITED_GROUP_ID` and `CF_INVITED_APP_IDS` name the roster-synced
**Titus invited** group the agent application's allow policy includes; the
control plane keeps it equal to the roster (docs/settings-spa-plan.md). The worker checks that coverage before modifying the group. Use a reserved
`example.invalid` placeholder to keep the otherwise-empty group valid. Group
updates have one service-owned writer; don't edit membership concurrently.
`LINK_CF_CLEANUP_TOKEN_FILE` may override the mounted logout credential for a
separately scoped credential with Access group/user/MFA management permissions.
Owner/admin identities are protected; demote other admins before cleanup.

Cleanup retries survive restarts with bounded backoff. The block persists after
completion. Owner-only `/admin restore` releases it for a new `/admin onboard`
invitation; it restores no membership or credentials and refuses active bans or
unfinished cleanup. Ordinary offboarding and `/logout` do not erase MFA.

## Command visibility

For command visibility, create four dedicated Discord roles with **no server
permissions**, below the bot's role, and configure `DISCORD_COMMAND_*_ROLE` in
`.env.example`. The bot reconciles those roles from the authoritative roster.
After command sync, configure each top-level command in **Server Settings →
Integrations → Titus**: allow the appropriate tier roles (including higher
tiers), deny everyone else, and leave setup/help/personal privacy available.
Restricted commands default to Discord administrators until overrides are set;
runtime Titus checks apply even to Discord administrators.

The container command `python -m app.command_permissions` prints the exact live
permission plan. Its `--apply --bearer-file PATH --backup PATH` mode requires a
private file containing a user-authorized Discord Bearer token with
`applications.commands.permissions.update`; the user needs Manage Server and
Manage Roles. It snapshots current overrides and verifies each write. A bot token
cannot perform these permission updates. Review existing overrides before
deploying renamed commands, since Discord removes overrides for deleted commands.

Rebuild the affected images together before rollout; back up the identity SQLite
database before the tier migration. Verify the command picker with a non-admin
Reader and Operator on both desktop and mobile after applying the overrides.
