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

`/admin onboard user tier email` records the invitation, grants the server role, and sends the
invitee one DM with an **Open setup page** button. The inviting admin gets a private receipt;
nothing is posted in the channel. The setup instructions are on the page, not in Discord.
Give the invitee's Google address: the link then completes on sign-in for that address alone
and any other address is refused. Without it the browser asks the invitee to confirm the
accounts before binding them. If DMs are blocked, the admin asks the invited user to run
`/login` in the server, which gives the same page link privately.

The private receipt and `/admin onboard-status` show a non-secret invitation ID, recipient,
Discord origin, UTC creation/expiry, delivery result and lifecycle state. Reissued invitations
keep their earlier records as superseded. The inviting admin receives a DM naming the Google
account once it is linked. Google/MFA screens are outside the application timeline, so an
issued link is not evidence of a browser visit.

### Onboarding page

The page is a React app (`onboarding-ui/`, built into `nginx/onboarding/`) on its own host,
`ONBOARDING_HOST`. All of its wording is in `onboarding-ui/src/copy.ts`; after a change run
`npm test && npm run build` there and rebuild the `nginx` image.

```mermaid
sequenceDiagram
    participant A as Admin (Discord)
    participant B as Bot
    participant I as Identity service
    participant P as Onboarding page (public)
    participant L as Link host (Cloudflare Access)
    A->>B: /admin onboard
    B->>I: POST /invitations, POST /invite-pages
    I-->>B: page link (secret in the path)
    B-->>P: invitee opens the link from the DM
    P->>I: GET /i/<secret>: cookie set, redirect to /
    P->>I: POST /api/onboarding/link
    I-->>P: single-use /link address
    P->>L: Sign in with Google, second factor
    L->>I: /link binds the accounts
    L-->>P: Continue setup
```

This host is the one public hostname: an invitee has no Cloudflare Access identity yet, so
Access cannot be what admits them. What does is the invitation:

- The bot asks the identity service for a page link for a live, unused invitation. The link
  carries a random secret; the service stores only its hash, on the invitation row, so the
  link stops working when the invitation expires, is revoked or is reissued, and a newer page
  link replaces an older one.
- Opening the link moves the secret into an `HttpOnly`, host-bound cookie and redirects to
  `/`, so it does not stay in the address bar. nginx logs the route, not the secret.
- nginx serves the page's files only when the identity service accepts the cookie
  (`auth_request`); anyone else gets a short "needs an invitation" notice and no page.
- The cookie proves possession of the invitation link and nothing more. Binding a Google
  account still happens only on the Access-protected `/link`, under the same rules as before:
  an invited address links on sign-in, any other first link and every re-link asks for
  confirmation. The page's **Sign in with Google** button requests the same single-use link
  `/login` used to hand out in Discord (same hourly limit), and navigates to it.
- Once linked, the page offers **Connect Google data** when the deployment has both a graph
  resource to consent for (`LINK_BROKER_GRAPH_RESOURCE`) and a Google OAuth client; the
  consent routes refuse without the resource, and the page asks the same check
  (`offered` in `control-plane/src/identity_google.rs`). That consent runs on the link host,
  behind Access.
- While the account is linked the page also shows two links, both to places behind Access:
  **Unlink this account** (step 1) and **Open your tickets** (the Discord step, when
  `LINK_TICKETS_URL` names the tickets page). The session reply carries their addresses
  only in the linked state. Compose derives `LINK_TICKETS_URL` from `AGENT_HOST`. The agent
  host admits anyone on the roster (`control-plane/policies/dashboards.cedar`), and the
  tickets page shows each person their own tickets ([work-items-api.md](work-items-api.md)).
- Unlinking is not something the page can do, for the reason above. The link goes to
  `/unlink` on the link host, where the signed-in Google account sees both accounts and
  confirms. That removes that account's own link exactly as `/logout` does. The invitation
  stays used, so the page then reports the account as unlinked and points to `/login`.

Someone with no live invitation (a re-link after `/logout`, or a deployment with
`LINK_ONBOARDING_URL` unset) gets the single-use link directly from `/login` and the
**Get started** button, as before. Links last 24 hours and are single-use; `/login` remains
the server recovery command. If Cloudflare enrollment ends in its launcher, go back to the
page and press the button again.

To publish the page, add `ONBOARDING_HOST` as a public hostname on the tunnel, pointing at
nginx like the other hosts, with **no** Access application on it. The identity service's
routes for the page and what authenticates each are in the route table in
`control-plane/src/describe.rs`; nginx's side is the `@ONBOARDING_HOST@` server in
`nginx/nginx.conf`.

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
