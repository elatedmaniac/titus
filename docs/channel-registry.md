# Channel registry

Where the Discord bot answers, and where Python runs without an approval card. Until
2026-10-17 this was the env pair `DISCORD_ALLOWED_CHANNELS` / `DISCORD_EXEC_CHANNELS`,
frozen at bot start. It is now a table in the control plane's identity database,
changed in-band by admins and picked up by the bot without a restart, the same way the
principals roster already works.

## Shape

```mermaid
flowchart LR
    A["/admin channel register #ch exec label"] -->|"PUT /channels/{id}<br/>workload token + admin link token"| CP[control plane<br/>allowed_channel table<br/>audit row]
    CP -->|render on commit| F["/roster/channels<br/>(shared volume, bot mounts :ro)"]
    F -->|mtime cache, last-known-good| B[bot app/channels.py<br/>allowed(), exec_allowed()]
    B --> G[gate: message, slash commands, exec_preapproved]
    S[DISCORD_ALLOWED_CHANNELS<br/>DISCORD_EXEC_CHANNELS] -. seed, first start only .-> CP
    S -. fallback until the file exists .-> B
```

- **Table** `allowed_channel(channel_id PK, label, exec 0|1, registered_by, since)` in
  `bindings.sqlite`, next to `auth_principals`. Every change writes an `audit` row
  (`channel` / `channel-remove`) naming the admin.
- **Seed.** On first start the control plane copies `LINK_ALLOWED_CHANNELS` and
  `LINK_EXEC_CHANNELS` (compose maps both from the `DISCORD_*` variables) into the
  table once and marks `auth_state.channels_initialized`. After that the env values
  are ignored by the control plane, exactly like `LINK_PRINCIPALS`. An exec channel
  that is not also allowed, or a non-snowflake, refuses the seed and the service does
  not start.
- **Rendered file** `/roster/channels`, one line per channel:
  `<snowflake> chat|exec  # label`. Written atomically beside `/roster/principals` on
  every identity publish. The bot re-reads on mtime change and keeps the last good
  parse if a render is malformed; until the file exists it uses its own
  `DISCORD_ALLOWED_CHANNELS` seed.
- **Threads** inherit from their parent: the registry holds root channels, and the
  gate resolves a thread to its parent before the lookup (`_root_channel_id`).

## Adding a channel

1. In Discord, as an admin (admin tier in the roster, in the configured guild), run
   `/admin channel action:register channel:#new-channel` — or run it inside the channel and
   leave `channel` empty. Add `exec:True` only if Python should run there without an
   approval card; add `label:` for the listing.
2. The bot resolves your identity, mints a link token for you, and calls
   `PUT /channels/{id}` on the control plane. The control plane checks the token
   belongs to an admin, upserts the row, writes the audit entry, and re-renders
   `/roster/channels` before the response returns.
3. The reply (ephemeral) says `registered` or `updated` and the mode. The bot's next
   message in that channel passes the gate: `channels.allowed()` sees the new mtime.
   No restart, no `.env` change, no redeploy.
4. `/admin channel action:list` shows the live registry and whether it came from the rendered
   file or the env seed (the latter means the control plane has not published yet).
5. `/admin channel action:unregister` removes a channel. The last registered channel cannot
   be removed from Discord; register another first.

The bot's Discord permissions are separate: it still needs **View Channel**, **Send
Messages**, **Read Message History** and (for research threads) **Create Public
Threads** in the new channel. Registering a channel the bot cannot read registers it
and does nothing else.

## Bootstrap and recovery

- A fresh deployment still sets `DISCORD_ALLOWED_CHANNELS` (required, non-empty): it
  is the seed for the control plane and the bot's fallback before the first render.
- If the control plane is down, the bot keeps serving the last rendered file; new
  registrations wait. If the roster volume is lost, the control plane re-renders on
  its next publish (any identity write) or restart.
- To rebuild the registry from scratch, delete the `allowed_channel` rows and the
  `channels_initialized` key from `auth_state`, set the env seed, restart the control
  plane.
