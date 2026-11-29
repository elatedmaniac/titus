# Setup and configuration

<!-- kind: runbook -->

What a host needs before the stack starts, the order to configure it in, and where each kind
of setting lives. The services this starts are listed in [SYSTEM.md](SYSTEM.md).

## Local setup

You need Linux, Docker with Compose/BuildKit named-context support, a compatible
GPU/runtime for the selected inference profile, and gVisor for execution workers.
Deployment also requires your own Discord application, Google/Cloudflare identity
configuration, hostnames, and credentials. Review deployment-specific values in
Compose, nginx and helper scripts before using another environment.

The nginx build pulls a pinned Docker Hardened Image from `dhi.io`; use
`docker login dhi.io` if registry authentication is required.

1. Review `.env.example` and create an ignored local `.env` for your settings.
2. Review `.envrc`; it loads local settings and credentials from `pass strands/`.
   If using direnv, authorize the reviewed loader with `direnv allow`. Do not
   shell-source `.env`; it is configuration data.
3. Configure required credentials, file-mounted secrets, identity audiences and
   container runtimes before starting services. Do not commit live settings.
4. Install pre-commit and run `pre-commit install` in each clone.

```sh
docker compose --profile discord up --build -d
python scripts/stack.py status
docker compose logs -f discord-bot
```

The `discord` profile is required for both the bot and identity service.
`python scripts/stack.py groups` lists grouped operations. Compose resource names
and the `pass strands/` namespace retain their existing names independently of
this repository's name.

The optional remote MCP listener and agent execution are independently disabled
by default. Configure a dedicated Access audience and validate OAuth before
enabling `DISCORD_AGENT_API_ENABLED` or `DISCORD_AGENT_EXECUTION_ENABLED`.

Corpus files can be checked against VirusTotal by SHA-256 before they are parsed
(off by default; hash lookups only, file bytes are never sent). Install the key
with `python3 scripts/virustotal-api-key.py`, set `INGEST_VT_SCANNING=monitor` to
observe, then `enforce` to gate: malicious files are quarantined, unknown binaries
are held for the corpus curator, and every release or denial is audited. Modes,
free-tier quota behaviour and the curator runbook are in
`docs/virustotal-scanning.md`.

## Where settings and credentials live

People's own third-party API keys (SerpApi, QuiverQuant, Tavily, FRED, api.data.gov, LDA and
keyed YAML sources) are registered with `/keys set` or the VS Code command and sealed in the
control plane; see [docs/byok.md](byok.md). `.envrc` exports the `pass` entries and four
host-side values only; Compose reads `.env` itself.

`config/pass-entries.txt` names credentials loaded by `.envrc`; unused entries
are not automatically exported. Run `python scripts/audit-configuration.py` for
a values-free inventory of `.env`/`pass` names and repository references.
References alone do not prove runtime use; optional scripts and local skills can
also consume credentials. Do not delete keys merely because they have no Compose
reference.
