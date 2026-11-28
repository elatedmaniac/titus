"""How the boot suites run."""

import json
from pathlib import Path

# Suites see a valid, empty revocation projection; an unset path is refused.
_REVOCATIONS = Path("/tmp/selftest-revocations/revocations.json")
_REVOCATIONS.parent.mkdir(parents=True, exist_ok=True)
_REVOCATIONS.write_text(json.dumps({"version": 1, "cutoffs": {}, "job_cutoffs": {}}))

PREFIX = "DISCORD_"
OVERLAY = {
    # Suites run from the code defaults in app/config.py, not the deployment's config.yaml
    # (its rollout gates would change what the suites assert); config_file_test opens it.
    "DISCORD_CONFIG_FILE": "/tmp/selftest/no-config.yaml",
    "DISCORD_TASK_GRANTS_REQUIRED": "false",
    "AUTH_REVOCATIONS_FILE": str(_REVOCATIONS),
    "DISCORD_BOT_TOKEN": "t-00000000000000000000000000000000",
    "DISCORD_APPLICATION_ID": "123",
    "DISCORD_GUILD_ID": "1",
    "DISCORD_ALLOWED_CHANNELS": "1",
    "DISCORD_REQUIRED_ROLE": "1",
    "DISCORD_LINK_INTERNAL_TOKEN": "xxxxxxxxxxxxxxxx",
    "DISCORD_LINK_URL": "https://discord-link:8110",
    "DISCORD_AUTHORIZED_EMAILS": "eval@example.com",
    "DISCORD_PRINCIPALS": (
        "eval@example.com admin\n"
        # The long-standing fabricated identity in reliability/interrupt/identity_header.
        "max@x.io admin\n"
        "boss@example.com admin\n"
        "op@example.com operator\n"
        "contrib@example.com operator\n"
        "reader@example.com reader"
    ),
    "DISCORD_PRINCIPALS_FILE": "/tmp/selftest/no-roster",
    # Likewise the channel registry: suites gate on the env seed above, not the live render.
    "DISCORD_CHANNELS_FILE": "/tmp/selftest/no-channels",
    "DISCORD_MODEL_API_KEY": "unused",
    "DISCORD_MODEL_BASE_URL": "https://llama-cpp:8000/v1",
    "DISCORD_DOCLING_URL": "http://docling-ingest:8090",
    "DISCORD_DS_KERNEL_URL": "http://ds-kernel:8100",
    "DISCORD_BINARY_ANALYSIS_URL": "http://binary-analysis:8130",
    "DISCORD_FILE_VAULT_URL": "http://file-vault:8140",
    # The deployment's own hosts are set in its environment; suites use the placeholders.
    "DISCORD_SITE_ORIGIN": "https://agent.example.com",
    "DISCORD_TICKETS_URL": "https://agent.example.com/tickets/",
    "DISCORD_ARTIFACTS_URL": "https://dashboards.example.com/artifacts",
    "DISCORD_ACCESS_LAUNCHER_URL": "https://yourteam.cloudflareaccess.com/AddMfaDevice",
    "DISCORD_SANCTIONS_URL": "http://sanctions-yente:8000",
    "DISCORD_TAVILY_API_KEY": "unused",
    # Suites script the model calling specific tools, so every tool is offered up front;
    # tool_surface_test exercises the tiered surface explicitly.
    "DISCORD_TOOL_SURFACE": "flat",
    "DISCORD_UPSTREAM_CACHE_PATH": "/tmp/selftest-discord/{suite}/upstream-cache.db",
    # Metered providers run on a person's own key in production (docs/byok.md); suites
    # script them with an operator key under this gate.
    "DISCORD_METERED_OPERATOR_KEYS": "true",
    "DISCORD_QUIVERQUANT_API_KEY": "unused",
    "DISCORD_FRED_API_KEY": "unused",
    "DISCORD_SERP_API_KEY": "unused",
    "DISCORD_OFFSHORE_GRAPH_URL": "bolt+s://offshore-graph:7687",
    "DISCORD_OFFSHORE_GRAPH_PASSWORD": "unused",
    "DISCORD_BROWSER_MCP_URL": "http://playwright-mcp:8931/mcp",
    "DISCORD_FEED_DB_PATH": "/tmp/selftest-discord/{suite}/feeds.db",
    "DISCORD_GRAPH_PROVISIONER_URL": "http://rag-provisioner:8120",
    "DISCORD_GRAPH_BROKER_URL": "https://data-broker:8113",
}
