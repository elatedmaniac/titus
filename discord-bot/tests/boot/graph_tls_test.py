"""The bot's Neo4j drivers verify the server they connect to (docs/encryption.md): the
congress graph and the Offshore Leaks graph are dialled over TLS with the project CA as the
only trust, and a URL that asks for less is refused before a connection is tried."""

from _check import check, check_true, section, summary  # noqa: E402

import asyncio
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import neo4j  # noqa: E402

from app import bolt, congress_graph, tools  # noqa: E402
from app.config import settings  # noqa: E402

WEAKER = (
    "bolt://offshore-graph:7687",  # plaintext
    "neo4j://offshore-graph:7687",
    "bolt+ssc://offshore-graph:7687",  # encrypted, any certificate accepted
    "neo4j+ssc://offshore-graph:7687",
    "offshore-graph:7687",
    "bolt+s://",
    "",
)


def asked_of(opened: MagicMock) -> tuple[str, dict]:
    return opened.call_args.args[0], opened.call_args.kwargs


def verified(label: str, opened: MagicMock, host: str) -> None:
    url, asked = asked_of(opened)
    check(f"{label}: the server dialled is the one configured", url, f"bolt://{host}:7687")
    check(f"{label}: the connection is encrypted", asked.get("encrypted"), True)
    trust = asked.get("trusted_certificates")
    check_true(f"{label}: a named CA is the only trust", isinstance(trust, neo4j.TrustCustomCAs))
    check(f"{label}: and it is the project CA", list(trust.certs), [settings.bolt_ca])
    check_true(f"{label}: no TLS context of its own", "ssl_context" not in asked)


def congress():
    opened = MagicMock()
    with (
        patch.object(congress_graph, "_driver", None),
        patch.object(settings, "congress_graph_url", "bolt+s://congress-graph:7687"),
        patch.object(settings, "congress_graph_password", "unused"),
        patch.object(neo4j.AsyncGraphDatabase, "driver", opened),
    ):
        congress_graph._get_driver()
    verified("congress graph", opened, "congress-graph")


def offshore():
    opened = MagicMock()
    with (
        patch.object(tools, "_offshore_driver", None),
        patch.object(settings, "offshore_graph_url", "bolt+s://offshore-graph:7687"),
        patch.object(settings, "offshore_graph_password", "unused"),
        patch.object(neo4j.AsyncGraphDatabase, "driver", opened),
    ):
        asyncio.run(tools._offshore_read("RETURN 1", {}))
    verified("offshore graph", opened, "offshore-graph")


def weaker_is_refused():
    for url in WEAKER:
        opened = MagicMock()
        with patch.object(neo4j.AsyncGraphDatabase, "driver", opened):
            try:
                bolt.driver(url, "unused")
                refused = False
            except ValueError as exc:
                refused = "unused" not in str(exc)
        check_true(
            f"refused, and no driver made: {url or '(empty)'}", refused and not opened.called
        )
    # The tool reports a refusal as a failure of the graph, without trying the network.
    opened = MagicMock()
    with (
        patch.object(tools, "_offshore_driver", None),
        patch.object(settings, "offshore_graph_url", "bolt://offshore-graph:7687"),
        patch.object(settings, "offshore_graph_password", "unused"),
        patch.object(neo4j.AsyncGraphDatabase, "driver", opened),
    ):
        answer = asyncio.run(tools._offshore_read("RETURN 1", {}))
    check_true("offshore tool: a plaintext URL is a failure", isinstance(answer, tools.Failure))
    check_true("offshore tool: and nothing was dialled", not opened.called)
    with (
        patch.object(congress_graph, "_driver", None),
        patch.object(settings, "congress_store", True),
        patch.object(settings, "congress_graph_url", "bolt://congress-graph:7687"),
        patch.object(settings, "congress_graph_password", "unused"),
        patch.object(neo4j.AsyncGraphDatabase, "driver", opened),
    ):
        template = next(iter(congress_graph.TEMPLATES))
        rows = asyncio.run(congress_graph.run(template))
    check("congress graph: a plaintext URL is 'unavailable'", rows, None)
    check_true("congress graph: and nothing was dialled", not opened.called)


def shipped_settings():
    config = yaml.safe_load(Path("/app/config.yaml").read_text())
    for key, host in (
        ("offshore_graph_url", "offshore-graph"),
        ("congress_graph_url", "congress-graph"),
    ):
        check(f"config.yaml {key}", config.get(key), f"bolt+s://{host}:7687")
        check(f"config.yaml {key} is accepted", bolt.verified(config[key]), config[key])
    check("the CA is the published certificate", settings.bolt_ca, "/certs/ca.crt")


section(congress)
section(offshore)
section(weaker_is_refused)
section(shipped_settings)
raise SystemExit(summary())
