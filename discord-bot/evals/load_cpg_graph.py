"""Load the Joern code-property-graph records into an owned managed graph.

Thin wrapper over evals.load_graph_records: the CPG record sets (methods, calls,
flows) and their import targets live here; staging, planning, executing and
cleaning are the generic steps. Run inside the bot with AGENT_TOKENS
(scripts/test.sh cpg-graph stage | plan --graph ID | execute --graph ID --plan ID | clean).
The graph itself is created in Discord (graph_create needs approval).
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from evals import load_graph_records

RECORDS = ("methods", "calls", "flows")

TARGETS = {
    "methods": {
        "graph": {
            "nodes": [
                {
                    "label": "Method",
                    "key": "id",
                    "properties": {
                        "name": "name",
                        "file": "file",
                        "line": "line",
                        "params": "params",
                        "service": "service",
                        "entry": "entry",
                        "route": "route",
                        "authed": "authed",
                        "auth_how": "auth_how",
                        "tier": "tier",
                    },
                }
            ]
        }
    },
    "calls": {
        "graph": {
            "nodes": [
                {"label": "Method", "key": "from"},
                {"label": "Method", "key": "to"},
            ],
            "relationships": [
                {
                    "type": "CALLS",
                    "from": {"label": "Method", "source": "from"},
                    "to": {"label": "Method", "source": "to"},
                    "properties": {"line": "line"},
                }
            ],
        }
    },
    "flows": {
        "graph": {
            "nodes": [
                {"label": "Method", "key": "from"},
                {"label": "Method", "key": "to"},
            ],
            "relationships": [
                {
                    "type": "FLOWS",
                    "from": {"label": "Method", "source": "from"},
                    "to": {"label": "Method", "source": "to"},
                    "properties": {
                        "origin": "origin",
                        "param": "param",
                        "sink_class": "sink_class",
                        "sink_line": "sink_line",
                        "sink": "sink",
                        "sanitized": "sanitized",
                        "interprocedural": "interprocedural",
                        "path": "path",
                    },
                }
            ],
        }
    },
}


def main() -> int:
    argv = sys.argv[1:]
    if "--records" not in argv:
        argv += ["--records", "/tmp/cpg-graph"]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"order": list(RECORDS), "prefix": "cpg", "targets": TARGETS}, fh)
        targets = Path(fh.name)
    try:
        return load_graph_records.main(argv + ["--targets", str(targets)])
    finally:
        targets.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
