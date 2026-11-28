#!/usr/bin/env python3
"""Control-plane import `target` shapes for the research-graph record sets.

Each record set from extract.py loads through one import plan. Node maps sit on
both endpoints of every relationship so an edge never fails for a missing node,
and re-runs upsert (import ids are UUIDv5 of plan digest and row).

usage: import_targets.py [--write targets.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DOCUMENT = {"label": "Document", "key": "doc_id"}

TARGETS = {
    "documents": {
        "graph": {
            "nodes": [
                {
                    "label": "Document",
                    "key": "doc_id",
                    "properties": {
                        "title": "title",
                        "url": "url",
                        "source_name": "source_name",
                        "content_type": "content_type",
                        "published_at": "published_at",
                        "ingested_at": "ingested_at",
                        "pages": "pages",
                        "chunks": "chunks",
                        "via": "via",
                        "version": "version",
                    },
                },
                {"label": "Source", "key": "source_key", "properties": {"name": "source_name"}},
            ],
            "relationships": [
                {
                    "type": "FROM_SOURCE",
                    "from": {"label": "Document", "source": "doc_id"},
                    "to": {"label": "Source", "source": "source_key"},
                }
            ],
        }
    },
    "sources": {
        "graph": {
            "nodes": [
                {"label": "Source", "key": "key", "properties": {"name": "name", "kind": "kind"}}
            ]
        }
    },
    "entities": {
        "graph": {
            "nodes": [
                {"label": "Entity", "key": "id", "properties": {"kind": "kind", "label": "label"}}
            ]
        }
    },
    "mentions": {
        "graph": {
            "nodes": [DOCUMENT, {"label": "Entity", "key": "entity_id"}],
            "relationships": [
                {
                    "type": "MENTIONS",
                    "from": {"label": "Document", "source": "doc_id"},
                    "to": {"label": "Entity", "source": "entity_id"},
                    "properties": {
                        "count": "count",
                        "pages": "pages",
                        "first_offset": "first_offset",
                        "kind": "kind",
                    },
                }
            ],
        }
    },
    "topics": {
        "graph": {
            "nodes": [
                {
                    "label": "Topic",
                    "key": "id",
                    "properties": {"label": "label", "method": "method", "size": "size"},
                }
            ]
        }
    },
    "about": {
        "graph": {
            "nodes": [DOCUMENT, {"label": "Topic", "key": "topic_id"}],
            "relationships": [
                {
                    "type": "ABOUT",
                    "from": {"label": "Document", "source": "doc_id"},
                    "to": {"label": "Topic", "source": "topic_id"},
                    "properties": {"weight": "weight", "hits": "hits", "method": "method"},
                }
            ],
        }
    },
    "related": {
        "graph": {
            "nodes": [{"label": "Document", "key": "from"}, {"label": "Document", "key": "to"}],
            "relationships": [
                {
                    "type": "RELATED_TO",
                    "from": {"label": "Document", "source": "from"},
                    "to": {"label": "Document", "source": "to"},
                    "properties": {"basis": "basis", "score": "score", "shared": "shared"},
                }
            ],
        }
    },
    "cites": {
        "graph": {
            "nodes": [DOCUMENT, {"label": "Entity", "key": "entity_id"}],
            "relationships": [
                {
                    "type": "CITES",
                    "from": {"label": "Document", "source": "doc_id"},
                    "to": {"label": "Entity", "source": "entity_id"},
                    "properties": {"ref": "ref"},
                }
            ],
        }
    },
}

# Load order: nodes before the edges that reference them.
ORDER = ["documents", "sources", "entities", "mentions", "cites", "topics", "about", "related"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", type=Path, default=Path(__file__).resolve().parent / "targets.json")
    a = ap.parse_args()
    a.write.write_text(
        json.dumps(
            {"order": ORDER, "prefix": "research", "targets": TARGETS}, indent=2, sort_keys=True
        )
        + "\n"
    )
    print(f"wrote {a.write} ({len(TARGETS)} record sets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
