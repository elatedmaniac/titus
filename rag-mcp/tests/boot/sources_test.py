"""A URL is treated as arXiv's by its host, never by containing the text "arxiv.org"."""

import sys

from _check import check, summary

from app import sources

for url, expected in (
    ("https://arxiv.org/abs/2403.04651", "2403.04651"),
    ("https://arxiv.org/pdf/2403.04651v2", "2403.04651"),
    ("https://export.arxiv.org/abs/2403.04651", "2403.04651"),
    ("HTTPS://ARXIV.ORG/abs/2403.04651", "2403.04651"),
    # Elsewhere, however much the address looks the part.
    ("https://arxiv.org.example.com/abs/2403.04651", None),
    ("https://notarxiv.org/abs/2403.04651", None),
    ("https://example.com/arxiv.org/abs/2403.04651", None),
    ("https://example.com/?next=https://arxiv.org/abs/2403.04651", None),
    ("https://arxiv.org@example.com/abs/2403.04651", None),
    # On arXiv with no paper id in it: an ordinary URL.
    ("https://arxiv.org/help/api", None),
    ("not a url", None),
    ("http://[bad/abs/2403.04651", None),
):
    check(url, sources.arxiv_id_of_url(url), expected)

sys.exit(summary())
