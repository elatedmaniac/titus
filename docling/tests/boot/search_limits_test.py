"""Search budgets reject before embedding; schema and output limits are bounded."""

from _check import expect, summary  # noqa: E402

from unittest.mock import patch
from fastapi import HTTPException
from pydantic import ValidationError
from app import main
from app.schemas import SearchRequest
from beepboop_security.admission import Admission

for kwargs in [
    {"query": "x" * 8193},
    {"query": "x", "tags": ["t"] * 101},
    {"query": "x", "doc_ids": ["x" * 257]},
    {"query": "x", "score_threshold": float("nan")},
]:
    try:
        SearchRequest(**kwargs)
    except ValidationError:
        pass
    else:
        raise AssertionError("oversized/invalid search accepted")
gate = Admission(total=2, per_user=1, starts=3)
with (
    patch.object(main, "_search_admission", gate),
    patch.object(main, "_search", return_value="ok") as downstream,
):
    with gate.admit("alice"):
        try:
            main.search(SearchRequest(query="x"), None, None, "alice")
        except HTTPException as exc:
            expect(exc.status_code == 429 and exc.headers["Retry-After"] == "1")
        else:
            raise AssertionError("excess search reached embedding")
        downstream.assert_not_called()
        expect(main.search(SearchRequest(query="x"), None, None, "bob") == "ok")
    expect(main.search(SearchRequest(query="x"), None, None, "alice") == "ok")
raise SystemExit(summary())
