"""The query-API adapter class: one bounded HTTPS request (plus pages) per fetch, built
from a `SourceSpec`, through the same pinned transport as dataset downloads. Returns
records; staging them as a session asset with a receipt is the tool's job."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
from typing import Any
from urllib.parse import urlencode

import httpx

from . import credential_egress, data_sources
from .source_specs import Operation, SourceSpec


class SourceError(ValueError):
    """A refusal the model can act on (bad parameter, rate limit, provider error)."""


def _coerce(name: str, param, value: Any) -> str:
    if param.type == "integer":
        if isinstance(value, bool) or not re.fullmatch(r"-?\d+", str(value).strip()):
            raise SourceError(f"{name} must be an integer.")
        value = int(str(value).strip())
    elif param.type == "number":
        try:
            value = float(value)
        except (TypeError, ValueError):
            raise SourceError(f"{name} must be a number.") from None
    elif param.type == "boolean":
        if str(value).lower() not in {"true", "false"}:
            raise SourceError(f"{name} must be true or false.")
        value = str(value).lower()
    text = str(value).strip()
    if not text or len(text) > 300 or any(ord(c) < 32 for c in text):
        raise SourceError(f"{name} is empty or too long.")
    if param.enum and text not in param.enum:
        raise SourceError(f"{name} must be one of {', '.join(param.enum)}.")
    if param.pattern and not re.fullmatch(param.pattern, text):
        raise SourceError(f"{name} does not match the expected form ({param.description}).")
    return text


def arguments(op: Operation, params: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Validated (path values, query values) for one operation; unknown names refuse."""
    if not isinstance(params, dict):
        raise SourceError("params must be an object of parameter names to values.")
    unknown = sorted(set(params) - set(op.params))
    if unknown:
        raise SourceError(
            f"Unknown parameter(s) {', '.join(unknown)}; this operation takes "
            f"{', '.join(op.params)}."
        )
    path: dict[str, str] = {}
    query: dict[str, str] = {}
    for name, param in op.params.items():
        value = params.get(name, param.default)
        if value is None or value == "":
            if param.required:
                raise SourceError(f"{name} is required: {param.description}")
            continue
        (path if param.in_ == "path" else query)[name] = _coerce(name, param, value)
    for name, value in op.fixed.items():
        (path if f"{{{name}}}" in op.path else query).setdefault(name, value)
    return path, query


def url_for(
    spec: SourceSpec, op: Operation, params: dict[str, Any], token: str | None = None
) -> str:
    """`token` is the key this fetch runs under (`credential`); None means the operator's."""
    token = spec.auth.token() if token is None else token
    path_values, query = arguments(op, params)
    path = op.path
    for name, value in path_values.items():
        path = path.replace(f"{{{name}}}", value)
    if spec.auth.kind == "query" and token:
        query[spec.auth.name] = token
    return spec.endpoint(token).rstrip("/") + path + ("?" + urlencode(query) if query else "")


async def credential(spec: SourceSpec) -> str:
    """The key a fetch of `spec` runs under: the person's own (`source:<id>`), else the
    operator's from the environment, else "". Only ever sent to `spec.hosts` (url_for)."""
    from . import user_credentials

    if spec.auth.kind == "none":
        return ""
    return await user_credentials.get(spec.credential_name()) or spec.auth.token()


def headers_for(spec: SourceSpec, token: str | None = None) -> dict[str, str]:
    token = spec.auth.token() if token is None else token
    if not token:
        return {}
    if spec.auth.kind == "header":
        return {spec.auth.name: token}
    if spec.auth.kind == "bearer":
        return {"Authorization": "Bearer " + token}
    return {}


def _dig(body: Any, path: str) -> Any:
    for part in [p for p in path.split(".") if p]:
        if isinstance(body, dict):
            body = body.get(part)
        else:
            return None
    return body


def error_in(op: Operation, raw: bytes) -> str:
    """The source's own error message from a JSON body, if the spec says where it is."""
    try:
        body = json.loads(raw)
    except ValueError:
        return ""
    for path in op.response.error_paths():
        if path and (message := _dig(body, path)):
            return str(message)[:200]
    return ""


def records_of(op: Operation, raw: bytes) -> list[dict[str, Any]]:
    if op.response.format == "csv":
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8", "replace")))
        return [dict(r) for r in reader]
    try:
        body = json.loads(raw)
    except ValueError:
        raise SourceError("The source returned something other than JSON.") from None
    if message := error_in(op, raw):
        raise SourceError(f"The source refused the query: {message}")
    rows = _dig(body, op.response.records) if op.response.records else body
    if rows is None:
        rows = []
    if isinstance(rows, dict) and op.response.single:
        rows = [rows]  # the spec says this operation returns one record
    if not isinstance(rows, list):
        raise SourceError("The source's records were not a list.")
    return [r for r in rows if isinstance(r, dict)]


def dig(row: dict[str, Any], path: str) -> Any:
    """A column of a row, by name or dotted path into a nested record."""
    return row.get(path) if path in row else _dig(row, path)


def project(op: Operation, rows: list[dict[str, Any]]) -> tuple[list[str], list[list[Any]]]:
    columns = op.columns or sorted({k for r in rows[:50] for k in r})
    return columns, [[r.get(c) for c in columns] for r in rows]


def to_csv(columns: list[str], rows: list[list[Any]]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    writer.writerows(rows)
    return out.getvalue().encode()


REPORTED = {200, 400, 404, 422, 429}


class RateLimited(SourceError):
    pass


_keyed = credential_egress.client(follow_redirects=False)


async def _get_keyed(spec: SourceSpec, op: Operation, url: str, token: str) -> bytes:
    """One page under the person's own key: `token` is a placeholder, and the request leaves
    through the control plane, which sends it only to the hosts the key was stored with."""
    data_sources.check_url(spec.id, url)
    headers = {"User-Agent": "strands-agents-data/1.0", **headers_for(spec, token)}
    try:
        # The URL is the spec's own endpoint (url_for), checked against its hosts above.
        # nosemgrep: project.python.httpx-url-not-fixed
        r = await _keyed.get(url, headers=headers, timeout=spec.limits.seconds)
    except credential_egress.Refused as exc:
        raise SourceError(f"The source could not be asked under your key: {exc}.") from None
    except httpx.HTTPError as exc:
        raise SourceError(f"The source is unreachable ({exc}).") from None
    if r.status_code == 429:
        raise RateLimited(
            "The source is rate limiting (HTTP 429); wait a minute before the next call."
        )
    if len(r.content) > spec.limits.bytes:
        raise SourceError("The response exceeds the source's byte limit; narrow it.")
    if r.status_code not in REPORTED:
        raise SourceError(f"The source refused the query: HTTP {r.status_code}")
    if r.status_code != 200:
        message = error_in(op, r.content) or f"HTTP {r.status_code}"
        raise SourceError(f"The source refused the query: {message}")
    return r.content


async def _get(spec: SourceSpec, op: Operation, url: str, token: str = "") -> bytes:
    if credential_egress.owner(token):
        return await _get_keyed(spec, op, url, token)
    data = bytearray()
    async with (
        asyncio.timeout(spec.limits.seconds),
        data_sources.response(
            spec.id, url, headers=headers_for(spec, token), statuses=REPORTED
        ) as r,
    ):
        if r.status_code == 429:
            raise RateLimited(
                "The source is rate limiting (HTTP 429); wait a minute before the next call."
            )
        async for chunk in r.aiter_raw():
            data.extend(chunk)
            if len(data) > spec.limits.bytes:
                raise SourceError("The response exceeds the source's byte limit; narrow it.")
        if r.status_code != 200:
            message = error_in(op, bytes(data)) or f"HTTP {r.status_code}"
            raise SourceError(f"The source refused the query: {message}")
    return bytes(data)


async def _pages(
    spec: SourceSpec, op: Operation, url: str, room: int, token: str = ""
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    page = op.response.page or {}
    for number in range(1, int(page.get("max", 1)) + 1):
        target = url
        if page:
            target += ("&" if "?" in url else "?") + urlencode({page["param"]: number})
        got = records_of(op, await _get(spec, op, target, token))
        rows.extend(got)
        if len(rows) >= room:
            return rows[:room]
        if not page or len(got) < int(page.get("size", 0)):
            break
    return rows


async def fetch(spec: SourceSpec, operation: str, params: dict[str, Any]) -> dict[str, Any]:
    """Rows for one operation: paged while the spec says so, split over several calls
    when the spec says the source takes one value of a parameter at a time, never past
    `limits.rows`. A rate limit mid-way returns what was fetched with a warning."""
    op = spec.operations.get(operation)
    if op is None:
        raise SourceError(
            f"{spec.id} has no operation {operation!r}; it offers {', '.join(spec.operations)}."
        )
    params = dict(params) if isinstance(params, dict) else params
    token = await credential(spec)  # the person's own key first, then the operator's
    batches: list[dict[str, Any]] = [params]
    split = op.split
    if split and isinstance(params, dict) and params.get(split.param):
        values = [v.strip() for v in str(params[split.param]).split(",") if v.strip()]
        per = split.keyed_per_call if (split.keyed_per_call and token) else split.per_call
        if per and len(values) > per:
            groups = [values[i : i + per] for i in range(0, len(values), per)]
            if len(groups) > split.max_calls:
                raise SourceError(
                    f"{split.param} lists {len(values)} values; at most "
                    f"{split.max_calls * per} per fetch ({per} per call)."
                )
            batches = [{**params, split.param: ",".join(g)} for g in groups]
    urls = [url_for(spec, op, b, token) for b in batches]  # every batch validated before any call
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for index, url in enumerate(urls):
        if index and split:
            await asyncio.sleep(split.gap_seconds)
        try:
            rows.extend(await _pages(spec, op, url, spec.limits.rows - len(rows), token))
        except RateLimited as exc:
            if not rows:
                raise
            done = ",".join(b[split.param] for b in batches[:index]) if split else ""
            warnings.append(
                f"Rate limited after {done}; the remaining values were not fetched. {exc}"
            )
            break
        if len(rows) >= spec.limits.rows:
            warnings.append(f"Row limit {spec.limits.rows} reached; narrow the query for the rest.")
            break
    columns, table = project(op, rows)
    shown = urls[0].split("?")[0]  # never echo a query token
    return {
        "url": urls[0],
        "shown_url": shown,
        "columns": columns,
        "rows": table,
        "records": rows,  # the rows as fetched, for the facts the operation records
        "count": len(table),
        "calls": len(urls),
        "warnings": warnings,
    }
