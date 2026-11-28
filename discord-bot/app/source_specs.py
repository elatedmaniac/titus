"""Declarative data sources: one YAML file per source under `sources/`, validated here.

A spec says where a source lives, how to authenticate, what operations it offers with
which parameters, and how to read the response. The adapter classes (`query_api`
today) do the work; adding a source is adding a file, not code. Secrets are never in
the file: `auth.secret` names an environment variable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import os
from pathlib import Path
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator
import yaml

SOURCES_DIR = Path(__file__).resolve().parent.parent / "sources"
CLASSES = ("query_api",)


class Param(BaseModel):
    type: Literal["string", "integer", "number", "boolean"] = "string"
    description: str = ""
    required: bool = False
    default: str | int | float | bool | None = None
    enum: list[str] | None = None
    pattern: str | None = None
    in_: Literal["query", "path"] = Field("query", alias="in")

    model_config = {"populate_by_name": True}


class ResponseSpec(BaseModel):
    format: Literal["json", "csv"] = "json"
    records: str = ""  # dotted path to the list of records in a JSON body ("" = the body)
    error: str | list[str] = ""  # dotted path(s) to an error message, if the body carries one
    page: dict[str, Any] | None = None  # {param, size, max}
    # The records path holds one object (an organisation by id), read as a one-row table.
    # Off by default: an object where a list belongs is a wrong path or an error body.
    single: bool = False

    def error_paths(self) -> list[str]:
        return [self.error] if isinstance(self.error, str) else list(self.error)


class Split(BaseModel):
    """Loop one comma-separated parameter over several calls (a source that takes one
    period per request): `per_call` values each time, `gap_seconds` between calls,
    `keyed_per_call` once a key is configured (0 = send the whole list at once)."""

    param: str
    per_call: int = Field(1, ge=1, le=50)
    keyed_per_call: int = Field(0, ge=0, le=50)
    gap_seconds: float = Field(1.0, ge=0, le=30)
    max_calls: int = Field(12, ge=1, le=100)


PREDICATE = r"^[a-z][a-z0-9_]{2,40}$"
ARGUMENT = r"^[a-z][a-z0-9_]{0,30}$"


class FactSpec(BaseModel):
    """A ground fact an operation records from each row, for the research brief and the
    claims checker (app/reasoning.py). `args` maps argument names, in order, to the row's
    columns (dotted paths into a nested record); `kinds` gives each argument's kind
    (app/kinds.py: entity, text, date, money, count, ...), which reads the value into its
    canonical form on both sides of a check. `single` is the argument that has one value for
    the others (a revenue for one organisation and period), so another value for it is a
    contradiction. `prefix` puts an id into its source's form (`ein:` before an EIN).
    `as_of` names the column holding the source's own date for the row. A fact whose
    predicate the core vocabulary defines (`name`, `alias`) records into it, with the
    core's meaning and kinds: the core is read-only and wins."""

    meaning: str = ""
    cues: str = ""  # words that cue the predicate in a sentence (a regex), evidence for a reading
    args: dict[str, str] = Field(min_length=1)
    kinds: dict[str, str] = Field(default_factory=dict)
    single: str | None = None
    optional: list[str] = Field(default_factory=list)
    prefix: dict[str, str] = Field(default_factory=dict)
    as_of: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> FactSpec:
        for a in self.args:
            if not re.fullmatch(ARGUMENT, a):
                raise ValueError(f"argument name {a!r}")
        single: set[str] = {self.single} if self.single is not None else set()
        extra = set(self.kinds) | set(self.optional) | set(self.prefix) | single
        if unknown := extra - set(self.args):
            raise ValueError(f"not an argument: {', '.join(sorted(unknown))}")
        if self.single in self.optional:
            raise ValueError("the single-valued argument cannot be optional")
        return self


class Operation(BaseModel):
    description: str
    path: str
    method: Literal["GET"] = "GET"
    params: dict[str, Param] = Field(default_factory=dict)
    fixed: dict[str, str] = Field(default_factory=dict)
    response: ResponseSpec = Field(default_factory=ResponseSpec)
    columns: list[str] = Field(default_factory=list)
    units: dict[str, str] = Field(default_factory=dict)
    split: Split | None = None
    # Facts recorded from every row, by predicate (see FactSpec).
    facts: dict[str, FactSpec] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _path_params_exist(self) -> Operation:
        for name in re.findall(r"\{(\w+)\}", self.path):
            if name not in self.params and name not in self.fixed:
                raise ValueError(f"path placeholder {{{name}}} has no parameter")
        if self.split and self.split.param not in self.params:
            raise ValueError(f"split parameter {self.split.param!r} is not a parameter")
        for pred in self.facts:
            if not re.fullmatch(PREDICATE, pred):
                raise ValueError(f"predicate name {pred!r}")
        return self


class Auth(BaseModel):
    kind: Literal["none", "header", "query", "bearer"] = "none"
    name: str = ""  # header or query parameter name
    secret: str = ""  # environment variable holding the token
    optional: bool = False

    @model_validator(mode="after")
    def _named(self) -> Auth:
        if self.kind != "none" and not self.secret:
            raise ValueError("auth needs a secret name")
        if self.kind in {"header", "query"} and not self.name:
            raise ValueError("header/query auth needs a name")
        return self

    def token(self) -> str:
        """The operator's key from the environment. A person's own key for a source comes
        through `user_credentials.resolve("source:<id>")` at fetch time (query_api.fetch)."""
        return (
            os.environ.get(f"DISCORD_{self.secret}", "") or os.environ.get(self.secret, "")
        ).strip()


class Limits(BaseModel):
    rows: int = Field(10000, ge=1, le=200000)
    seconds: int = Field(60, ge=5, le=300)
    bytes: int = Field(20_000_000, ge=1024, le=100_000_000)


class SourceSpec(BaseModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,30}$")
    class_: Literal["query_api"] = Field(alias="class")
    title: str = Field(min_length=3, max_length=120)
    rank: int = Field(1, ge=1, le=99)
    subjects: list[str] = Field(default_factory=list)
    coverage: str = Field(min_length=10, max_length=1000)
    # The claim domain the source's facts belong to (reasoning._DOMAINS): an existing one
    # (corruption, politics, cyber, ...) or its own; the default is the source's id.
    domain: str = Field("", pattern=r"^([a-z][a-z0-9_]{1,30})?$")
    cite_as: str = ""
    base_url: str
    keyed_base_url: str = ""
    hosts: list[str] = Field(min_length=1)
    auth: Auth = Field(default_factory=Auth)
    limits: Limits = Field(default_factory=Limits)
    approval: Literal["none", "always"] = "none"
    operations: dict[str, Operation] = Field(min_length=1)

    model_config = {"populate_by_name": True}

    @model_validator(mode="after")
    def _urls_on_hosts(self) -> SourceSpec:
        from urllib.parse import urlsplit

        for url in (self.base_url, self.keyed_base_url):
            if not url:
                continue
            u = urlsplit(url)
            if u.scheme != "https" or u.hostname not in self.hosts:
                raise ValueError(f"{url} is not https on a listed host")
        for name in self.operations:
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,30}", name):
                raise ValueError(f"operation name {name!r}")
        return self

    def fact_domain(self) -> str:
        return self.domain or self.id

    def credential_name(self) -> str:
        """The name a person registers this source's key under (`/keys set`)."""
        return f"source:{self.id}"

    def user_keyed(self) -> bool:
        """The current person registered their own key for this source."""
        from . import user_credentials

        return self.credential_name() in user_credentials.names()

    def available(self) -> bool:
        """Usable now: a required secret is set (the operator's or the person's own), or the
        auth is optional."""
        return (
            self.auth.kind == "none"
            or self.auth.optional
            or bool(self.auth.token())
            or self.user_keyed()
        )

    def endpoint(self, token: str | None = None) -> str:
        token = self.auth.token() if token is None else token
        if self.keyed_base_url and token:
            return self.keyed_base_url
        return self.base_url


@lru_cache(maxsize=1)
def _files(directory: str = "") -> dict[str, SourceSpec]:
    """Every spec in the directory, by id; a bad file is an error at boot, not at use."""
    folder = Path(directory) if directory else SOURCES_DIR
    specs: dict[str, SourceSpec] = {}
    for path in sorted(folder.glob("*.yaml")):
        with path.open() as fh:
            raw = yaml.safe_load(fh) or {}
        spec = SourceSpec.model_validate(raw)
        if spec.id != path.stem:
            raise ValueError(f"{path.name}: id {spec.id!r} must match the file name")
        specs[spec.id] = spec
    return specs


# Specs registered at run time (the rules workbench's "Save as source spec",
# POST /api/rules/source/register): live until the process ends, consulted after the files.
# A file spec is baked into the image and changes only by a rebuild.
_RUNTIME: dict[str, SourceSpec] = {}


def load(directory: str = "") -> dict[str, SourceSpec]:
    """Every spec by id: the files (cached; a bad file is an error at boot, not at use),
    then any registered at run time. With `directory`, that directory's files alone."""
    specs = _files(directory)
    if directory or not _RUNTIME:
        return specs
    return {**specs, **{k: v for k, v in _RUNTIME.items() if k not in specs}}


load.cache_clear = _files.cache_clear  # type: ignore[attr-defined]


def get(source: str) -> SourceSpec | None:
    return load().get(str(source or "").strip().lower())


def baked(source: str) -> bool:
    """Whether `source` is a spec file in the image (not one registered at run time)."""
    return source in _files()


def register(spec: SourceSpec) -> str:
    """Serve `spec` now, exactly as a file spec is served from import: its hosts
    (data_sources.HOSTS), its provider entry (data_catalog.PROVIDERS), its facts in the
    vocabulary (reasoning.register_spec), source_fetch under its claim domain
    (tools.DOMAIN_TOOLS). Returns "live", or "replaced" when a spec registered at run time
    had the id. ValueError when the id is a baked spec with other content (a baked spec
    changes only by rebuild) or a fact cannot be registered; nothing is left half-done.
    Identical content to a baked spec is accepted and changes nothing."""
    from . import data_catalog, data_sources, reasoning, tools

    if spec.id in _files():
        if _files()[spec.id] != spec:
            raise ValueError(
                f"{spec.id} is a spec baked into the image with other content; it changes "
                "only by a rebuild (or register it under another id)"
            )
        status = "live"
    else:
        status = "replaced" if spec.id in _RUNTIME else "live"
        previous = _RUNTIME.get(spec.id)
        if previous is not None:
            unregister(spec.id)
        _RUNTIME[spec.id] = spec
        try:
            reasoning.register_spec(spec)
        except ValueError:
            _forget(spec)
            if previous is not None:
                register(previous)
            raise
    data_sources.HOSTS[spec.id] = set(spec.hosts)
    data_catalog.PROVIDERS[spec.id] = spec.title
    tools.add_source_domain(spec)
    return status


def _forget(spec: SourceSpec) -> None:
    from . import data_catalog, data_sources, reasoning, tools

    _RUNTIME.pop(spec.id, None)
    data_sources.HOSTS.pop(spec.id, None)
    data_catalog.PROVIDERS.pop(spec.id, None)
    origin = f"spec:{spec.id}"
    for pred in [p for p, o in reasoning.EXTENSIONS.items() if o == origin]:
        reasoning.forget_extension(pred)
    tools.drop_source_domain(spec.fact_domain())


def unregister(source: str) -> SourceSpec:
    """Undo register() for a spec registered at run time. KeyError when none is; ValueError
    for a baked spec."""
    if source in _files():
        raise ValueError(f"{source} is baked into the image; it is removed only by a rebuild")
    spec = _RUNTIME.get(source)
    if spec is None:
        raise KeyError(source)
    _forget(spec)
    return spec


# ── rows to facts ────────────────────────────────────────────────────────────


@dataclass
class Projected:
    """The facts an operation's `facts:` block makes of some records, and every row it could
    not make one of, with the reason (a missing column, a value not of its kind, ...)."""

    facts: list[tuple[str, tuple]] = field(default_factory=list)
    rows_seen: int = 0
    dropped: list[dict[str, Any]] = field(default_factory=list)


def _kind_of(fact: FactSpec, arg: str) -> str | None:
    from . import reasoning

    return fact.kinds.get(arg) or reasoning.ARG_KIND.get(arg)


def _values(fact: FactSpec, row: dict[str, Any], dry: bool) -> tuple[list[Any], str | None]:
    """The row's values for the fact's arguments as source_fetch has always read them, and
    the first column that was missing (None when all were there)."""
    from . import query_api, reasoning

    values, missing = [], None
    for arg, column in fact.args.items():
        v = query_api.dig(row, column)
        if v is not None and v != "":
            if arg in fact.prefix:
                v = f"{fact.prefix[arg]}{v}"
            elif dry:
                kind = _kind_of(fact, arg)
                if kind in reasoning.KINDS and reasoning.KINDS[kind].family == "date":
                    v = str(v)
            elif reasoning.KINDS[reasoning.ARG_KIND[arg]].family == "date":
                v = str(v)  # a year the source gives as a number
            values.append(v)
        elif missing is None:
            missing = column
    return values, missing


def _dry_canonical(
    pred: str, fact: FactSpec, values: list[Any]
) -> tuple[tuple | None, str, str | None]:
    """(canonical values, why not, offending column) without the vocabulary: a draft
    predicate previews with the kinds its block gives."""
    from . import kinds, numeric, reasoning

    if pred in reasoning.VOCABULARY:
        canon = reasoning.canonical(pred, [reasoning._canon(a) for a in values])
        if canon is not None:
            return canon, "", None
    out = []
    for (arg, column), raw in zip(fact.args.items(), values, strict=True):
        kind = _kind_of(fact, arg)
        if kind is None:
            return None, f"argument {arg} has no kind", None
        if kind not in reasoning.KINDS:
            return None, f"argument {arg}: unknown kind {kind!r}", None
        v, _problem = kinds.read(kind, reasoning._canon(raw))
        if v is None or isinstance(v, numeric.Range):
            return None, f"{column} is not a {kind}: {str(raw)[:60]!r}", column
        out.append(v)
    return tuple(out), "", None


def project_facts(op: Operation, records: list[dict[str, Any]], *, dry: bool = False) -> Projected:
    """The operation's facts from every record. Not dry (source_fetch), each goes through
    reasoning.record and the row's own date through reasoning.as_of, exactly as the tool has
    always recorded them. Dry (the rules workbench), nothing is recorded: values are read by
    the block's kinds, so a predicate not yet in the vocabulary previews, and every row that
    makes no fact says why."""
    from . import query_api, reasoning

    out = Projected(rows_seen=len(records))
    for pred, fact in op.facts.items():
        for i, row in enumerate(records):
            values, missing = _values(fact, row, dry)
            if not dry:
                reasoning.record(pred, *values)
                if fact.as_of:
                    reasoning.as_of(query_api.dig(row, fact.as_of))
            if missing is not None:
                out.dropped.append(
                    {
                        "row": i,
                        "pred": pred,
                        "reason": f"missing column {missing}",
                        "column": missing,
                    }
                )
                continue
            if dry:
                canon, why, column = _dry_canonical(pred, fact, values)
            else:
                if pred not in reasoning.VOCABULARY:
                    canon, why, column = None, f"{pred} is not in the vocabulary", None
                else:
                    canon = reasoning.canonical(pred, [reasoning._canon(a) for a in values])
                    why, column = (
                        ("a value is not of its kind", None) if canon is None else ("", None)
                    )
            if canon is None:
                out.dropped.append({"row": i, "pred": pred, "reason": why, "column": column})
                continue
            out.facts.append((pred, canon))
    return out


def summary_lines() -> list[str]:
    """One line per source for the system prompt, best rank first."""
    out = []
    for spec in sorted(load().values(), key=lambda s: (s.rank, s.id)):
        state = "" if spec.available() else " (needs a key; not available)"
        out.append(f"- {spec.id}: {spec.title}{state}. {spec.coverage.strip()}")
    return out


def describe(spec: SourceSpec) -> str:
    """What the model needs to call a source: operations, parameters, units, limits."""
    lines = [
        f"{spec.id}: {spec.title} (rank {spec.rank}; {'available' if spec.available() else 'needs a key'})",
        spec.coverage.strip(),
    ]
    for name, op in spec.operations.items():
        lines.append(f"\nOperation {name}: {op.description.strip()}")
        for pname, p in op.params.items():
            bits: list[str] = [p.type]
            if p.required:
                bits.append("required")
            if p.default is not None:
                bits.append(f"default {p.default}")
            if p.enum:
                bits.append("one of " + "/".join(p.enum))
            lines.append(f"  {pname} ({', '.join(bits)}): {p.description}")
        if op.split:
            per = op.split.per_call
            if op.split.keyed_per_call and (spec.auth.token() or spec.user_keyed()):
                per = op.split.keyed_per_call
            lines.append(
                f"  {op.split.param}: a comma list is fetched {per} value(s) per call, at most "
                f"{op.split.max_calls} calls"
            )
        if op.columns:
            lines.append("  columns: " + ", ".join(op.columns))
        if op.units:
            lines.append("  units: " + ", ".join(f"{k}={v}" for k, v in op.units.items()))
        if op.facts:
            recorded = ", ".join(f"{p}({', '.join(f.args)})" for p, f in op.facts.items())
            lines.append(
                f"  records facts: {recorded} — checkable claims; the research brief lists them"
            )
    lines.append(
        f"\nLimits: {spec.limits.rows} rows, {spec.limits.seconds}s per call. "
        f"Call source_fetch(source={spec.id!r}, operation=..., params={{...}})."
    )
    return "\n".join(lines)
