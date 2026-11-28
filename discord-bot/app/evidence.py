"""Schema-bound observations; declarations describe evidence, never authorize execution."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import wraps
import hashlib
import inspect
import json
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ValidationError


@dataclass(frozen=True)
class Projection:
    """How one predicate's facts are read off a contract's output. `arguments` name output
    fields, or, with `rows` (an output field holding a list of records), the keys of each
    record: one fact per row. A projection may DECLARE its predicate (`meaning` and `kinds`,
    as a data-source spec's `facts:` block does): it is registered as an extension when the
    contract is wrapped, and the core wins any conflict. `prefix` puts an id into its
    source's form."""

    predicate: str
    arguments: tuple[str, ...]
    rows: str = ""
    meaning: str = ""
    kinds: dict[str, str] = field(default_factory=dict)
    single: str | None = None
    cues: str = ""
    domain: str = ""
    prefix: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Contract:
    name: str
    version: str
    provider: str
    input_schema: type[BaseModel]
    output_schema: type[BaseModel]
    input_subject: str
    output_subject: str
    completeness: str
    projections: tuple[Projection, ...]


@dataclass(frozen=True)
class FieldState:
    predicate: str
    state: Literal["valid", "invalid", "unknown"]


@dataclass(frozen=True)
class Observation:
    observation_id: str
    contract: str
    version: str
    contract_sha256: str
    provider: str
    subject: str | None
    observed_at: str
    status: Literal["valid", "invalid", "execution_failed"]
    complete: bool
    fields: tuple[FieldState, ...]
    input_sha256: str | None
    output_sha256: str | None
    call_source: str = ""
    outcome: str = ""
    facts: tuple[tuple[str, tuple], ...] = ()

    def committed(self, source: str, outcome: str) -> Observation:
        return replace(self, call_source=source, outcome=outcome)


SINK: ContextVar[list[Observation] | None] = ContextVar("observation_sink", default=None)


class EvidenceError(ValueError):
    """A response cannot be admitted under its declared evidence contract."""


def digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def contract_sha256(contract: Contract) -> str:
    """The contract's identity: what an observation carries and an observation criterion on
    a goal names, so the control plane can match the one to the other."""
    return digest(
        {
            "name": contract.name,
            "version": contract.version,
            "provider": contract.provider,
            "input": contract.input_schema.model_json_schema(),
            "output": contract.output_schema.model_json_schema(),
            "identity": [contract.input_subject, contract.output_subject],
            "completeness": contract.completeness,
            "projections": [(p.predicate, p.arguments) for p in contract.projections],
        }
    )


def observed(contract: Contract):
    """Wrap a single-request sync/async adapter; emit only its declared base facts."""
    from . import reasoning

    derived = {r.head for r in reasoning.RULES}
    forbidden = derived | {"absent", "unrecorded", "no_match", "not_in_kev"}
    if not contract.name or not contract.version or not contract.provider:
        raise ValueError("Evidence contracts require name, version and provider")
    inputs, outputs = contract.input_schema.model_fields, contract.output_schema.model_fields
    if contract.input_subject not in inputs or any(
        field not in outputs for field in (contract.output_subject, contract.completeness)
    ):
        raise ValueError("Identity and completeness fields must exist in the schemas")
    predicates = set()
    for projection in contract.projections:
        if projection.meaning:
            # The projection declares its predicate: registered beside the core, which wins.
            why = reasoning.register_extension(
                projection.predicate,
                projection.arguments,
                projection.kinds,
                projection.meaning,
                origin=f"contract:{contract.name}",
                cues=projection.cues,
                single=projection.single,
                domain=projection.domain or contract.provider,
            )
            if why is not None:
                raise ValueError(f"{contract.name} {projection.predicate}: {why}")
        spec = reasoning.VOCABULARY.get(projection.predicate)
        if (
            projection.predicate in forbidden
            or spec is None
            or len(spec[0]) != len(projection.arguments)
            or (projection.rows and projection.rows not in outputs)
            or (not projection.rows and any(p not in outputs for p in projection.arguments))
            or projection.predicate in predicates
        ):
            raise ValueError("Invalid, duplicate, negative or derived predicate projection")
        predicates.add(projection.predicate)
    fingerprint = contract_sha256(contract)

    def decorate(function):
        def prepare(request):
            try:
                # Round-trip instances too: model_construct and mutable nested fields are untrusted.
                raw = (
                    request.model_dump(mode="python") if isinstance(request, BaseModel) else request
                )
                parsed = contract.input_schema.model_validate(raw, strict=True).model_copy(
                    deep=True
                )
                return parsed, digest(parsed.model_dump(mode="json"))
            except (ValidationError, ValueError, TypeError) as exc:
                receipt(None, None)
                raise EvidenceError("Observation input schema failed") from exc

        def receipt(request, before, output=None, status="invalid", fields=(), facts=()):
            subject = getattr(request, contract.input_subject, None)
            observation = Observation(
                observation_id=uuid4().hex,
                contract=contract.name,
                version=contract.version,
                contract_sha256=fingerprint,
                provider=contract.provider,
                subject=subject if isinstance(subject, str) else None,
                observed_at=datetime.now(UTC).isoformat(),
                status=status,
                complete=status == "valid"
                and getattr(output, contract.completeness, False) is True,
                fields=fields
                or tuple(FieldState(p.predicate, "unknown") for p in contract.projections),
                input_sha256=before,
                output_sha256=digest(output.model_dump(mode="json"))
                if output is not None
                else None,
                facts=tuple(facts),
            )
            if (sink := SINK.get()) is not None:
                sink.append(observation)

        def finish(request, before, raw, original):
            try:
                if digest(request.model_dump(mode="json")) != before:
                    raise EvidenceError("Observation adapter mutated its input")
                values = raw.model_dump(mode="python") if isinstance(raw, BaseModel) else raw
                output = contract.output_schema.model_validate(values, strict=True)
                digest(output.model_dump(mode="json"))
                subject = getattr(request, contract.input_subject)
                if (
                    not isinstance(subject, str)
                    or getattr(output, contract.output_subject) != subject
                ):
                    raise EvidenceError("Observation response subject mismatch")
                if type(getattr(output, contract.completeness)) is not bool:
                    raise EvidenceError("Observation completeness must be Boolean")
                fields, facts = [], []
                dumped = output.model_dump(mode="python")
                for projection in contract.projections:
                    records = (
                        [
                            r.model_dump(mode="python") if isinstance(r, BaseModel) else r
                            for r in (getattr(output, projection.rows) or [])
                            if isinstance(r, BaseModel | dict)
                        ]
                        if projection.rows
                        else [dumped]
                    )
                    states = set()
                    for record in records:
                        # A row's argument, else the output's own field (the subject travels
                        # into every row of its list).
                        raw_args = [
                            record.get(p) if record.get(p) is not None else dumped.get(p)
                            for p in projection.arguments
                        ]
                        args = tuple(
                            f"{projection.prefix[p]}{a}"
                            if p in projection.prefix and a not in (None, "")
                            else a
                            for p, a in zip(projection.arguments, raw_args, strict=True)
                        )
                        if any(a is None for a in args):
                            states.add("unknown")
                            continue
                        canonical = reasoning.canonical(projection.predicate, args)
                        states.add("valid" if canonical is not None else "invalid")
                        if canonical is not None:
                            facts.append((projection.predicate, canonical))
                    state = (
                        "valid"
                        if "valid" in states
                        else "invalid"
                        if "invalid" in states
                        else "unknown"
                    )
                    fields.append(FieldState(projection.predicate, state))
                # Every scalar of the output, as row/cell facts: ground for a rule to derive
                # from, free of any projection (reasoning.observe_rows).
                cells = [dumped] + [
                    r.model_dump(mode="python") if isinstance(r, BaseModel) else r
                    for p in contract.projections
                    if p.rows
                    for r in (getattr(output, p.rows) or [])
                    if isinstance(r, BaseModel | dict)
                ]
                reasoning.observe_rows(contract.name, cells)
            except (ValidationError, ValueError, TypeError) as exc:
                receipt(original, before)
                raise EvidenceError("Observation output or identity validation failed") from exc
            receipt(original, before, output, "valid", tuple(fields), facts)
            if (sink := reasoning.SINK.get()) is not None:
                sink.extend(facts)
            return output

        async def invoke_async(request):
            request, before = prepare(request)
            original = request.model_copy(deep=True)
            try:
                raw = await function(request)
            except (EvidenceError, ValidationError):
                receipt(original, before)
                raise
            except BaseException:
                receipt(original, before, status="execution_failed")
                raise
            return finish(request, before, raw, original)

        def invoke_sync(request):
            request, before = prepare(request)
            original = request.model_copy(deep=True)
            try:
                raw = function(request)
            except (EvidenceError, ValidationError):
                receipt(original, before)
                raise
            except BaseException:
                receipt(original, before, status="execution_failed")
                raise
            return finish(request, before, raw, original)

        wrapped = wraps(function)(
            invoke_async if inspect.iscoroutinefunction(function) else invoke_sync
        )
        wrapped.__observation_contract__ = contract
        return wrapped

    return decorate
