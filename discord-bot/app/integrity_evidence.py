"""Evidence contracts for the integrity sources: GLEIF relationships, USAspending, ICIJ
Offshore Leaks, and NVD's affected products.

Each contract admits one record of one subject and projects only that record's positive
facts. A list (a parent's children, a CVE's CPEs, a node's links) is one observation per
item. Negative evidence (`no_match`, `not_in_kev`) and the names a tool records only to
resolve what an answer calls something stay direct `reasoning.record` calls: a search's
scope is not a record, and an alias is bookkeeping, not a claim about the world.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .evidence import Contract, EvidenceError, Projection, observed

_LEI = r"^lei:[A-Z0-9]{18}[0-9]{2}$"


def _text(v: Any) -> str | None:
    """A row value as text, or None for a missing one (the projection then stays unknown)."""
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    return s or None


# ── GLEIF: a reported parent, a reporting exception, a direct child ──────────────────


class LeiParentRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=_LEI)
    level: Literal["direct", "ultimate"]
    payload: dict


class LeiParentResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    parent: str
    parent_name: str
    direct_parent: str | None = None
    ultimate_parent: str | None = None


@observed(
    Contract(
        "gleif.parent",
        "1",
        "gleif",
        LeiParentRequest,
        LeiParentResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("parent", "parent_name")),
            Projection("direct_parent", ("subject", "direct_parent")),
            Projection("ultimate_parent", ("subject", "ultimate_parent")),
        ),
    )
)
def lei_parent_observation(request: LeiParentRequest) -> LeiParentResult:
    """GLEIF's `<level>-parent` record for the subject: the parent's LEI and legal name."""
    a = (request.payload.get("data") or {}).get("attributes") or {}
    lei, name = (
        _text(a.get("lei")),
        _text(((a.get("entity") or {}).get("legalName") or {}).get("name")),
    )
    if lei is None or name is None:
        raise EvidenceError("GLEIF parent record has no LEI or legal name")
    parent = f"lei:{lei}"
    if parent == request.subject:
        raise EvidenceError("GLEIF parent record names the entity itself")
    return LeiParentResult(
        subject=request.subject,
        complete=True,
        parent=parent,
        parent_name=name,
        direct_parent=parent if request.level == "direct" else None,
        ultimate_parent=parent if request.level == "ultimate" else None,
    )


class LeiExceptionResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    relation: str
    reason: str | None = None


@observed(
    Contract(
        "gleif.reporting_exception",
        "1",
        "gleif",
        LeiParentRequest,
        LeiExceptionResult,
        "subject",
        "subject",
        "complete",
        (Projection("parent_unreported", ("subject", "relation", "reason")),),
    )
)
def lei_exception_observation(request: LeiParentRequest) -> LeiExceptionResult:
    """GLEIF's reporting exception: the entity reports no parent at this level, and why."""
    a = (request.payload.get("data") or {}).get("attributes") or {}
    return LeiExceptionResult(
        subject=request.subject,
        complete=True,
        relation=request.level,
        reason=_text(a.get("reason")) or "?",
    )


class LeiChildRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=_LEI)
    parent: str = Field(pattern=_LEI)
    payload: dict


class LeiChildResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str
    direct_parent: str


@observed(
    Contract(
        "gleif.child",
        "1",
        "gleif",
        LeiChildRequest,
        LeiChildResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("direct_parent", ("subject", "direct_parent")),
        ),
    )
)
def lei_child_observation(request: LeiChildRequest) -> LeiChildResult:
    """One record of GLEIF's `direct-children` list of `parent`."""
    rec = request.payload
    name = _text(
        (((rec.get("attributes") or {}).get("entity") or {}).get("legalName") or {}).get("name")
    )
    if f"lei:{rec.get('id')}" != request.subject or name is None:
        raise EvidenceError("GLEIF child record does not match its subject")
    return LeiChildResult(
        subject=request.subject, complete=True, name=name, direct_parent=request.parent
    )


# ── USAspending: a recipient profile, an award ───────────────────────────────────────


class RecipientRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^uei:\S+$")
    payload: dict


class RecipientResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str | None = None
    recipient_parent: str | None = None


@observed(
    Contract(
        "usaspending.recipient",
        "1",
        "usaspending",
        RecipientRequest,
        RecipientResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("recipient_parent", ("subject", "recipient_parent")),
        ),
    )
)
def recipient_observation(request: RecipientRequest) -> RecipientResult:
    """A recipient profile: its name and, when it is not its own, its parent's UEI."""
    p = request.payload
    if f"uei:{p.get('uei')}" != request.subject:
        raise EvidenceError("USAspending profile does not match its subject")
    parent = _text(p.get("parent_uei"))
    return RecipientResult(
        subject=request.subject,
        complete=True,
        name=_text(p.get("name")),
        recipient_parent=f"uei:{parent}" if parent and parent != p.get("uei") else None,
    )


class AwardRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^award:\S+$")
    amount_field: str  # which column holds the amount for this award type
    payload: dict


class AwardResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    recipient: str
    amount: float | None = Field(default=None, allow_inf_nan=False)
    agency: str | None = None
    start: str | None = None


@observed(
    Contract(
        "usaspending.award",
        "1",
        "usaspending",
        AwardRequest,
        AwardResult,
        "subject",
        "subject",
        "complete",
        (Projection("award", ("subject", "recipient", "amount", "agency", "start")),),
    )
)
def award_observation(request: AwardRequest) -> AwardResult:
    """One row of an award search: who received it, how much, from whom, from when."""
    a = request.payload
    if f"award:{a.get('generated_internal_id')}" != request.subject or not a.get("Recipient UEI"):
        raise EvidenceError("USAspending award row does not match its subject")
    raw = a.get(request.amount_field)
    if isinstance(raw, str):
        raw = raw.replace(",", "").replace("$", "").strip()
    try:
        amount = None if raw is None or isinstance(raw, bool) else float(raw)
    except (TypeError, ValueError):
        amount = None
    return AwardResult(
        subject=request.subject,
        complete=True,
        recipient=f"uei:{a['Recipient UEI']}",
        amount=amount,
        agency=_text(a.get("Awarding Agency")),
        start=_text(a.get("Start Date")),
    )


# ── ICIJ Offshore Leaks: a node, a relationship, a contractor's leak match ───────────


def offshore_id(kind: Any, node_id: Any, uei: Any = None, lei: Any = None) -> str:
    """The id a node is known by: a federal contractor by its UEI, a legal entity by its
    LEI, any other node by its ICIJ id."""
    if kind == "Contractor" and uei:
        return f"uei:{uei}"
    if kind == "LegalEntity" and lei:
        return f"lei:{lei}"
    return f"icij:{node_id}"


class OffshoreNodeRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^(icij|uei|lei):\S+$")
    payload: dict


class OffshoreNodeResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str | None = None
    kind: str | None = None
    leak: str | None = None
    jurisdiction: str | None = None
    created: str | None = None
    inactivated: str | None = None


@observed(
    Contract(
        "icij.node",
        "1",
        "offshore_leaks",
        OffshoreNodeRequest,
        OffshoreNodeResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("offshore_record", ("subject", "kind", "leak")),
            Projection("jurisdiction", ("subject", "jurisdiction")),
            Projection("created", ("subject", "created")),
            Projection("inactivated", ("subject", "inactivated")),
        ),
    )
)
def offshore_node_observation(request: OffshoreNodeRequest) -> OffshoreNodeResult:
    """One graph node. A contractor or legal entity is a cross-reference into the graph,
    so only its name is admitted; a leak node also carries its leak and registry dates."""
    r = request.payload
    if offshore_id(r.get("kind"), r.get("id"), r.get("uei"), r.get("lei")) != request.subject:
        raise EvidenceError("Offshore Leaks node does not match its subject")
    name = _text(r.get("name"))
    if r.get("kind") in ("Contractor", "LegalEntity"):
        return OffshoreNodeResult(subject=request.subject, complete=True, name=name)
    return OffshoreNodeResult(
        subject=request.subject,
        complete=True,
        name=name,
        kind=_text(r.get("kind")),
        leak=_text(r.get("source")),
        jurisdiction=_text(r.get("jurisdiction")),
        created=_text(r.get("incorporated")),
        inactivated=_text(r.get("inactivated")),
    )


class OffshoreLinkRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^icij:\S+$")  # the node at the other end
    here: str = Field(pattern=r"^(icij|uei|lei):\S+$")  # the node whose links were read
    linked: bool  # a relationship strong enough to record (not a name similarity)
    payload: dict


class OffshoreLinkResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str | None = None
    link_from: str | None = None
    link_type: str | None = None
    link_to: str | None = None


@observed(
    Contract(
        "icij.link",
        "1",
        "offshore_leaks",
        OffshoreLinkRequest,
        OffshoreLinkResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("offshore_link", ("link_from", "link_type", "link_to")),
        ),
    )
)
def offshore_link_observation(request: OffshoreLinkRequest) -> OffshoreLinkResult:
    """One relationship of `here`, in the direction the graph stores it."""
    r = request.payload
    if f"icij:{r.get('id')}" != request.subject:
        raise EvidenceError("Offshore Leaks relationship does not match its subject")
    out = OffshoreLinkResult(subject=request.subject, complete=True, name=_text(r.get("name")))
    kind = _text(r.get("type"))
    if request.linked and kind:
        a, b = (
            (request.here, request.subject)
            if r.get("outgoing")
            else (request.subject, request.here)
        )
        out = out.model_copy(update={"link_from": a, "link_type": kind, "link_to": b})
    return out


class LeakMatchRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^icij:\S+$")  # the matched offshore node
    contractor: str = Field(pattern=r"^(uei|icij):\S+$")
    tier: str
    payload: dict


class LeakMatchResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str | None = None
    kind: str | None = None
    leak: str | None = None
    contractor: str
    tier: str


@observed(
    Contract(
        "icij.leak_match",
        "1",
        "offshore_leaks",
        LeakMatchRequest,
        LeakMatchResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("name", ("subject", "name")),
            Projection("offshore_record", ("subject", "kind", "leak")),
            Projection("leak_match", ("contractor", "subject", "tier")),
        ),
    )
)
def leak_match_observation(request: LeakMatchRequest) -> LeakMatchResult:
    """One offline name match of a federal contractor to an offshore node, with its tier."""
    h = request.payload
    if f"icij:{h.get('oid')}" != request.subject:
        raise EvidenceError("Leak match does not match its offshore node")
    return LeakMatchResult(
        subject=request.subject,
        complete=True,
        name=_text(h.get("oname")),
        kind=_text(h.get("okind")),
        leak=_text(h.get("osource")),
        contractor=request.contractor,
        tier=request.tier,
    )


# ── NVD: one affected product ────────────────────────────────────────────────────────


class CpeRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    criteria: str


class CpeResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    vendor: str
    product: str


@observed(
    Contract(
        "nvd.cpe",
        "1",
        "nvd",
        CpeRequest,
        CpeResult,
        "subject",
        "subject",
        "complete",
        (Projection("affects", ("subject", "vendor", "product")),),
    )
)
def cpe_observation(request: CpeRequest) -> CpeResult:
    """A vulnerable CPE match of the CVE: cpe:2.3:<part>:<vendor>:<product>:..."""
    parts = request.criteria.split(":")
    if len(parts) <= 4 or parts[0] != "cpe" or not parts[3] or not parts[4]:
        raise EvidenceError("not a CPE 2.3 string with a vendor and product")
    return CpeResult(subject=request.subject, complete=True, vendor=parts[3], product=parts[4])
