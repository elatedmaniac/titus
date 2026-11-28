"""Provider schemas and positive-fact contracts, separate from rendered text."""

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator

from .evidence import Contract, EvidenceError, Projection, observed


class CveRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    payload: dict


class CveResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    found: bool
    published: str | None = None
    cvss: float | None = Field(default=None, ge=0, le=10, allow_inf_nan=False)
    severity: str | None = None


class _Record(BaseModel):
    model_config = ConfigDict(strict=True)
    id: str
    published: str | None = None
    metrics: dict = Field(default_factory=dict)


class _Item(BaseModel):
    model_config = ConfigDict(strict=True)
    cve: _Record


class _Response(BaseModel):
    model_config = ConfigDict(strict=True)
    vulnerabilities: list[_Item]
    totalResults: int | None = Field(default=None, ge=0)


@observed(
    Contract(
        name="nvd.cve",
        version="1",
        provider="nvd",
        input_schema=CveRequest,
        output_schema=CveResult,
        input_subject="subject",
        output_subject="subject",
        completeness="complete",
        projections=(
            Projection("published", ("subject", "published")),
            Projection("cvss", ("subject", "cvss")),
            Projection("severity", ("subject", "severity")),
        ),
    )
)
def cve_observation(request: CveRequest) -> CveResult:
    response = _Response.model_validate(request.payload)
    if not response.vulnerabilities:
        return CveResult(subject=request.subject, complete=response.totalResults == 0, found=False)
    if len(response.vulnerabilities) != 1 or response.totalResults not in (None, 1):
        raise EvidenceError("Expected one record for the requested CVE")
    record = response.vulnerabilities[0].cve
    score, severity = None, None
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = record.metrics.get(version, [])
        if not isinstance(metrics, list):
            raise EvidenceError("Invalid metric list")
        for metric in metrics:
            if not isinstance(metric, dict) or not isinstance(metric.get("cvssData"), dict):
                raise EvidenceError("Invalid metric object")
            data = metric["cvssData"]
            if data.get("baseScore") is not None:
                score = data["baseScore"]
                if type(score) not in (int, float):
                    raise EvidenceError("CVSS score must be numeric")
                severity = data.get("baseSeverity", metric.get("baseSeverity"))
                break
        if score is not None:
            break
    return CveResult(
        subject=record.id,
        complete=True,
        found=True,
        published=record.published[:10] if record.published is not None else None,
        cvss=score,
        severity=severity,
    )


class LeiRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^lei:[A-Z0-9]{18}[0-9]{2}$")
    payload: dict


class LeiResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    name: str
    jurisdiction: str | None = None
    created: str | None = None
    entity_status: str | None = None
    lei_status: str | None = None
    lei_issued: str | None = None


class _LegalName(BaseModel):
    model_config = ConfigDict(strict=True)
    name: str


class _Entity(BaseModel):
    model_config = ConfigDict(strict=True)
    legalName: _LegalName
    jurisdiction: str | None = None
    creationDate: str | None = None
    status: str | None = None


class _Registration(BaseModel):
    model_config = ConfigDict(strict=True)
    initialRegistrationDate: str | None = None
    status: str | None = None


class _LeiAttributes(BaseModel):
    model_config = ConfigDict(strict=True)
    lei: str
    entity: _Entity
    registration: _Registration


class _LeiRecord(BaseModel):
    model_config = ConfigDict(strict=True)
    id: str
    attributes: _LeiAttributes


@observed(
    Contract(
        "gleif.entity",
        "1",
        "gleif",
        LeiRequest,
        LeiResult,
        "subject",
        "subject",
        "complete",
        tuple(
            Projection(p, ("subject", p))
            for p in (
                "name",
                "jurisdiction",
                "created",
                "entity_status",
                "lei_status",
                "lei_issued",
            )
        ),
    )
)
def lei_observation(request: LeiRequest) -> LeiResult:
    record = _LeiRecord.model_validate(request.payload)
    a = record.attributes
    if record.id != a.lei:
        raise EvidenceError("GLEIF record and attribute identities differ")
    return LeiResult(
        subject=f"lei:{a.lei}",
        complete=True,
        name=a.entity.legalName.name,
        jurisdiction=a.entity.jurisdiction,
        created=a.entity.creationDate[:10] if a.entity.creationDate else None,
        entity_status=a.entity.status,
        lei_status=a.registration.status,
        lei_issued=a.registration.initialRegistrationDate[:10]
        if a.registration.initialRegistrationDate
        else None,
    )


class EpssResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    epss: float = Field(ge=0, le=1, allow_inf_nan=False)


class _EpssRow(BaseModel):
    model_config = ConfigDict(strict=True)
    cve: str
    epss: str | float | int


@observed(
    Contract(
        "first.epss",
        "1",
        "first",
        CveRequest,
        EpssResult,
        "subject",
        "subject",
        "complete",
        (Projection("epss", ("subject", "epss")),),
    )
)
def epss_observation(request: CveRequest) -> EpssResult:
    row = _EpssRow.model_validate(request.payload)
    return EpssResult(subject=row.cve, complete=True, epss=float(row.epss))


class _EpssResponse(BaseModel):
    model_config = ConfigDict(strict=True)
    data: list[_EpssRow]


def epss_batch(subjects: list[str], payload: dict) -> dict[str, float]:
    """Validate the entire returned subset before projecting any row."""
    response = _EpssResponse.model_validate(payload)
    seen = set()
    for row in response.data:
        if row.cve not in subjects or row.cve in seen:
            raise EvidenceError("Unexpected or duplicate EPSS identity")
        seen.add(row.cve)
        CveRequest(subject=row.cve, payload={})
        EpssResult(subject=row.cve, complete=True, epss=float(row.epss))
    return {
        row.cve: epss_observation({"subject": row.cve, "payload": row.model_dump()}).epss
        for row in response.data
    }


class _KevRow(BaseModel):
    model_config = ConfigDict(strict=True)
    cveID: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    dateAdded: str
    dueDate: str
    knownRansomwareCampaignUse: str | None = None


class _KevCatalogue(BaseModel):
    model_config = ConfigDict(strict=True)
    count: int = Field(ge=0)
    vulnerabilities: list[_KevRow]


def kev_index(payload: dict) -> dict[str, dict]:
    """Reject incomplete/malformed catalogues before any negative lookup is possible."""
    catalogue = _KevCatalogue.model_validate(payload)
    identities = [row.cveID for row in catalogue.vulnerabilities]
    if catalogue.count != len(identities) or len(set(identities)) != len(identities):
        raise EvidenceError("KEV count mismatch or duplicate identity")
    return {row["cveID"]: row for row in payload["vulnerabilities"]}


class KevResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    added: str
    due: str
    ransomware: str | None = None


@observed(
    Contract(
        "cisa.kev",
        "1",
        "cisa",
        CveRequest,
        KevResult,
        "subject",
        "subject",
        "complete",
        (
            Projection("kev", ("subject", "added", "due")),
            Projection("ransomware_use", ("subject", "ransomware")),
        ),
    )
)
def kev_observation(request: CveRequest) -> KevResult:
    row = _KevRow.model_validate(request.payload)
    return KevResult(
        subject=row.cveID,
        complete=True,
        added=row.dateAdded,
        due=row.dueDate,
        ransomware=row.knownRansomwareCampaignUse,
    )


class PageRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    payload: dict

    @field_validator("subject")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        return str(AnyHttpUrl(value))


class PageResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    found: bool
    text: str


class _Page(BaseModel):
    model_config = ConfigDict(strict=True)
    url: str
    found: bool
    text: str
    title: str | None = None
    sitename: str | None = None
    date: str | None = None


@observed(
    Contract(
        "docling.page",
        "1",
        "docling",
        PageRequest,
        PageResult,
        "subject",
        "subject",
        "complete",
        (),
    )
)
def page_observation(request: PageRequest) -> PageResult:
    page = _Page.model_validate(request.payload)
    if page.found != bool(page.text.strip()):
        raise EvidenceError("Page found flag and content disagree")
    # Extraction is bounded/truncated. This receipt is not a claim about page truth.
    return PageResult(
        subject=str(AnyHttpUrl(page.url)),
        complete=False,
        found=page.found,
        text=page.text,
    )


class _TavilyPage(BaseModel):
    model_config = ConfigDict(strict=True)
    url: str
    raw_content: str


@observed(
    Contract(
        "tavily.page",
        "1",
        "tavily",
        PageRequest,
        PageResult,
        "subject",
        "subject",
        "complete",
        (),
    )
)
def tavily_page_observation(request: PageRequest) -> PageResult:
    page = _TavilyPage.model_validate(request.payload)
    return PageResult(
        subject=str(AnyHttpUrl(page.url)),
        complete=False,
        found=bool(page.raw_content.strip()),
        text=page.raw_content[:12000],
    )
