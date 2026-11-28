"""HTTP surface for the sandbox."""

from __future__ import annotations

import hashlib
import logging
import re
import time
from pathlib import Path
from collections import Counter
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import authz, identity, notebook, principals, selfcheck, selftest
from .config import settings
from .kernels import KernelPool, pool

# Without this the root logger sits at WARNING with uvicorn's handler, so every log.info() in
# this service is discarded.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

VERSION = "0.1.0"
log = logging.getLogger("ds-kernel")
_SAFE_TOKEN = re.compile(r"[^A-Za-z0-9_.]")


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = Path(settings.state_dir).resolve()
    if not settings.task_grants_required and not (
        # A comparison; nothing is created under /tmp here.
        state.is_relative_to("/tmp") and state != Path("/tmp")  # noqa: S108
    ):
        raise RuntimeError("Legacy grant bypass is restricted to scratch tests")
    if settings.task_grants_required and (
        len(settings.task_actor_token) < 32 or not settings.agent_token_public_key
    ):
        raise RuntimeError("Task grant verifier and service credential required")
    # Checked BEFORE the pool starts: refusing to boot should cost nothing and leave nothing
    # running.
    try:
        roster = principals.roster()
    except principals.BadPrincipals as exc:
        raise RuntimeError(f"PRINCIPALS is unusable: {exc}") from exc
    may_execute = [e for e in roster if principals.is_at_least(e, "operator")]
    if not may_execute:
        # Same posture as the empty-allowlist refusal this replaces: a sandbox nobody may use is
        # far likelier a misconfiguration than a choice, and this service executes arbitrary
        # code, so it errs toward not starting.
        raise RuntimeError(
            "No principal in the roster is operator or admin, so nobody may execute "
            "code here. Refusing to start rather than run an unusable sandbox."
        )
    # ds-kernel-test only (DS_SELFTEST_LIVE): a throwaway keypair so the live suite can prove the
    # token path with no route to discord-link.
    live_extra = (
        _throwaway_identity() if selftest.mode_from_env("DS_", live=True) != "off" else None
    )
    # THE POLICY FIRST. identity.principal() consults it on the very first request, so a policy
    # that does not parse must fail the boot rather than refuse every caller from a container
    # that reports itself healthy.
    authz.load_policy()
    # The rest of the invariants, in the same posture as the refusal above: a
    # sandbox that cannot identify who is asking should not start.
    selfcheck.run()
    # The independent restatements -- the suites under tests/boot -- in the same posture: a
    # sandbox that fails its own tests does not start. /healthz reports their result, not merely
    # that this process answers.
    app.state.selftest = selfcheck.suites()
    census = Counter(roster.values())
    log.info(
        "roster: %d principal(s) %s; %d may execute",
        len(roster),
        dict(sorted(census.items())),
        len(may_execute),
    )
    await pool.start()
    # The live suite against this listener once it binds; None on production.
    # /healthz answers 503 until it has passed.
    app.state.selftest_live = await selftest.live_later(
        selfcheck.TESTS / "live",
        prefix="DS_",
        port=8100,
        publish=lambda p: setattr(app.state, "selftest_live", p),
        extra=live_extra,
    )
    yield
    await pool.stop()


def _throwaway_identity() -> dict[str, str]:
    """Mint an Ed25519 pair, trust the public half, hand back the private half."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    key = Ed25519PrivateKey.generate()
    settings.agent_token_public_key = b64(key.public_key().public_bytes_raw())
    log.warning(
        "DS_SELFTEST_LIVE is set: trusting a THROWAWAY key minted at boot for the "
        "live suite. This instance is a test container and must never be production."
    )
    return {"DS_TEST_SIGNING_KEY": b64(key.private_bytes_raw())}


app = FastAPI(title="ds-kernel", version=VERSION, lifespan=lifespan)


@app.middleware("http")
async def task_admission(request: Request, call_next):
    if settings.task_grants_required and request.url.path not in {
        "/healthz",
        "/docs",
        "/openapi.json",
        "/redoc",
    }:
        from beepboop_security.task_http import operation, verify_request

        try:
            action = operation("ds-kernel", request.method, request.url.path)
            if request.url.path == "/exec":
                session = (await request.json())["session"]
                if not isinstance(session, str):
                    raise ValueError("Invalid session")
                resource = "session:" + session
            elif request.url.path == "/sessions":
                resource = "sessions:{principal}"
            else:
                resource = "session:" + request.url.path.split("/")[2]
            verify_request(
                request,
                key=settings.agent_token_public_key,
                audience="ds-kernel",
                actor_secret=settings.task_actor_token,
                resource=resource,
                action=action,
            )
        except Exception as exc:  # noqa: BLE001 -- any verifier failure denies
            log.warning(
                "task authorization denied %s %s err=%s",
                request.method,
                request.url.path,
                exc.__class__.__name__,
            )
            return JSONResponse({"detail": "Task authorization failed"}, status_code=401)
    return await call_next(request)


def get_pool() -> KernelPool:
    return pool


PoolDep = Annotated[KernelPool, Depends(get_pool)]


class ExecRequest(BaseModel):
    # The Discord thread id. One session, one kernel, one namespace.
    session: str = Field(..., min_length=1, max_length=64)
    code: str = Field(..., max_length=100_000)


class ExecResponse(BaseModel):
    stdout: str = ""
    stderr: str = ""
    results: list[str] = []
    # base64 PNGs. discord-bot forwards these to the channel as attachments and
    # deliberately does NOT put them in the model's context.
    images: list[str] = []
    error: dict[str, Any] | None = None
    timed_out: bool = False
    truncated: bool = False


class SaveRequest(BaseModel):
    title: str | None = Field(default=None, max_length=200)


@app.get("/healthz")
def healthz() -> JSONResponse:
    # `max_upload_bytes` is published here, on the one unauthenticated route, so the bot can
    # refuse a doomed download BEFORE asking a human to approve it -- four of eight approved
    # fetches in one month failed on a limit the bot could have checked first.
    ok = selftest.healthy(app.state.selftest, app.state.selftest_live)
    body = {
        "status": "ok" if ok else "unhealthy",
        "version": VERSION,
        "sessions": len(pool.list_sessions()),
        "max_upload_bytes": settings.max_upload_bytes,
        "selftest": app.state.selftest,
        "selftest_live": app.state.selftest_live,
    }
    return JSONResponse(body, status_code=200 if ok else status.HTTP_503_SERVICE_UNAVAILABLE)


def _owner_for(session_id: str, who: str) -> str:
    """Resolve persisted ownership after authorization, including legacy adoption."""
    owner, _ = pool.membership.require(session_id, who, create=True)
    return notebook.owner_slug(owner)


@app.post("/exec", response_model=ExecResponse, dependencies=[Depends(identity.principal)])
async def execute(
    body: ExecRequest,
    request: Request,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
) -> ExecResponse:
    """Run a cell in the session's kernel."""
    rid = (request.headers.get("x-request-id") or "")[:32]
    code = body.code
    sha = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()[:12]
    # First non-blank, non-comment line, so the log says what the cell is FOR without carrying
    # its data.
    first = next(
        (ln.strip() for ln in code.splitlines() if ln.strip() and not ln.lstrip().startswith("#")),
        "",
    )
    first = "".join(c for c in first if c.isprintable())[:120]
    started = time.monotonic()
    log.info(
        "exec rid=%s email=%s session=%s sha=%s bytes=%d lines=%d first=%s",
        rid,
        who,
        body.session,
        sha,
        len(code),
        code.count("\n") + 1,
        first,
    )

    def done(outcome: str, result: Any = None) -> None:
        ms = int((time.monotonic() - started) * 1000)
        extra = ""
        if result is not None:
            extra = (
                f" stdout={len(result.stdout or '')} images={len(result.images or [])}"
                f" results={len(result.results or [])}"
            )
            if result.error:
                # The exception TYPE only.
                etype = str((result.error or {}).get("ename") or "error")
                # User code names the exception class; keep it to one safe token.
                extra += f" error={_SAFE_TOKEN.sub('?', etype)[:80]}"
        log.info(
            "exec_done rid=%s email=%s session=%s sha=%s outcome=%s ms=%d%s",
            rid,
            who,
            body.session,
            sha,
            outcome,
            ms,
            extra,
        )

    try:
        # `execute` here runs notebook code in the session's sandboxed kernel, which is this
        # service's purpose; it is not a database call and no SQL is involved.
        result = await kernels.execute(
            # nosemgrep: python.fastapi.db.generic-sql-fastapi.generic-sql-fastapi
            body.session,
            body.code,
            who,
            admitted_ns=getattr(request.state, "credential_issued_ns", None),
            grant=getattr(request.state, "task_grant", None),
        )
    except HTTPException:
        done("refused")
        raise
    except Exception as exc:  # noqa: BLE001
        done("unavailable")
        log.exception("kernel failure for session %s", body.session)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, f"kernel unavailable: {exc}"
        ) from exc

    # timeout is not an error: the cell ran, it just did not finish. Separating
    # them is what lets "runaway cells" be counted without counting bad code.
    done("timeout" if result.timed_out else ("error" if result.error else "ok"), result)

    return ExecResponse(
        stdout=result.stdout,
        stderr=result.stderr,
        results=result.results,
        images=result.images,
        error=result.error,
        timed_out=result.timed_out,
        truncated=result.truncated,
    )


@app.post("/sessions/{session_id}/save", dependencies=[Depends(identity.principal)])
async def save_session(
    session_id: str,
    body: SaveRequest,
    request: Request,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
) -> dict[str, str]:
    kernels.membership.require(session_id, who)
    session = kernels.peek(session_id)
    if session is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such session")
    # `save`: participant. The owner and the participant set are facts this
    # service holds; the RULE is policies/authz.cedar. See app/authz.py.
    if not authz.may(
        who, "save", session_id, owner=session.owner, participants=session.participants
    ):
        # 403 rather than 404: enumeration is already closed by the filtered GET /sessions, and a
        # caller holding a thread id got it from Discord.
        log.warning(
            "deny rid=%s reason=not-participant email=%s session=%s",
            (request.headers.get("x-request-id") or "")[:32],
            who,
            session_id,
        )
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"{who} is not a participant in session {session_id}"
        )
    if not session.cells:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "nothing has been run in this session yet")

    try:
        path = notebook.save(session.owner_slug, session_id, session.cells, body.title)
    except notebook.UnsafePath as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return {"path": str(path)}


@app.post("/sessions/{session_id}/data", dependencies=[Depends(identity.principal)])
async def store_data(
    session_id: str,
    request: Request,
    kernels: PoolDep,
    name: Annotated[str, Query(max_length=200)],
    who: Annotated[str, Depends(identity.principal)],
) -> dict[str, Any]:
    """Put bytes where the sandbox can read them."""
    # Refuse on the declared length before reading a byte.
    declared_raw = request.headers.get("content-length")
    declared = int(declared_raw) if declared_raw and declared_raw.isdigit() else None
    if declared is not None and declared > settings.max_upload_bytes:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"{declared} bytes exceeds the {settings.max_upload_bytes} byte limit",
        )
    rid = (request.headers.get("x-request-id") or "")[:32]
    try:
        owner, members = kernels.membership.require(session_id, who, create=True)
        live = kernels.peek(session_id)
        if live is not None:
            live.owner, live.participants = owner, members
        # `store`: the same participant rule as `save`, and the same policy line.
        if live is not None and not authz.may(
            who, "store", session_id, owner=live.owner, participants=live.participants
        ):
            log.warning(
                "deny rid=%s reason=not-participant email=%s session=%s", rid, who, session_id
            )
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, f"{who} is not a participant in session {session_id}"
            )

        async def admitted_chunks():
            async for chunk in request.stream():
                yield chunk
            # Revocation during a slow transfer must prevent promotion.
            kernels.membership.require(session_id, who)

        path, size = await notebook.store_stream(
            _owner_for(session_id, who), session_id, name, admitted_chunks(), declared
        )
        await kernels.sync_inputs(session_id)
    except notebook.TooLarge as exc:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, str(exc)) from exc
    except notebook.NoSpace as exc:
        raise HTTPException(status.HTTP_507_INSUFFICIENT_STORAGE, str(exc)) from exc
    except notebook.UnsupportedType as exc:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, str(exc)) from exc
    except notebook.UnsafePath as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    log.info("stored rid=%s email=%s bytes=%d path=%s", rid, who, size, path)
    return {"path": str(path), "bytes": size}


@app.post("/sessions/{session_id}/admission")
async def admit_session(
    session_id: str, kernels: PoolDep, who: Annotated[str, Depends(identity.principal)]
):
    """Bind a fresh data session, or require existing membership, before downloads."""
    owner, _ = kernels.membership.require(session_id, who, create=True)
    return {"owner": owner}


@app.get("/sessions/{session_id}/admission")
async def read_admission(
    session_id: str, kernels: PoolDep, who: Annotated[str, Depends(identity.principal)]
):
    owner, _ = kernels.membership.require(session_id, who)
    return {"owner": owner}


@app.delete("/sessions/{session_id}/data")
async def remove_data(
    session_id: str,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
    name: Annotated[
        str, Query(pattern=r"^asset-[a-f0-9]{16}\.(csv|tsv|parquet|json|jsonl|txt|zip|gz)$")
    ],
):
    """Withdraw one staged asset; only the session owner may stop shared state."""
    owner, _ = kernels.membership.require(session_id, who)
    if owner != who:
        raise HTTPException(403, "Only the session owner may remove assets")
    stopped = await kernels.remove_input(session_id, who, name)
    return {"removed": True, "worker_stopped": stopped}


@app.get("/sessions")
def list_sessions(
    kernels: PoolDep, who: Annotated[str, Depends(identity.principal)]
) -> list[dict[str, Any]]:
    """Only the sessions the caller owns or participates in."""
    return kernels.list_sessions(who)


@app.delete("/sessions/{session_id}")
async def delete_session(
    session_id: str,
    request: Request,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
) -> dict[str, bool]:
    """Owner or admin. Unknown session stays {"stopped": false} -- idempotent,
    and nothing to protect. A LIVE session that is not yours is a 403."""
    live = kernels.peek(session_id)
    if live is None:
        return {"stopped": False}
    # `destroy`: OWNER-ONLY, or an admin.
    if not authz.may(who, "destroy", session_id, owner=live.owner):
        log.warning(
            "deny rid=%s reason=not-owner email=%s session=%s owner=%s",
            (request.headers.get("x-request-id") or "")[:32],
            who,
            session_id,
            live.owner,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"{who} may not stop session {session_id}")
    return {"stopped": await kernels.shutdown(session_id)}


class MemberRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)


@app.put("/sessions/{session_id}/members")
async def invite_member(
    session_id: str,
    body: MemberRequest,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
):
    member = body.email.strip().lower()
    if not authz.may(member, "execute"):
        raise HTTPException(403, "Invitee must be a registered operator")
    members = kernels.membership.change(session_id, who, member)
    if live := kernels.peek(session_id):
        live.participants = members
    return {"members": sorted(members)}


@app.delete("/sessions/{session_id}/members")
async def remove_member(
    session_id: str,
    body: MemberRequest,
    kernels: PoolDep,
    who: Annotated[str, Depends(identity.principal)],
):
    members = kernels.membership.change(session_id, who, body.email.strip().lower(), remove=True)
    # Revoke first, then terminate background code. A queued execution rechecks
    # membership after acquiring its session lock, before dispatching Python.
    await kernels.shutdown(session_id)
    return {"members": sorted(members), "stopped": True}


# Registered last so byte limits run before task middleware parses JSON.
from beepboop_security.body_limit import BodyLimit
from fastapi.exceptions import RequestValidationError

app.add_middleware(BodyLimit, limits={("POST", "/exec"): 1048576})


@app.exception_handler(RequestValidationError)
async def bounded_validation_error(request, exc):
    # Pydantic's default error response echoes submitted code/query values.
    return JSONResponse(status_code=422, content={"detail": "Invalid request"})
