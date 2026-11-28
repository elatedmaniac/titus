"""Single-session worker. No external listener, identity, credentials or peers."""

import base64
from contextlib import asynccontextmanager
from dataclasses import asdict
import os
from pathlib import Path
import shutil

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app import notebook
from .kernels import pool

SESSION = os.environ["WORKER_SESSION"]
OWNER = os.environ["WORKER_OWNER"]
ROOT = notebook.session_dir(OWNER, SESSION)


def sync_inputs():
    ROOT.mkdir(parents=True, exist_ok=True)
    # Only regular top-level input files, not directories or symlinks. The
    # input volume is read-only; code writes into this container's tmpfs.
    for source in Path("/inputs").iterdir():
        if source.is_file() and not source.is_symlink():
            target = ROOT / source.name
            # Atomic replace prevents a code-created symlink redirecting copy.
            part = ROOT / (".input-" + os.urandom(12).hex())
            shutil.copyfile(source, part)
            part.replace(target)


@asynccontextmanager
async def lifespan(app):
    sync_inputs()
    await pool.start()
    yield
    await pool.stop()


app = FastAPI(lifespan=lifespan)


class Cell(BaseModel):
    code: str = Field(max_length=100_000)


@app.post("/health")
def health():
    return {"ok": True}


@app.post("/exec")
async def execute(body: Cell):
    result = await pool.execute(SESSION, body.code, "worker@invalid.test")
    return asdict(result)


@app.post("/sync")
def sync():
    sync_inputs()
    return {"ok": True}


@app.post("/export")
def export():
    files, total, skipped = [], 0, 0
    for path in ROOT.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        # Only relative regular files; supervisor repeats these checks against
        # hostile responses. No tar extraction, ownership or mode propagation.
        size = path.stat().st_size
        if len(files) >= 128 or total + size > 32 * 1024 * 1024:
            skipped += 1
            continue
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            data = f.read(32 * 1024 * 1024 - total + 1)
        total += len(data)
        if total > 32 * 1024 * 1024:
            raise HTTPException(413, "export grew beyond limit")
        files.append({"name": str(path.relative_to(ROOT)), "data": base64.b64encode(data).decode()})
    return {"files": files, "skipped": skipped}
