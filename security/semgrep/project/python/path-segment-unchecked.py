import os
import re
from pathlib import Path

ROOT = Path("/data")
SHA = re.compile(r"^[a-f0-9]{64}$")
ALLOWED = {"a.jsonl", "b.jsonl"}


def unchecked(doc_id):
    # ruleid: path-segment-unchecked
    return ROOT / doc_id


def unchecked_in_a_name(sha256: str):
    # ruleid: path-segment-unchecked
    return ROOT / f"{sha256}.json"


async def unchecked_request(request):
    name = request.path_params["name"]
    # ruleid: path-segment-unchecked
    return os.path.join("/data", name)


def unchecked_joinpath(base_dir, name):
    # ruleid: path-segment-unchecked
    return base_dir.joinpath(name)


def checked_by_a_caller_does_not_count(doc_id):
    return unchecked(doc_id)


def validator(doc_id):
    # ok: path-segment-unchecked
    return ROOT / segment(doc_id)


def pattern_guard(owner, sha256):
    if not SHA.match(owner) or not SHA.fullmatch(sha256 or ""):
        return None
    # ok: path-segment-unchecked
    return ROOT / owner / sha256


def set_guard(name):
    if name not in ALLOWED:
        raise ValueError(name)
    # ok: path-segment-unchecked
    return ROOT / name


def module_level_pattern_guard(sha256):
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("invalid content hash")
    # ok: path-segment-unchecked
    return ROOT / "quarantine" / sha256


def guard_after_the_join_is_too_late(sha256):
    # ruleid: path-segment-unchecked
    path = ROOT / sha256
    if not SHA.match(sha256):
        return None
    return path


def division_is_not_a_path(total, count):
    # ok: path-segment-unchecked
    return total / count


def fixed(base_dir):
    # ok: path-segment-unchecked
    return ROOT / "incoming" / "x.part"
