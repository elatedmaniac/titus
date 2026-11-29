"""Counting checks for boot suites: `from _check import check, expect, summary`.

Installed next to the stdlib in every image (site-packages/_check.py) so any suite imports it
without a path change. Every helper counts, so the summary line a suite prints is the real
tally; an exception that escapes the suite is reported as one more failure before the
traceback, so an aborted suite still says how far it got.
"""

from __future__ import annotations

import linecache
import os
import sys
import traceback
import unittest

passed = 0
failed = 0
skipped = 0  # reported apart: skipped is not passed
_reported = False


def _pass(label: str) -> bool:
    global passed
    passed += 1
    print(f"  [PASS] {label}")
    return True


def _fail(label: str, detail: str = "") -> bool:
    global failed
    failed += 1
    print(f"  [FAIL] {label}{(' — ' + detail) if detail else ''}")
    return False


def check(label: str, got, want=True) -> bool:
    """Pass when `got == want` (default: `got == True`, so pass a bool or give `want`)."""
    if got == want:
        return _pass(label)
    return _fail(label, f"got {got!r}, want {want!r}")


def check_true(label: str, ok, detail: str = "") -> bool:
    """Pass when `ok` is truthy."""
    return _pass(label) if ok else _fail(label, detail)


def expect(ok, detail: str = "") -> bool:
    """Pass when `ok` is truthy, labelled with the call's own source text, so a check whose
    expression already reads as its description is written once: `expect(r.status == 200)`.
    A label that says more than the expression is still `check_true(label, ok)`."""
    frame = sys._getframe(1)
    line = linecache.getline(frame.f_code.co_filename, frame.f_lineno).strip()
    label = line.removeprefix("expect(").removesuffix(")") if line.startswith("expect(") else line
    return _pass(label or "expect") if ok else _fail(label or "expect", detail)


def check_contains(label: str, haystack, needle) -> bool:
    if needle in haystack:
        return _pass(label)
    return _fail(label, f"{needle!r} not in {str(haystack)[:300]!r}")


def check_raises(label: str, fn, exc: type[BaseException] | tuple = Exception, match: str = ""):
    """Pass when `fn()` raises `exc` (and its text contains `match`). Returns the exception."""
    try:
        fn()
    except exc as e:  # noqa: BLE001 — the caller names what it expects
        if match and match not in str(e):
            _fail(label, f"raised {type(e).__name__} without {match!r}: {e}")
            return e
        _pass(label)
        return e
    except BaseException as e:  # noqa: BLE001 — the wrong exception is a failure, not a crash
        _fail(label, f"raised {type(e).__name__} instead: {e}")
        return e
    _fail(label, "did not raise")
    return None


def ok(label: str = "") -> bool:
    """Count one passed step in a suite that asserts and then records progress."""
    return _pass(label or "ok")


def section(fn) -> None:
    """Run one section of a suite; an exception it raises is one failure, and the suite
    goes on to its next section instead of hiding every later check."""
    try:
        fn()
    except Exception:  # noqa: BLE001 — reported and counted, not swallowed
        traceback.print_exc()
        _fail(f"section {getattr(fn, '__name__', fn)} raised")


def holds(test, *, examples: int = 100) -> bool:
    """Run one Hypothesis property (a function decorated with `@given`) as one counted check,
    labelled with the function's name.

    A boot suite must give the same verdict on every start, so by default the examples are
    derived from the test itself (`derandomize`) and nothing is read from or written to an
    example database. `PROPERTY_EXAMPLES=<n>` in the environment switches to `n` freshly
    random examples per property, for a search run by hand (docs/linting.md)."""
    # The character tables Hypothesis caches go to the tmpfs: the root filesystem is read-only.
    os.environ.setdefault("HYPOTHESIS_STORAGE_DIRECTORY", "/tmp/hypothesis")  # noqa: S108
    from hypothesis import HealthCheck, settings

    explore = os.environ.get("PROPERTY_EXAMPLES", "")
    label = test.__name__.replace("_", " ")
    configured = settings(
        max_examples=int(explore) if explore else examples,
        derandomize=not explore,
        database=None,
        deadline=None,
        suppress_health_check=list(HealthCheck),
    )(test)
    try:
        configured()
    except Exception:  # noqa: BLE001 — the falsifying example is printed with the traceback
        traceback.print_exc()
        return _fail(label)
    return _pass(label)


def summary() -> int:
    """Print the tally line the runner parses; return the exit code."""
    global _reported
    _reported = True
    tail = f", {skipped} skipped" if skipped else ""
    print(f"\n{passed} passed, {failed} failed{tail}")
    return 1 if failed else 0


def run_cases(*cases: type[unittest.TestCase]) -> int:
    """Run TestCase classes and fold their results into the tally; no summary line, so a
    suite can mix TestCases with check() sections. Returns how many failed."""
    global passed, failed, skipped
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in cases)
    result = unittest.TextTestRunner(verbosity=2, stream=sys.stdout).run(suite)
    bad = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses)
    passed += result.testsRun - bad - len(result.skipped)
    failed += bad
    skipped += len(result.skipped)
    return bad


def run_unittest(*cases: type[unittest.TestCase]) -> int:
    """Run TestCase classes, fold their results into the tally, print the summary."""
    run_cases(*cases)
    return summary()


_hook = sys.excepthook


def _escaped(kind, value, tb):  # an uncaught exception is one more failure, still reported
    global failed
    if not _reported and kind is not SystemExit:
        failed += 1
        traceback.print_exception(kind, value, tb)
        print(f"\n{passed} passed, {failed} failed")
        sys.stdout.flush()
        return
    _hook(kind, value, tb)


sys.excepthook = _escaped
