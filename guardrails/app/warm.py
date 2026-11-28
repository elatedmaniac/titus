"""Build step: download the models, load them, and require the canaries to pass."""

from . import canary, checks

checks.load()
failures = canary.run()
for f in failures:
    print("CANARY FAIL", f)
raise SystemExit(1 if failures else 0)
