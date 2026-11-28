"""`unittest-summary.py START [TOP|-] [PATTERN]`: run `unittest discover` and end with the `N passed, M failed[, K skipped]` line test.sh reads."""

import os
import sys
import unittest

start = sys.argv[1]
top = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != "-" else None
pattern = sys.argv[3] if len(sys.argv) > 3 else "test*.py"
suite = unittest.defaultTestLoader.discover(start, pattern=pattern, top_level_dir=top)
r = unittest.TextTestRunner(verbosity=1).run(suite)
bad = len(r.failures) + len(r.errors) + len(r.unexpectedSuccesses)
skip = f", {len(r.skipped)} skipped" if r.skipped else ""
print(f"{r.testsRun - bad - len(r.skipped)} passed, {bad} failed{skip}")
strict = os.environ.get("UNITTEST_FAIL_ON_SKIP") == "1"  # skipped is not passed
sys.exit(1 if bad or r.testsRun == 0 or (strict and r.skipped) else 0)
