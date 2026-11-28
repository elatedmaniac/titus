"""Shared security conformance tests, run by the service boot harness."""

from pathlib import Path
import unittest


def main():
    directory = Path("/app/security_contract_tests")
    if not directory.is_dir():
        print("shared security tests missing: /app/security_contract_tests")
        print("0 passed, 1 failed")
        return 1
    suite = unittest.defaultTestLoader.discover(str(directory), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    failures = len(result.failures) + len(result.errors)
    print(f"{result.testsRun - failures} passed, {failures} failed")
    return 0 if result.wasSuccessful() and result.testsRun else 1


if __name__ == "__main__":
    raise SystemExit(main())
