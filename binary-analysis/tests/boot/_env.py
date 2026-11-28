"""How the boot suites run."""

PREFIX = "REA_"
OVERLAY = {
    "REA_WORK_DIR": "/tmp/selftest-work/{suite}",
    "REA_VAULT_DIR": "/tmp/selftest-vault/{suite}",
    "REA_MEMBERS_DIR": "/tmp/selftest-members/{suite}",
    "TMPDIR": "/tmp",
    "REA_RESULTS_DIR": "/tmp/selftest-results/{suite}",
    "HOME": "/tmp/selftest-home/{suite}",
}
# The engine suite starts Ghidra on a real file; under gVisor that takes a minute or two.
TIMEOUT = 480.0
JOBS = 2
