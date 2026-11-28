"""How the boot suites run."""

PREFIX = "VAULT_"
OVERLAY = {
    "VAULT_ROOT": "/tmp/selftest-vault/{suite}",
}
TIMEOUT = 120.0
JOBS = 2
