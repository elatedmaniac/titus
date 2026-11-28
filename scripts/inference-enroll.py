#!/usr/bin/env python3
"""Enroll the running agent's public workload keys; private keys never leave its volume.

Compatibility wrapper: the agent's inference and workload tokens share one keyring and
one enrollment, so this is `scripts/workload-enroll.py discord-bot`.
"""

import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "workload_enroll", Path(__file__).with_name("workload-enroll.py")
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.main(["discord-bot", *sys.argv[1:]])
