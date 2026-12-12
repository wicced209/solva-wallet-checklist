# Copyright 2026 Jesse Armando Martinez Junior
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""Run from the repository root: python3 examples/example.py"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from wallet_checklist import (  # noqa: E402
    backup_plan,
    presign_flags,
    score_checklist,
    verify_address,
)

print(json.dumps(score_checklist({
    "offline_backup_exists": True,
    "device_lock_enabled": True,
    "hot_cold_separation": "unknown",
}), indent=2))
print(json.dumps(
    verify_address("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"), indent=2))
print(json.dumps(presign_flags({
    "to": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
    "method": "approve",
    "allowance": "unlimited",
}), indent=2))
print(json.dumps(backup_plan(
    copies=3, locations=["home safe", "bank box", "family"]), indent=2))
