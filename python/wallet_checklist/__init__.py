# Copyright 2026 Jesse Armando Martinez Junior
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""Client-side wallet security checklist library (non-custodial)."""

from .core import (
    CHECKLIST_ITEMS,
    SecretMaterialRefused,
    __version__,
    assert_no_secret_material,
    backup_plan,
    presign_flags,
    score_checklist,
    verify_address,
)

__all__ = [
    "CHECKLIST_ITEMS",
    "SecretMaterialRefused",
    "__version__",
    "assert_no_secret_material",
    "backup_plan",
    "presign_flags",
    "score_checklist",
    "verify_address",
]
