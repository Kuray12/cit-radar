"""Helpers shared by the routers."""

import json
from typing import Any


def csv_safe(value: Any) -> str:
    """Collected text can start with a formula character that a spreadsheet would execute."""
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
