"""Loading and validation of audit JSON files (schema v1, see docs/schema.md)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .controls import CONTROLS, VALID_STATUSES


class AuditValidationError(ValueError):
    """Raised when an audit document does not match schema v1."""


def validate_audit(data: Any) -> dict[str, Any]:
    """Validate an audit document and return it unchanged.

    Raises AuditValidationError with a human-readable reason on any problem.
    Unknown extra fields are tolerated for forward compatibility.
    """
    if not isinstance(data, dict):
        raise AuditValidationError("Audit document must be a JSON object.")

    version = data.get("schema_version")
    if not isinstance(version, str) or not version.startswith("1."):
        raise AuditValidationError(
            f"Unsupported schema_version {version!r}; expected a '1.x' string."
        )

    for field in ("audit_id", "collected_at", "hostname"):
        if not isinstance(data.get(field), str) or not data[field].strip():
            raise AuditValidationError(f"Missing or empty required field: {field}")

    if "is_sample" in data and not isinstance(data["is_sample"], bool):
        raise AuditValidationError("is_sample must be a boolean when present.")

    controls = data.get("controls")
    if not isinstance(controls, dict) or not controls:
        raise AuditValidationError("controls must be a non-empty object.")

    for key, entry in controls.items():
        if key not in CONTROLS:
            raise AuditValidationError(f"Unknown control key: {key!r}")
        if not isinstance(entry, dict):
            raise AuditValidationError(f"controls.{key} must be an object.")
        status = entry.get("status")
        if status not in VALID_STATUSES:
            raise AuditValidationError(
                f"controls.{key}.status must be one of {VALID_STATUSES}, got {status!r}."
            )
        if "summary" in entry and not isinstance(entry["summary"], str):
            raise AuditValidationError(f"controls.{key}.summary must be a string.")
        if "details" in entry and not isinstance(entry["details"], dict):
            raise AuditValidationError(f"controls.{key}.details must be an object.")

    missing = [k for k in CONTROLS if k not in controls]
    if missing:
        raise AuditValidationError(
            "Missing controls (collector should emit every control, using "
            f"'unknown' when a check cannot run): {', '.join(missing)}"
        )
    return data


def load_audit(path: str | Path) -> dict[str, Any]:
    """Read, parse and validate an audit JSON file."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise AuditValidationError(f"Cannot read audit file {p}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditValidationError(f"Audit file {p} is not valid JSON: {exc}") from exc
    return validate_audit(data)
