"""WinSecAudit: Windows endpoint security auditing toolkit (analysis side)."""

__version__ = "1.0.0"

from .scoring import score_audit, ScoreResult
from .validation import load_audit, validate_audit, AuditValidationError
from .findings import build_findings, Finding

__all__ = [
    "__version__",
    "score_audit",
    "ScoreResult",
    "load_audit",
    "validate_audit",
    "AuditValidationError",
    "build_findings",
    "Finding",
]
