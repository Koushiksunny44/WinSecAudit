"""Turn control results into findings with severity and remediation text."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .controls import CONTROLS

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    control: str
    title: str
    status: str
    severity: str
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "control": self.control,
            "title": self.title,
            "status": self.status,
            "severity": self.severity,
            "summary": self.summary,
            "remediation": self.remediation,
        }


def _severity(control_key: str, status: str) -> str:
    if status == "pass":
        return "info"
    if status == "unknown":
        return "low"
    if status == "warn":
        # One step below the control's failure severity.
        order = ["critical", "high", "medium", "low"]
        fail = CONTROLS[control_key].fail_severity
        idx = order.index(fail) if fail in order else 2
        return order[min(idx + 1, len(order) - 1)]
    return CONTROLS[control_key].fail_severity


def build_findings(audit: dict[str, Any], include_passing: bool = False) -> list[Finding]:
    """Findings for every non-passing control, most severe first."""
    findings: list[Finding] = []
    for key, control in CONTROLS.items():
        entry = audit.get("controls", {}).get(key, {})
        status = entry.get("status", "unknown")
        if status == "pass" and not include_passing:
            continue
        if control.weight == 0 and status == "pass":
            continue
        summary = entry.get("summary") or f"{control.title}: {status}"
        remediation = (
            "No action required."
            if status == "pass"
            else "Re-run the collector with administrator rights to assess this control."
            if status == "unknown"
            else control.remediation
        )
        findings.append(
            Finding(
                control=key,
                title=control.title,
                status=status,
                severity=_severity(key, status),
                summary=summary,
                remediation=remediation,
            )
        )
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.title))
    return findings
