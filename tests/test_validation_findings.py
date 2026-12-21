import copy

import pytest

from winsecaudit.findings import build_findings
from winsecaudit.validation import AuditValidationError, validate_audit


def test_sample_audits_are_valid(sample_audit, earlier_audit):
    assert validate_audit(sample_audit) is sample_audit
    assert validate_audit(earlier_audit) is earlier_audit
    assert sample_audit["is_sample"] is True


@pytest.mark.parametrize("mutate", [
    lambda a: a.update(schema_version="2.0"),
    lambda a: a.pop("hostname"),
    lambda a: a["controls"].pop("defender"),
    lambda a: a["controls"]["defender"].update(status="great"),
    lambda a: a["controls"].update(unknown_control={"status": "pass"}),
    lambda a: a.update(controls={}),
])
def test_invalid_audits_rejected(sample_audit, mutate):
    audit = copy.deepcopy(sample_audit)
    mutate(audit)
    with pytest.raises(AuditValidationError):
        validate_audit(audit)


def test_findings_only_for_non_passing(sample_audit):
    findings = build_findings(sample_audit)
    assert {f.control for f in findings} == {"windows_update", "local_admins"}
    assert all(f.remediation for f in findings)


def test_findings_sorted_by_severity(earlier_audit):
    findings = build_findings(earlier_audit)
    severities = [f.severity for f in findings]
    order = ["critical", "high", "medium", "low", "info"]
    assert severities == sorted(severities, key=order.index)
    # Firewall failure is critical and must come first.
    assert findings[0].control == "firewall"
    assert findings[0].severity == "critical"
