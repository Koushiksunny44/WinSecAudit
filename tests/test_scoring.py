from winsecaudit.controls import SCORED_CONTROLS
from winsecaudit.scoring import grade_for, score_audit


def test_weights_sum_to_100():
    assert sum(c.weight for c in SCORED_CONTROLS) == 100


def test_sample_score(sample_audit):
    result = score_audit(sample_audit)
    # Only windows_update (warn, 15) and local_admins (warn, 10) lose half points.
    assert result.score == 87.5
    assert result.grade == "B"
    assert result.coverage_percent == 100.0


def test_earlier_sample_scores_much_lower(earlier_audit, sample_audit):
    assert score_audit(earlier_audit).score < score_audit(sample_audit).score
    # failed_logins is unknown -> excluded, coverage 95%.
    assert score_audit(earlier_audit).coverage_percent == 95.0


def test_all_pass_is_100(audit_factory):
    audit = audit_factory(**{c.key: "pass" for c in SCORED_CONTROLS})
    result = score_audit(audit)
    assert result.score == 100.0 and result.grade == "A"


def test_all_fail_is_0(audit_factory):
    audit = audit_factory(**{c.key: "fail" for c in SCORED_CONTROLS})
    assert score_audit(audit).score == 0.0


def test_unknown_excluded_not_zeroed(audit_factory):
    audit = audit_factory(defender="unknown")
    result = score_audit(audit)
    assert result.coverage_percent == 80.0  # defender weight 20 excluded
    assert result.score > 0


def test_grades():
    assert [grade_for(s) for s in (95, 85, 75, 60, 10)] == ["A", "B", "C", "D", "F"]
