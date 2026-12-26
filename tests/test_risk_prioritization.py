import pytest

from risk_prioritization import summarize_findings


def _finding(fid, title, severity="unverified", cvss=0, status="unverified", program=1):
    return {
        "id": fid, "program_id": program, "title": title,
        "severity": severity, "cvss_score": cvss,
        "verification_status": status,
    }


def test_priority_uses_higher_of_severity_floor_and_valid_cvss():
    result = summarize_findings([
        _finding(1, "Critical issue", "critical", 0),
        _finding(2, "Low but high CVSS", "low", 8.2),
        _finding(3, "Medium", "medium", 2.0),
    ])
    by_id = {item["finding_id"]: item for item in result["findings"]}
    assert by_id[1]["triage_score"] == 9.5
    assert by_id[1]["priority"] == "critical"
    assert by_id[2]["triage_score"] == 8.2
    assert by_id[2]["priority"] == "high"
    assert by_id[3]["triage_score"] == 5.5
    assert by_id[3]["priority"] == "medium"


@pytest.mark.parametrize("bad_score", [-1, 10.1, "nan", "invalid", float("inf")])
def test_invalid_cvss_is_ignored_without_crashing(bad_score):
    result = summarize_findings([_finding(1, "Signal", "low", bad_score)])
    assert result["findings"][0]["triage_score"] == 2.5
    assert result["findings"][0]["priority"] == "low"


def test_unverified_and_false_positive_states_are_never_promoted_to_confirmed():
    result = summarize_findings([
        _finding(1, "Unverified", "critical", 9.8, "unverified"),
        _finding(2, "False positive", "critical", 9.8, "false_positive"),
    ])
    by_id = {item["finding_id"]: item for item in result["findings"]}
    assert by_id[1]["priority"] == "critical"
    assert by_id[1]["confidence"] == "unverified"
    assert by_id[1]["human_verification_required"] is True
    assert by_id[2]["priority"] == "excluded"
    assert by_id[2]["human_verification_required"] is True
    assert result["priorities"]["excluded"] == 1


def test_correlation_only_groups_exact_normalized_titles_within_same_program():
    result = summarize_findings([
        _finding(1, "Missing HSTS Header"),
        _finding(2, " missing   hsts header "),
        _finding(3, "Missing HSTS Header", program=2),
        _finding(4, "Missing HSTS policy"),
    ])
    assert len(result["correlations"]) == 1
    group = result["correlations"][0]
    assert group["finding_ids"] == [1, 2]
    assert group["basis"] == "exact_normalized_title_match"
    assert group["review_required"] is True
    assert "root cause" in group["notice"]


def test_summary_is_read_only_and_reports_method_limits():
    source = _finding(7, "Test", "high", 7.5)
    before = dict(source)
    result = summarize_findings([source])
    assert source == before
    assert result["method"]["external_services_used"] is False
    assert result["method"]["records_modified"] is False
    assert result["method"]["severity_is_not_confirmation"] is True
