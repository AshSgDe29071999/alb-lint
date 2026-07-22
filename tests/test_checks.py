"""Unit tests for alb-lint helpers."""

from __future__ import annotations

from alb_lint.checks import extract_host_headers, find_duplicate_hosts, format_text, LintReport, Finding


def test_extract_host_headers_from_config():
    conditions = [
        {
            "Field": "host-header",
            "HostHeaderConfig": {"Values": ["api.example.com", "www.example.com"]},
        },
        {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}},
    ]
    assert extract_host_headers(conditions) == ["api.example.com", "www.example.com"]


def test_find_duplicate_hosts():
    rules = [
        {
            "RuleArn": "arn:rule:1",
            "IsDefault": False,
            "Conditions": [
                {"Field": "host-header", "HostHeaderConfig": {"Values": ["a.example.com"]}}
            ],
        },
        {
            "RuleArn": "arn:rule:2",
            "IsDefault": False,
            "Conditions": [
                {"Field": "host-header", "Values": ["a.example.com"]}
            ],
        },
        {
            "RuleArn": "arn:rule:3",
            "IsDefault": False,
            "Conditions": [
                {"Field": "host-header", "HostHeaderConfig": {"Values": ["b.example.com"]}}
            ],
        },
        {
            "RuleArn": "arn:rule:default",
            "IsDefault": True,
            "Conditions": [],
        },
    ]
    dupes = find_duplicate_hosts(rules)
    assert "a.example.com" in dupes
    assert len(dupes["a.example.com"]) == 2
    assert "b.example.com" not in dupes


def test_format_text_reports_fail():
    report = LintReport(
        findings=[
            Finding(status="FAIL", code="duplicate_host_header", message="dup"),
            Finding(status="WARN", code="no_https_listener", message="no https"),
        ],
        load_balancers_checked=1,
    )
    text = format_text(report)
    assert "[FAIL]" in text
    assert "Result: FAIL" in text
    assert report.has_fail is True
