"""ALB linting checks (read-only elbv2)."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError


@dataclass
class Finding:
    status: str  # PASS | FAIL | WARN
    code: str
    message: str
    load_balancer_arn: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class LintReport:
    findings: list[Finding]
    load_balancers_checked: int

    @property
    def has_fail(self) -> bool:
        return any(f.status == "FAIL" for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "load_balancers_checked": self.load_balancers_checked,
            "has_fail": self.has_fail,
            "findings": [asdict(f) for f in self.findings],
        }


def _safe_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs), None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        return None, f"{code}: {msg}"
    except BotoCoreError as exc:
        return None, str(exc)


def extract_host_headers(conditions: list[dict[str, Any]]) -> list[str]:
    """Return Host header values from a listener rule's Conditions."""
    hosts: list[str] = []
    for cond in conditions or []:
        field = (cond.get("Field") or "").lower()
        if field != "host-header":
            continue
        cfg = cond.get("HostHeaderConfig") or {}
        values = list(cfg.get("Values") or [])
        if not values and cond.get("Values"):
            values = list(cond["Values"])
        hosts.extend(values)
    return hosts


def find_duplicate_hosts(
    rules: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """
    Map host -> list of rule ARNs that claim it (same listener).
    Only hosts appearing on more than one rule are returned.
    """
    host_to_rules: dict[str, list[str]] = defaultdict(list)
    for rule in rules:
        if rule.get("IsDefault"):
            continue
        arn = rule.get("RuleArn") or rule.get("Priority", "?")
        for host in extract_host_headers(rule.get("Conditions") or []):
            host_to_rules[host].append(str(arn))
    return {h: arns for h, arns in host_to_rules.items() if len(arns) > 1}


def _paginate(client, method: str, result_key: str, **kwargs) -> list[Any]:
    items: list[Any] = []
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(result_key) or [])
    return items


def lint_load_balancer(elbv2, lb: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    lb_arn = lb.get("LoadBalancerArn", "")
    lb_name = lb.get("LoadBalancerName", lb_arn)

    # Listeners
    listeners, err = _safe_call(
        _paginate, elbv2, "describe_listeners", "Listeners", LoadBalancerArn=lb_arn
    )
    if err:
        findings.append(
            Finding(
                status="FAIL",
                code="listeners_describe",
                message=f"Could not describe listeners: {err}",
                load_balancer_arn=lb_arn,
            )
        )
        return findings

    https_listeners = [
        l for l in (listeners or []) if int(l.get("Port", 0)) == 443 or (l.get("Protocol") or "").upper() == "HTTPS"
    ]
    if not https_listeners:
        findings.append(
            Finding(
                status="WARN",
                code="no_https_listener",
                message=f"{lb_name}: no HTTPS (443) listener.",
                load_balancer_arn=lb_arn,
            )
        )
    else:
        findings.append(
            Finding(
                status="PASS",
                code="https_listener",
                message=f"{lb_name}: HTTPS listener present.",
                load_balancer_arn=lb_arn,
                detail={"count": len(https_listeners)},
            )
        )

    # Rules — duplicate Host headers per listener
    for listener in listeners or []:
        listener_arn = listener.get("ListenerArn")
        rules, rules_err = _safe_call(
            _paginate, elbv2, "describe_rules", "Rules", ListenerArn=listener_arn
        )
        if rules_err:
            findings.append(
                Finding(
                    status="WARN",
                    code="rules_describe",
                    message=f"Could not describe rules for listener: {rules_err}",
                    load_balancer_arn=lb_arn,
                    detail={"listener_arn": listener_arn},
                )
            )
            continue

        dupes = find_duplicate_hosts(rules or [])
        if dupes:
            for host, rule_arns in sorted(dupes.items()):
                findings.append(
                    Finding(
                        status="FAIL",
                        code="duplicate_host_header",
                        message=f"{lb_name}: duplicate Host header '{host}' across rules.",
                        load_balancer_arn=lb_arn,
                        detail={"host": host, "rule_arns": rule_arns, "listener_arn": listener_arn},
                    )
                )
        else:
            findings.append(
                Finding(
                    status="PASS",
                    code="host_headers_unique",
                    message=f"{lb_name}: no duplicate Host header rules on listener {listener.get('Port')}.",
                    load_balancer_arn=lb_arn,
                    detail={"listener_arn": listener_arn},
                )
            )

    # Target groups
    tgs, tg_err = _safe_call(
        _paginate,
        elbv2,
        "describe_target_groups",
        "TargetGroups",
        LoadBalancerArn=lb_arn,
    )
    if tg_err:
        findings.append(
            Finding(
                status="WARN",
                code="target_groups_describe",
                message=f"Could not describe target groups: {tg_err}",
                load_balancer_arn=lb_arn,
            )
        )
        return findings

    if not tgs:
        findings.append(
            Finding(
                status="WARN",
                code="no_target_groups",
                message=f"{lb_name}: no target groups attached.",
                load_balancer_arn=lb_arn,
            )
        )
        return findings

    for tg in tgs:
        tg_arn = tg.get("TargetGroupArn")
        tg_name = tg.get("TargetGroupName", tg_arn)
        health_resp, health_err = _safe_call(
            elbv2.describe_target_health, TargetGroupArn=tg_arn
        )
        if health_err:
            findings.append(
                Finding(
                    status="WARN",
                    code="target_health_describe",
                    message=f"Could not describe target health for {tg_name}: {health_err}",
                    load_balancer_arn=lb_arn,
                    detail={"target_group_arn": tg_arn},
                )
            )
            continue

        descriptions = (health_resp or {}).get("TargetHealthDescriptions") or []
        if len(descriptions) == 0:
            findings.append(
                Finding(
                    status="WARN",
                    code="zero_targets",
                    message=f"{lb_name}: target group '{tg_name}' has 0 registered targets.",
                    load_balancer_arn=lb_arn,
                    detail={"target_group_arn": tg_arn},
                )
            )
            continue

        # Treat explicit unhealthy as WARN; healthy/initial/unused ok
        truly_unhealthy = [
            d
            for d in descriptions
            if ((d.get("TargetHealth") or {}).get("State") or "").lower() == "unhealthy"
        ]
        if truly_unhealthy:
            findings.append(
                Finding(
                    status="WARN",
                    code="unhealthy_targets",
                    message=f"{lb_name}: target group '{tg_name}' has {len(truly_unhealthy)} unhealthy target(s).",
                    load_balancer_arn=lb_arn,
                    detail={
                        "target_group_arn": tg_arn,
                        "unhealthy_count": len(truly_unhealthy),
                        "total": len(descriptions),
                    },
                )
            )
        else:
            findings.append(
                Finding(
                    status="PASS",
                    code="target_health",
                    message=f"{lb_name}: target group '{tg_name}' has no unhealthy targets ({len(descriptions)} registered).",
                    load_balancer_arn=lb_arn,
                    detail={"target_group_arn": tg_arn, "count": len(descriptions)},
                )
            )

    return findings


def lint(
    load_balancer_arn: str | None = None,
    all_albs: bool = False,
    profile: str | None = None,
    region: str | None = None,
) -> LintReport:
    session_kwargs: dict[str, Any] = {}
    if profile:
        session_kwargs["profile_name"] = profile
    if region:
        session_kwargs["region_name"] = region

    session = boto3.Session(**session_kwargs)
    elbv2 = session.client("elbv2")

    findings: list[Finding] = []

    if load_balancer_arn:
        resp, err = _safe_call(elbv2.describe_load_balancers, LoadBalancerArns=[load_balancer_arn])
        if err:
            return LintReport(
                findings=[
                    Finding(
                        status="FAIL",
                        code="lb_describe",
                        message=f"Could not describe load balancer: {err}",
                        load_balancer_arn=load_balancer_arn,
                    )
                ],
                load_balancers_checked=0,
            )
        lbs = (resp or {}).get("LoadBalancers") or []
    elif all_albs:
        try:
            lbs = [
                lb
                for lb in _paginate(elbv2, "describe_load_balancers", "LoadBalancers")
                if (lb.get("Type") or "").lower() == "application"
            ]
        except (ClientError, BotoCoreError) as exc:
            return LintReport(
                findings=[
                    Finding(
                        status="FAIL",
                        code="lb_list",
                        message=f"Could not list load balancers: {exc}",
                    )
                ],
                load_balancers_checked=0,
            )
    else:
        return LintReport(
            findings=[
                Finding(
                    status="FAIL",
                    code="usage",
                    message="Provide --load-balancer-arn or --all.",
                )
            ],
            load_balancers_checked=0,
        )

    if not lbs:
        findings.append(
            Finding(
                status="WARN",
                code="no_load_balancers",
                message="No application load balancers found to check.",
            )
        )
        return LintReport(findings=findings, load_balancers_checked=0)

    for lb in lbs:
        findings.extend(lint_load_balancer(elbv2, lb))

    return LintReport(findings=findings, load_balancers_checked=len(lbs))


def format_text(report: LintReport) -> str:
    lines = [f"alb-lint: checked {report.load_balancers_checked} load balancer(s)"]
    for f in report.findings:
        lines.append(f"  [{f.status}] {f.code}: {f.message}")
    if report.has_fail:
        lines.append("Result: FAIL")
    else:
        lines.append("Result: OK (no FAIL findings)")
    return "\n".join(lines)
