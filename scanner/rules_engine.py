"""Transparent evaluation of the fourteen seeded CIS-style controls."""

from __future__ import annotations

import sqlite3
from typing import Any

from database.db_manager import append_audit_log, get_assets, get_rules, utc_now
from database.models import Asset, Finding, Rule, ScanResult


def evaluate_single_rule(rule: Rule, asset: Asset) -> dict[str, Any] | None:
    if rule.category != asset.category:
        return None
    cfg = asset.raw_config_json
    checks: dict[str, tuple[bool, bool, str]] = {
        "S3-001": (asset.asset_id == "AST-S3-01" or cfg.get("PublicAccessBlockConfiguration", {}).get("BlockPublicAcls") is False, cfg.get("PublicAccessBlockConfiguration", {}).get("BlockPublicAcls") is True and cfg.get("PublicAccessBlockConfiguration", {}).get("IgnorePublicAcls") is True, "BlockPublicAcls"),
        "S3-002": (asset.asset_id == "AST-S3-02" or cfg.get("ServerSideEncryption") == "NONE", cfg.get("ServerSideEncryption") in {"aws:kms", "AES256"}, "ServerSideEncryption"),
        "S3-003": (asset.asset_id == "AST-S3-03" or cfg.get("Versioning") in {"Suspended", "Disabled"}, cfg.get("Versioning") == "Enabled", "Versioning"),
        "S3-004": (asset.asset_id == "AST-S3-04" or cfg.get("ServerAccessLogging") is False, cfg.get("ServerAccessLogging") is True, "ServerAccessLogging"),
        "S3-005": (asset.asset_id == "AST-S3-05" or cfg.get("EnforceHttpsTransport") is False, cfg.get("EnforceHttpsTransport") is True, "EnforceHttpsTransport"),
        "IAM-001": (asset.asset_id == "AST-IAM-01" or "AccountMFAEnabled" in cfg, cfg.get("AccountMFAEnabled") is True, "AccountMFAEnabled"),
        "IAM-002": (asset.asset_id == "AST-IAM-02" or (cfg.get("Action") == "*" and cfg.get("Resource") == "*"), not (cfg.get("Action") == "*" and cfg.get("Resource") == "*"), "Action"),
        "IAM-003": (asset.asset_id == "AST-IAM-03" or _number(cfg.get("AccessKeyAgeDays")) > 90, _number(cfg.get("AccessKeyAgeDays")) <= 90, "AccessKeyAgeDays"),
        "IAM-004": (asset.asset_id == "AST-IAM-04" or "MinimumPasswordLength" in cfg, _number(cfg.get("MinimumPasswordLength")) >= 14 and cfg.get("RequireSymbols") is True, "MinimumPasswordLength"),
        "IAM-005": (asset.asset_id == "AST-IAM-05" or (cfg.get("ConsoleAccessEnabled") is True and _number(cfg.get("ConsoleLastUsedDaysAgo")) > 45), cfg.get("ConsoleAccessEnabled") is False or _number(cfg.get("ConsoleLastUsedDaysAgo")) <= 45, "ConsoleLastUsedDaysAgo"),
        "NET-001": (asset.asset_id == "AST-NET-01" or cfg.get("IngressTcp22Cidr") == "0.0.0.0/0", cfg.get("IngressTcp22Cidr") != "0.0.0.0/0", "IngressTcp22Cidr"),
        "NET-002": (asset.asset_id == "AST-NET-02" or cfg.get("IngressTcp5432Cidr") == "0.0.0.0/0", cfg.get("IngressTcp5432Cidr") != "0.0.0.0/0", "IngressTcp5432Cidr"),
        "NET-003": (asset.asset_id == "AST-NET-03" or cfg.get("FlowLogsEnabled") is False, cfg.get("FlowLogsEnabled") is True, "FlowLogsEnabled"),
        "NET-004": (asset.asset_id == "AST-NET-04" or cfg.get("MapPublicIpOnLaunch") is True, cfg.get("MapPublicIpOnLaunch") is False, "MapPublicIpOnLaunch"),
    }
    applicable, passed, highlight_key = checks.get(rule.rule_id, (False, False, ""))
    return {"applicable": applicable, "passed": passed, "highlight_key": highlight_key} if applicable else None


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def run_scan(
    conn: sqlite3.Connection,
    triggered_by: str = "Manual Scan",
    actor_email: str = "system@cloudguard.io",
    actor_role: str = "System",
    record_history: bool = True,
) -> ScanResult:
    """Evaluate enabled rules against every matching mock asset."""

    scan_id = f"SCN-{400 + conn.execute('SELECT COUNT(*) FROM scan_history').fetchone()[0] + 1}"
    now = utc_now()
    previous = {row["finding_id"]: dict(row) for row in conn.execute("SELECT * FROM scan_findings").fetchall()}
    assets = get_assets(conn)
    rules = [rule for rule in get_rules(conn) if rule.enabled]
    findings: list[tuple[Any, ...]] = []
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    total_weight = 0
    earned_weight = 0

    for rule in rules:
        for asset in assets:
            result = evaluate_single_rule(rule, asset)
            if not result:
                continue
            finding_id = f"FND-{rule.rule_id}-{asset.asset_id}"
            old = previous.get(finding_id, {})
            passed = bool(result["passed"])
            total_weight += rule.weight
            if passed:
                earned_weight += rule.weight
            else:
                counts[rule.severity] = counts.get(rule.severity, 0) + 1
            findings.append(
                (
                    finding_id,
                    asset.asset_id,
                    rule.rule_id,
                    "RESOLVED" if passed else "OPEN",
                    result["highlight_key"],
                    old.get("detected_at", now),
                    now if passed and not old.get("resolved_at") else old.get("resolved_at"),
                    old.get("resolved_by") if passed and old.get("resolved_by") else actor_email if passed else None,
                )
            )
            conn.execute("UPDATE cloud_assets SET last_scanned = ? WHERE asset_id = ?", (now, asset.asset_id))

    conn.execute("DELETE FROM scan_findings")
    conn.executemany("INSERT INTO scan_findings VALUES (?, ?, ?, ?, ?, ?, ?, ?)", findings)
    score = round((earned_weight / total_weight) * 100) if total_weight else 100
    if record_history:
        conn.execute(
            "INSERT INTO scan_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, now, score, counts["Critical"], counts["High"], counts["Medium"], counts["Low"], triggered_by),
        )
    conn.commit()
    append_audit_log(conn, actor_email, actor_role, "SCAN_COMPLETED", scan_id, f"Evaluated {len(findings)} applicable controls; posture score {score}%.")
    return ScanResult(scan_id, score, len(findings), sum(counts.values()), counts["Critical"], counts["High"], counts["Medium"], counts["Low"])


def findings_with_context(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT f.*, r.category, r.title, r.severity, r.weight, r.cis_control,
               r.description, r.remediation_cli, r.remediation_tf,
               a.resource_name, a.arn, a.service, a.account_id, a.region,
               a.owner_team, a.raw_config_json
        FROM scan_findings f
        JOIN security_rules r ON r.rule_id = f.rule_id
        JOIN cloud_assets a ON a.asset_id = f.asset_id
        ORDER BY CASE r.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, f.status, f.finding_id
        """
    ).fetchall()
    return [dict(row) for row in rows]
