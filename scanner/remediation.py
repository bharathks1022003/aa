"""Safe demo remediations that patch mock resource JSON and create audit evidence."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from database.db_manager import append_audit_log, utc_now


def _patch_config(rule_id: str, config: dict[str, Any]) -> dict[str, Any]:
    updated = dict(config)
    public_block = dict(updated.get("PublicAccessBlockConfiguration", {}))
    if rule_id == "S3-001":
        public_block.update({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        updated["PublicAccessBlockConfiguration"] = public_block
    elif rule_id == "S3-002":
        updated["ServerSideEncryption"] = "aws:kms"
    elif rule_id == "S3-003":
        updated["Versioning"] = "Enabled"
    elif rule_id == "S3-004":
        updated["ServerAccessLogging"] = True
    elif rule_id == "S3-005":
        updated["EnforceHttpsTransport"] = True
    elif rule_id == "IAM-001":
        updated["AccountMFAEnabled"] = True
    elif rule_id == "IAM-002":
        updated["Action"] = "s3:GetObject"
        updated["Resource"] = "arn:aws:s3:::prod-ml-embeddings-vault/*"
    elif rule_id == "IAM-003":
        updated["AccessKeyAgeDays"] = 0
        updated["AccessKeyStatus"] = "Rotated"
    elif rule_id == "IAM-004":
        updated.update({"MinimumPasswordLength": 14, "RequireSymbols": True, "MaxPasswordAgeDays": 90})
    elif rule_id == "IAM-005":
        updated["ConsoleAccessEnabled"] = False
    elif rule_id == "NET-001":
        updated["IngressTcp22Cidr"] = "10.10.0.0/16"
    elif rule_id == "NET-002":
        updated["IngressTcp5432Cidr"] = "10.10.0.0/16"
    elif rule_id == "NET-003":
        updated.update({"FlowLogsEnabled": True, "FlowLogDestination": "cloudwatch:/aws/vpc/prod-flow-logs"})
    elif rule_id == "NET-004":
        updated["MapPublicIpOnLaunch"] = False
    return updated


def remediate_finding(conn: sqlite3.Connection, finding_id: str, actor_email: str, actor_role: str) -> str:
    """Patch one finding's mock configuration and leave an audit record."""

    row = conn.execute(
        "SELECT f.*, a.resource_name, a.raw_config_json FROM scan_findings f JOIN cloud_assets a ON a.asset_id = f.asset_id WHERE f.finding_id = ?",
        (finding_id,),
    ).fetchone()
    if not row:
        raise ValueError("Finding no longer exists. Run a fresh scan.")
    config = _patch_config(row["rule_id"], json.loads(row["raw_config_json"]))
    conn.execute(
        "UPDATE cloud_assets SET raw_config_json = ?, last_scanned = ? WHERE asset_id = ?",
        (json.dumps(config), utc_now(), row["asset_id"]),
    )
    conn.commit()
    append_audit_log(conn, actor_email, actor_role, "REMEDIATION_APPLIED", finding_id, f"Patched mock configuration for {row['resource_name']} using {row['rule_id']}.")
    return row["resource_name"]


def simulate_drift(conn: sqlite3.Connection, asset_id: str, actor_email: str, actor_role: str) -> None:
    """Introduce a clearly labelled drift event for demonstrations."""

    row = conn.execute("SELECT raw_config_json, resource_name FROM cloud_assets WHERE asset_id = ?", (asset_id,)).fetchone()
    if not row:
        raise ValueError("Asset not found.")
    config = json.loads(row["raw_config_json"])
    if asset_id.startswith("AST-S3-"):
        config["EnforceHttpsTransport"] = False
    elif asset_id.startswith("AST-IAM-"):
        config["ConsoleAccessEnabled"] = True
        config["ConsoleLastUsedDaysAgo"] = 90
    else:
        config["FlowLogsEnabled"] = False
    conn.execute("UPDATE cloud_assets SET raw_config_json = ? WHERE asset_id = ?", (json.dumps(config), asset_id))
    conn.commit()
    append_audit_log(conn, actor_email, actor_role, "DRIFT_SIMULATED", asset_id, f"Injected demo drift into {row['resource_name']}.")
