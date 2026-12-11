"""Typed records shared by the database, scanner, and UI layers."""

from dataclasses import dataclass, field
from typing import Any


JsonDict = dict[str, Any]


@dataclass
class Role:
    role_id: str
    role_name: str
    can_scan: bool
    can_remediate: bool
    can_edit_rules: bool
    can_manage_users: bool
    can_export: bool


@dataclass
class User:
    user_id: str
    full_name: str
    email: str
    password_hash: str
    role_id: str
    department: str
    last_login: str | None = None


@dataclass
class Asset:
    asset_id: str
    arn: str
    resource_name: str
    service: str
    category: str
    account_id: str
    region: str
    owner_team: str
    raw_config_json: JsonDict = field(default_factory=dict)
    last_scanned: str | None = None


@dataclass
class Rule:
    rule_id: str
    category: str
    title: str
    severity: str
    weight: int
    cis_control: str
    enabled: bool
    description: str
    remediation_cli: str
    remediation_tf: str


@dataclass
class Finding:
    finding_id: str
    asset_id: str
    rule_id: str
    status: str
    highlight_key: str
    detected_at: str
    resolved_at: str | None = None
    resolved_by: str | None = None


@dataclass
class ScanHistory:
    scan_id: str
    timestamp: str
    posture_score: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    triggered_by: str


@dataclass
class AuditLog:
    log_id: str
    timestamp: str
    actor_email: str
    actor_role: str
    action: str
    target_id: str
    details: str


@dataclass
class ScanResult:
    scan_id: str
    score: int
    total_checks: int
    open_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
