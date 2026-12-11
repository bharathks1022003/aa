"""SQLite schema, seed data, query helpers, and audit persistence."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from config.settings import DATABASE_PATH, DATA_DIR
from database.models import Asset, Role, Rule, User


def utc_now() -> str:
    """Return a compact UTC timestamp suitable for SQLite and the UI."""

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _seed_hash(password: str) -> str:
    """Hash demo credentials using the same format as auth.rbac."""

    iterations = 240_000
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    ).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def get_connection(path: str | Path = DATABASE_PATH) -> sqlite3.Connection:
    """Open a connection with row access and foreign-key enforcement."""

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def initialize_database(path: str | Path = DATABASE_PATH) -> None:
    """Create the seven-table schema and seed it once."""

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_connection(path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS roles (
                role_id TEXT PRIMARY KEY,
                role_name TEXT NOT NULL,
                can_scan INTEGER NOT NULL,
                can_remediate INTEGER NOT NULL,
                can_edit_rules INTEGER NOT NULL,
                can_manage_users INTEGER NOT NULL,
                can_export INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role_id TEXT NOT NULL REFERENCES roles(role_id),
                department TEXT NOT NULL,
                last_login TEXT
            );
            CREATE TABLE IF NOT EXISTS cloud_assets (
                asset_id TEXT PRIMARY KEY,
                arn TEXT NOT NULL,
                resource_name TEXT NOT NULL,
                service TEXT NOT NULL,
                category TEXT NOT NULL,
                account_id TEXT NOT NULL,
                region TEXT NOT NULL,
                owner_team TEXT NOT NULL,
                raw_config_json TEXT NOT NULL,
                last_scanned TEXT
            );
            CREATE TABLE IF NOT EXISTS security_rules (
                rule_id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                weight INTEGER NOT NULL,
                cis_control TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                description TEXT NOT NULL,
                remediation_cli TEXT NOT NULL,
                remediation_tf TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_findings (
                finding_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL REFERENCES cloud_assets(asset_id),
                rule_id TEXT NOT NULL REFERENCES security_rules(rule_id),
                status TEXT NOT NULL,
                highlight_key TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                resolved_at TEXT,
                resolved_by TEXT
            );
            CREATE TABLE IF NOT EXISTS scan_history (
                scan_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                posture_score INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                triggered_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                log_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor_email TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_id TEXT NOT NULL,
                details TEXT NOT NULL
            );
            """
        )
        if conn.execute("SELECT COUNT(*) FROM roles").fetchone()[0] == 0:
            _seed_database(conn)
        conn.commit()
    finally:
        conn.close()


def _seed_database(conn: sqlite3.Connection) -> None:
    roles = [
        Role("ROLE-ADMIN", "Security Admin", True, True, True, True, True),
        Role("ROLE-AUDITOR", "Cloud Auditor", False, False, False, False, True),
        Role("ROLE-DEVOPS", "DevOps Engineer", True, True, False, False, True),
    ]
    conn.executemany(
        "INSERT INTO roles VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (r.role_id, r.role_name, r.can_scan, r.can_remediate, r.can_edit_rules, r.can_manage_users, r.can_export)
            for r in roles
        ],
    )

    users = [
        User("USR-101", "Rohan Kulkarni", "admin@cloudguard.io", _seed_hash("Admin@2026"), "ROLE-ADMIN", "Cloud Security Architecture", utc_now()),
        User("USR-102", "Meera Krishnan", "auditor@cloudguard.io", _seed_hash("Auditor@2026"), "ROLE-AUDITOR", "Enterprise GRC & Audit", utc_now()),
        User("USR-103", "Devansh Verma", "devops@cloudguard.io", _seed_hash("Devops@2026"), "ROLE-DEVOPS", "Cloud Infrastructure SRE", utc_now()),
    ]
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(u.user_id, u.full_name, u.email, u.password_hash, u.role_id, u.department, u.last_login) for u in users],
    )

    for asset in _seed_assets():
        conn.execute(
            "INSERT INTO cloud_assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                asset.asset_id,
                asset.arn,
                asset.resource_name,
                asset.service,
                asset.category,
                asset.account_id,
                asset.region,
                asset.owner_team,
                json.dumps(asset.raw_config_json),
                asset.last_scanned,
            ),
        )

    for rule in _seed_rules():
        conn.execute(
            "INSERT INTO security_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                rule.rule_id,
                rule.category,
                rule.title,
                rule.severity,
                rule.weight,
                rule.cis_control,
                rule.enabled,
                rule.description,
                rule.remediation_cli,
                rule.remediation_tf,
            ),
        )

    history = [
        ("SCN-401", "2026-12-01T08:00:00+00:00", 18, 4, 6, 4, 0, "Scheduled Collector"),
        ("SCN-402", "2026-12-04T10:30:00+00:00", 21, 4, 5, 4, 0, "Devansh Verma"),
        ("SCN-403", "2026-12-07T14:15:00+00:00", 24, 3, 6, 4, 0, "Rohan Kulkarni"),
        ("SCN-404", "2026-12-09T11:45:00+00:00", 19, 4, 6, 4, 0, "Scheduled Collector"),
    ]
    conn.executemany("INSERT INTO scan_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)", history)
    conn.execute(
        "INSERT INTO audit_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "AUD-9001",
            utc_now(),
            "system@cloudguard.io",
            "Collector",
            "BOTO3_SYNC",
            "org-9948210482",
            "Ingested 16 AWS resource configuration snapshots across 2 accounts.",
        ),
    )


def _seed_assets() -> list[Asset]:
    """Return the 16 mock AWS assets represented by the source prototype."""

    common_prod = "prod-core-849201948210"
    common_stage = "staging-sec-391048291044"
    assets = [
        Asset("AST-S3-01", "arn:aws:s3:::prod-pii-customer-documents", "prod-pii-customer-documents", "Amazon S3", "S3", common_prod, "ap-south-1", "Identity & Onboarding", {"BucketName": "prod-pii-customer-documents", "PublicAccessBlockConfiguration": {"BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "aws:kms", "Versioning": "Enabled", "ServerAccessLogging": True, "EnforceHttpsTransport": True}),
        Asset("AST-S3-02", "arn:aws:s3:::prod-finops-settlement-exports", "prod-finops-settlement-exports", "Amazon S3", "S3", common_prod, "us-east-1", "Payments & Ledger", {"BucketName": "prod-finops-settlement-exports", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "NONE", "Versioning": "Enabled", "ServerAccessLogging": True, "EnforceHttpsTransport": True}),
        Asset("AST-S3-03", "arn:aws:s3:::prod-iac-terraform-state-lock", "prod-iac-terraform-state-lock", "Amazon S3", "S3", common_prod, "ap-south-1", "Platform SRE", {"BucketName": "prod-iac-terraform-state-lock", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "aws:kms", "Versioning": "Suspended", "ServerAccessLogging": True, "EnforceHttpsTransport": True}),
        Asset("AST-S3-04", "arn:aws:s3:::staging-cloudtrail-audit-sink", "staging-cloudtrail-audit-sink", "Amazon S3", "S3", common_stage, "us-east-1", "SecOps Engineering", {"BucketName": "staging-cloudtrail-audit-sink", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "AES256", "Versioning": "Enabled", "ServerAccessLogging": False, "EnforceHttpsTransport": True}),
        Asset("AST-S3-05", "arn:aws:s3:::staging-partner-webhook-dropzone", "staging-partner-webhook-dropzone", "Amazon S3", "S3", common_stage, "ap-south-1", "API Gateway Team", {"BucketName": "staging-partner-webhook-dropzone", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "AES256", "Versioning": "Enabled", "ServerAccessLogging": True, "EnforceHttpsTransport": False}),
        Asset("AST-S3-06", "arn:aws:s3:::prod-ml-embeddings-vault", "prod-ml-embeddings-vault", "Amazon S3", "S3", common_prod, "ap-south-1", "AI Core Platform", {"BucketName": "prod-ml-embeddings-vault", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, "ServerSideEncryption": "aws:kms", "Versioning": "Enabled", "ServerAccessLogging": True, "EnforceHttpsTransport": True}),
        Asset("AST-IAM-01", "arn:aws:iam::849201948210:root", "aws-org-root-principal", "AWS IAM", "IAM", common_prod, "global", "Cloud Governance", {"Principal": "arn:aws:iam::849201948210:root", "AccountMFAEnabled": False, "RootAccessKeysActive": 0}),
        Asset("AST-IAM-02", "arn:aws:iam::849201948210:policy/github-actions-deploy-admin", "github-actions-deploy-admin", "AWS IAM", "IAM", common_prod, "global", "Release Engineering", {"PolicyName": "github-actions-deploy-admin", "Effect": "Allow", "Action": "*", "Resource": "*"}),
        Asset("AST-IAM-03", "arn:aws:iam::849201948210:user/svc-legacy-etl-worker", "svc-legacy-etl-worker", "AWS IAM", "IAM", common_prod, "global", "Data Warehouse", {"UserName": "svc-legacy-etl-worker", "AccessKeyId": "AKIA49201948210ETL99", "AccessKeyStatus": "Active", "AccessKeyAgeDays": 196, "ConsoleLastUsedDaysAgo": 12}),
        Asset("AST-IAM-04", "arn:aws:iam::391048291044:account-password-policy", "staging-account-password-policy", "AWS IAM", "IAM", common_stage, "global", "SecOps Engineering", {"MinimumPasswordLength": 8, "RequireSymbols": False, "RequireNumbers": True, "MaxPasswordAgeDays": 180}),
        Asset("AST-IAM-05", "arn:aws:iam::391048291044:user/contractor-temp-ops", "contractor-temp-ops", "AWS IAM", "IAM", common_stage, "global", "IT Access Control", {"UserName": "contractor-temp-ops", "ConsoleAccessEnabled": True, "ConsoleLastUsedDaysAgo": 74, "AccessKeyAgeDays": 20}),
        Asset("AST-NET-01", "arn:aws:ec2:ap-south-1:849201948210:security-group/sg-0a91f8b3c2d4e5501", "prod-ssh-bastion-sg", "Amazon VPC", "Network", common_prod, "ap-south-1", "Core Networking", {"GroupId": "sg-0a91f8b3c2d4e5501", "IngressTcp22Cidr": "0.0.0.0/0", "IngressTcp5432Cidr": "10.10.0.0/16", "EgressCidr": "0.0.0.0/0"}),
        Asset("AST-NET-02", "arn:aws:ec2:us-east-1:849201948210:security-group/sg-0b72c4d9e8f1a3302", "prod-aurora-postgres-db-sg", "Amazon VPC", "Network", common_prod, "us-east-1", "Database Reliability", {"GroupId": "sg-0b72c4d9e8f1a3302", "IngressTcp22Cidr": "10.10.0.0/16", "IngressTcp5432Cidr": "0.0.0.0/0", "Description": "Aurora PostgreSQL cluster SG"}),
        Asset("AST-NET-03", "arn:aws:ec2:ap-south-1:849201948210:vpc/vpc-0d55e9a2b4c8f7704", "prod-primary-workload-vpc", "Amazon VPC", "Network", common_prod, "ap-south-1", "Core Networking", {"VpcId": "vpc-0d55e9a2b4c8f7704", "CidrBlock": "10.10.0.0/16", "FlowLogsEnabled": False, "FlowLogDestination": "NONE"}),
        Asset("AST-NET-04", "arn:aws:ec2:us-east-1:391048291044:subnet/subnet-0c84d2e1f9a7b6603", "staging-backend-app-subnet-1a", "Amazon VPC", "Network", common_stage, "us-east-1", "Core Networking", {"SubnetId": "subnet-0c84d2e1f9a7b6603", "Tier": "Backend", "CidrBlock": "10.20.12.0/24", "MapPublicIpOnLaunch": True}),
        Asset("AST-NET-05", "arn:aws:ec2:ap-south-1:849201948210:security-group/sg-0e99a1b2c3d4e8805", "prod-internal-envoy-mesh-sg", "Amazon VPC", "Network", common_prod, "ap-south-1", "Service Mesh Team", {"GroupId": "sg-0e99a1b2c3d4e8805", "IngressTcp22Cidr": "10.10.0.0/16", "IngressTcp5432Cidr": "10.10.0.0/16", "IngressTcp443Cidr": "10.10.0.0/16"}),
    ]
    return assets


def _seed_rules() -> list[Rule]:
    entries = [
        ("S3-001", "S3", "S3 Block Public Access Disabled", "Critical", 25, "CIS 2.1.5", "Public access block must deny public ACLs and policies.", "aws s3api put-public-access-block --bucket {{RESOURCE_NAME}}", "aws_s3_bucket_public_access_block"),
        ("S3-002", "S3", "Server-Side Encryption Not Enforced", "High", 15, "CIS 2.1.1", "Bucket default encryption must use aws:kms or AES256.", "aws s3api put-bucket-encryption --bucket {{RESOURCE_NAME}}", "aws_s3_bucket_server_side_encryption_configuration"),
        ("S3-003", "S3", "Production Bucket Versioning Disabled", "Medium", 8, "CIS 2.1.3", "Production buckets must keep object versioning enabled.", "aws s3api put-bucket-versioning --bucket {{RESOURCE_NAME}} --versioning-configuration Status=Enabled", "aws_s3_bucket_versioning"),
        ("S3-004", "S3", "S3 Server Access Logging Disabled", "Medium", 8, "CIS 3.6", "Access logging must be enabled for investigation evidence.", "aws s3api put-bucket-logging --bucket {{RESOURCE_NAME}}", "aws_s3_bucket_logging"),
        ("S3-005", "S3", "Bucket Policy Allows Non-HTTPS Traffic", "High", 15, "CIS 2.1.2", "Buckets must deny requests where aws:SecureTransport is false.", "aws s3api put-bucket-policy --bucket {{RESOURCE_NAME}}", "aws_s3_bucket_policy"),
        ("IAM-001", "IAM", "Root Account MFA Disabled", "Critical", 25, "CIS 1.5", "The root principal must have hardware or virtual MFA enabled.", "aws iam enable-mfa-device --user-name root", "aws_iam_account_summary"),
        ("IAM-002", "IAM", "IAM Policy Grants Wildcard Admin Privileges", "Critical", 25, "CIS 1.16", "Identity policies must not allow Action=* on Resource=*.", "aws iam create-policy-version --policy-arn {{ARN}}", "aws_iam_policy"),
        ("IAM-003", "IAM", "Active Access Key Older Than 90 Days", "High", 15, "CIS 1.14", "Static IAM access keys must be rotated at least every 90 days.", "aws iam update-access-key --user-name {{RESOURCE_NAME}} --status Inactive", "aws_iam_access_key"),
        ("IAM-004", "IAM", "Password Policy Lacks 14-Character Minimum", "High", 15, "CIS 1.8", "Password policies require 14 characters and symbol complexity.", "aws iam update-account-password-policy --minimum-password-length 14 --require-symbols", "aws_iam_account_password_policy"),
        ("IAM-005", "IAM", "Dormant User Console Access", "Medium", 8, "CIS 1.12", "Dormant console access should be disabled after 45 days.", "aws iam delete-login-profile --user-name {{RESOURCE_NAME}}", "aws_iam_user"),
        ("NET-001", "Network", "Unrestricted SSH from 0.0.0.0/0", "Critical", 25, "CIS 5.2", "Security groups must not expose TCP/22 to the internet.", "aws ec2 revoke-security-group-ingress --group-id {{GROUP_ID}} --port 22", "aws_vpc_security_group_ingress_rule"),
        ("NET-002", "Network", "Database Port Exposed to 0.0.0.0/0", "High", 15, "CIS 5.3", "Database listeners must be limited to trusted private ranges.", "aws ec2 revoke-security-group-ingress --group-id {{GROUP_ID}} --port 5432", "aws_vpc_security_group_ingress_rule"),
        ("NET-003", "Network", "Production VPC Flow Logs Disabled", "Medium", 8, "CIS 3.9", "VPC Flow Logs must capture production traffic metadata.", "aws ec2 create-flow-logs --resource-type VPC --resource-ids {{VPC_ID}}", "aws_flow_log"),
        ("NET-004", "Network", "Backend Subnet Assigns Public IPv4", "High", 15, "CIS 5.1", "Backend subnets must not auto-assign public addresses.", "aws ec2 modify-subnet-attribute --subnet-id {{SUBNET_ID}} --no-map-public-ip-on-launch", "aws_subnet"),
    ]
    return [Rule(rule_id, category, title, severity, weight, cis, True, desc, cli, tf) for rule_id, category, title, severity, weight, cis, desc, cli, tf in entries]


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return dict(row)


def fetch_rows(conn: sqlite3.Connection, table: str, where: str = "", params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    """Read a table using a controlled table name and optional WHERE clause."""

    allowed = {"roles", "users", "cloud_assets", "security_rules", "scan_findings", "scan_history", "audit_logs"}
    if table not in allowed:
        raise ValueError(f"Unsupported table: {table}")
    query = f"SELECT * FROM {table} {where}"
    return [_row_to_dict(row) for row in conn.execute(query, tuple(params)).fetchall()]


def get_roles(conn: sqlite3.Connection) -> list[Role]:
    return [Role(**row) for row in fetch_rows(conn, "roles")]


def get_users(conn: sqlite3.Connection) -> list[User]:
    return [User(**row) for row in fetch_rows(conn, "users")]


def get_assets(conn: sqlite3.Connection) -> list[Asset]:
    return [Asset(**{**row, "raw_config_json": json.loads(row["raw_config_json"])}) for row in fetch_rows(conn, "cloud_assets")]


def get_rules(conn: sqlite3.Connection) -> list[Rule]:
    return [Rule(**row) for row in fetch_rows(conn, "security_rules")]


def get_user_by_email(conn: sqlite3.Connection, email: str) -> User | None:
    row = conn.execute("SELECT * FROM users WHERE lower(email) = lower(?)", (email.strip(),)).fetchone()
    return User(**dict(row)) if row else None


def get_role(conn: sqlite3.Connection, role_id: str) -> Role | None:
    row = conn.execute("SELECT * FROM roles WHERE role_id = ?", (role_id,)).fetchone()
    return Role(**dict(row)) if row else None


def append_audit_log(conn: sqlite3.Connection, actor_email: str, actor_role: str, action: str, target_id: str, details: str) -> None:
    next_id = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] + 9001
    conn.execute(
        "INSERT INTO audit_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
        (f"AUD-{next_id}", utc_now(), actor_email, actor_role, action, target_id, details),
    )
    conn.commit()


def create_user(conn: sqlite3.Connection, full_name: str, email: str, password_hash: str, role_id: str, department: str) -> str:
    user_id = f"USR-{100 + conn.execute('SELECT COUNT(*) FROM users').fetchone()[0] + 1}"
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, full_name.strip(), email.strip().lower(), password_hash, role_id, department.strip(), None),
    )
    conn.commit()
    return user_id


def update_rule(conn: sqlite3.Connection, rule_id: str, weight: int, enabled: bool) -> None:
    conn.execute("UPDATE security_rules SET weight = ?, enabled = ? WHERE rule_id = ?", (int(weight), int(enabled), rule_id))
    conn.commit()


def reset_database(path: str | Path = DATABASE_PATH) -> None:
    """Restore all seven tables to the seeded demo baseline."""

    initialize_database(path)
    conn = get_connection(path)
    try:
        for table in ("scan_findings", "audit_logs", "scan_history", "security_rules", "cloud_assets", "users", "roles"):
            conn.execute(f"DELETE FROM {table}")
        _seed_database(conn)
        conn.commit()
    finally:
        conn.close()
