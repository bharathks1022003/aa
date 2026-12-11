"""Central configuration for the CloudGuard CSPM demo application."""

from pathlib import Path

APP_NAME = "CloudGuard CSPM"
APP_VERSION = "1.0.0"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_PATH = DATA_DIR / "cloudguard.db"

AWS_MODE = "mock"  # Change to "live" after configuring boto3 credentials.
DEFAULT_SCOPE = "ALL"
ACCOUNT_SCOPES = {
    "ALL": "All accounts",
    "prod-core-849201948210": "Production / Core",
    "staging-sec-391048291044": "Staging / Security",
}

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
}

TABLES = (
    "roles",
    "users",
    "cloud_assets",
    "security_rules",
    "scan_findings",
    "scan_history",
    "audit_logs",
)
