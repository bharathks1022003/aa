"""Dual-mode AWS inventory connector.

The default mock mode keeps the demo self-contained. Live mode is intentionally
conservative and only activates when boto3 credentials are already configured.
"""

from __future__ import annotations

from typing import Any

from config.settings import AWS_MODE
from database.db_manager import get_connection, get_assets
from database.models import Asset


class AwsConnector:
    def __init__(self, mode: str = AWS_MODE):
        self.mode = mode.lower()

    def collect(self, scope: str = "ALL") -> list[Asset]:
        if self.mode == "live":
            try:
                return self._collect_live(scope)
            except Exception:
                # A dashboard should remain usable if optional AWS credentials
                # are absent; the UI labels this as mock fallback.
                pass
        return self._collect_mock(scope)

    def _collect_mock(self, scope: str) -> list[Asset]:
        conn = get_connection()
        try:
            assets = get_assets(conn)
        finally:
            conn.close()
        return [asset for asset in assets if scope == "ALL" or asset.account_id == scope]

    def _collect_live(self, scope: str) -> list[Asset]:
        import boto3  # Imported only when live mode is selected.

        sts = boto3.client("sts")
        account_id = sts.get_caller_identity()["Account"]
        if scope != "ALL" and account_id not in scope:
            return []
        s3 = boto3.client("s3")
        assets: list[Asset] = []
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            config: dict[str, Any] = {"BucketName": name}
            try:
                config["Versioning"] = s3.get_bucket_versioning(Bucket=name).get("Status", "Suspended")
                config["ServerSideEncryption"] = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            except Exception:
                config.setdefault("Versioning", "Unknown")
                config.setdefault("ServerSideEncryption", "Unknown")
            assets.append(
                Asset(
                    asset_id=f"LIVE-S3-{len(assets) + 1:03d}",
                    arn=f"arn:aws:s3:::{name}",
                    resource_name=name,
                    service="Amazon S3",
                    category="S3",
                    account_id=account_id,
                    region="global",
                    owner_team="AWS Inventory",
                    raw_config_json=config,
                )
            )
        return assets
