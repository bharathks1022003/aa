# CloudGuard CSPM

CloudGuard CSPM is a mock-first Streamlit security operations console based on the supplied HTML prototype. It demonstrates a complete cloud security posture workflow without requiring AWS credentials:

- RBAC login portal with Security Admin, Cloud Auditor, and DevOps Engineer roles.
- SQLite persistence across seven normalized tables.
- 16 seeded AWS S3, IAM, and Network assets.
- 14 transparent CIS-style rules with weighted posture scoring.
- Findings evidence, simulated remediation, drift injection, audit logging, and CSV/PDF exports.
- Optional Boto3 collector fallback when `AWS_MODE` is changed from `mock` to `live` in `config/settings.py`.

## Project structure

```text
cloudguard-cspm/
├── app.py
├── requirements.txt
├── README.md
├── .streamlit/config.toml
├── config/{__init__.py,settings.py}
├── database/{__init__.py,db_manager.py,models.py}
├── auth/{__init__.py,rbac.py}
├── scanner/{__init__.py,aws_connector.py,rules_engine.py,remediation.py}
└── utils/{__init__.py,scoring.py,exporters.py}
```

## Run locally

Use Python 3.10 or newer:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Open the URL printed by Streamlit. The SQLite database is created at `data/cloudguard.db` the first time the app starts; `data/` is runtime state and is intentionally not required in the source package.

## Demo accounts

| Role | Email | Password |
|---|---|---|
| Security Admin | `admin@cloudguard.io` | `Admin@2026` |
| Cloud Auditor | `auditor@cloudguard.io` | `Auditor@2026` |
| DevOps Engineer | `devops@cloudguard.io` | `Devops@2026` |

These are demonstration credentials only. Replace the seed users before using the project with real data.

## Notes

The default collector is mock mode so the dashboard is immediately runnable. The live collector is deliberately limited and should be expanded with the AWS services and controls appropriate to your environment before production use. Remediation actions in this package patch mock JSON and record audit evidence; they do not change AWS resources.
