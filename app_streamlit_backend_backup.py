"""CloudGuard CSPM — Streamlit entrypoint and six-tab SOC dashboard."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from html import escape

import streamlit as st

from auth.rbac import authenticate_user, has_permission, register_user
from config.settings import ACCOUNT_SCOPES, APP_NAME, APP_VERSION, AWS_MODE, TABLES
from database.db_manager import (
    append_audit_log,
    fetch_rows,
    get_assets,
    get_connection,
    get_roles,
    get_rules,
    initialize_database,
    reset_database,
)
from scanner.remediation import remediate_finding, simulate_drift
from scanner.rules_engine import findings_with_context, run_scan
from utils.exporters import executive_pdf, findings_to_csv
from utils.scoring import calculate_posture


st.set_page_config(
    page_title="CloudGuard CSPM",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={"About": f"{APP_NAME} enterprise cloud security operations console — v{APP_VERSION}"},
)


def inject_theme() -> None:
    st.markdown(
        """
        <style>
        :root { color-scheme: dark; }
        .stApp { background: #080d17; color: #f8fafc; }
        .main .block-container { max-width: 100%; padding: .8rem 1.25rem 2.5rem; }
        [data-testid="stSidebar"] { width: 285px !important; background: #0d1421; border-right: 1px solid #243044; }
        [data-testid="stSidebar"] > div:first-child { padding: 1rem .85rem; }
        [data-testid="stSidebarNav"] { display: none; }
        [data-testid="stMetric"] { background: #111a2a; border: 1px solid #263653; padding: 12px; border-radius: 9px; }
        .stButton > button, .stDownloadButton > button { background: #172238; color: #f8fafc; border: 1px solid #2d3e60; border-radius: 7px; font-weight: 700; }
        .stButton > button:hover, .stDownloadButton > button:hover { border-color: #3b82f6; color: #fff; }
        .stButton > button[kind="primary"] { background: #2f6fed; border-color: #4382f5; }
        .stTextInput input, .stNumberInput input { background: #0b1220; color: #f8fafc; border-color: #2b3b57; }
        div[data-baseweb="select"] > div { background: #0b1220; border-color: #2b3b57; color: #f8fafc; }
        [data-testid="stSidebar"] .stRadio label { background: transparent; border-radius: 7px; padding: 6px 8px; color: #9fb2d1; }
        [data-testid="stSidebar"] .stRadio label:hover { background: #14213a; color: #fff; }
        [data-testid="stSidebar"] .stRadio label:has(input:checked) { background: #182d52; color: #fff; }
        .cg-brand { font-size: 1.25rem; font-weight: 800; letter-spacing: .02em; color: #f1f5f9; }
        .cg-brand strong, .cg-cyan { color: #08c7ee; }
        .cg-brand small { display: block; color: #6f86aa; font-size: .65rem; font-weight: 500; letter-spacing: .08em; margin-top: 1px; }
        .cg-subtitle { color: #8da1c2; margin-top: -8px; }
        .cg-chip { display: inline-block; padding: 3px 8px; border-radius: 5px; background: #172c55; color: #8cb9ff; font-size: .72rem; border: 1px solid #2465c8; }
        .cg-muted { color: #94a3b8; font-size: .85rem; }
        .cg-section-label { margin: 20px 8px 8px; color: #6680aa; font-size: .68rem; font-weight: 800; letter-spacing: .13em; }
        .cg-sidebar-foot { border-top: 1px solid #243044; margin-top: 20px; padding: 14px 4px 0; color: #8296b8; font-size: .75rem; }
        .cg-sidebar-foot b { color: #19dc9b; }
        .cg-login-shell { min-height: calc(100vh - 2rem); padding: 1.2rem 0 0; background-image: linear-gradient(rgba(22, 42, 72, .18) 1px, transparent 1px), linear-gradient(90deg, rgba(22, 42, 72, .18) 1px, transparent 1px); background-size: 48px 48px; }
        .cg-login-brand { font-size: 1.25rem; font-weight: 800; color: #f8fafc; }
        .cg-login-brand span { color: #08c7ee; }
        .cg-version { display: inline-block; margin-left: 14px; padding: 5px 8px; border: 1px solid #2465c8; border-radius: 5px; color: #8cb9ff; font: 700 .72rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-status { display: inline-block; margin: 55px 0 18px; padding: 8px 12px; border: 1px solid #087c6f; border-radius: 18px; background: rgba(0, 126, 111, .12); color: #4ff1c0; font-size: .78rem; font-weight: 800; letter-spacing: .04em; }
        .cg-hero h1 { max-width: 700px; margin: 0; font-size: clamp(2.2rem, 4vw, 4.1rem); line-height: 1.08; letter-spacing: -.045em; color: #fff; }
        .cg-hero p { max-width: 710px; margin: 18px 0 32px; color: #91add3; font-size: 1.05rem; line-height: 1.65; }
        .cg-org-card { max-width: 690px; padding: 22px; border: 1px solid #263653; border-radius: 9px; background: rgba(17, 26, 42, .86); }
        .cg-org-card .cg-org-head { display: flex; justify-content: space-between; color: #9db4d9; font-size: .76rem; font-weight: 800; letter-spacing: .08em; }
        .cg-org-id { color: #06c7ed; font: 700 .8rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-account { display: flex; justify-content: space-between; align-items: center; margin-top: 14px; padding: 14px; border: 1px solid #243653; border-radius: 7px; background: #0b1220; }
        .cg-account b { display: block; color: #f8fafc; font: 700 .85rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-account span { color: #829ac1; font-size: .78rem; }
        .cg-active { padding: 4px 8px; border: 1px solid #087c6f; border-radius: 4px; color: #4ff1c0; font-size: .68rem; font-weight: 800; }
        .cg-org-stats { display: flex; gap: 44px; margin-top: 24px; color: #8da5ca; font-size: .72rem; font-weight: 800; letter-spacing: .08em; }
        .cg-org-stats strong { display: block; margin-top: 5px; color: #f8fafc; font: 700 1.25rem ui-monospace, SFMono-Regular, Consolas, monospace; letter-spacing: 0; }
        .cg-org-stats strong.cyan { color: #07c7ef; }
        .cg-login-card { margin: 10px 0 0; padding: 26px; border-left: 1px solid #1e2e47; }
        .cg-login-card h2 { margin: 0 0 5px; color: #fff; font-size: 1.65rem; }
        .cg-login-card p { margin: 0 0 18px; color: #91add3; }
        .cg-credential { margin-top: 18px; padding: 12px; border: 1px solid #243653; border-radius: 7px; background: #101929; }
        .cg-credential b { color: #fff; }
        .cg-credential small { display: block; color: #8da5ca; margin-top: 3px; }
        .cg-topbar { display: flex; align-items: center; gap: 12px; min-height: 62px; padding-bottom: 10px; border-bottom: 1px solid #243044; }
        .cg-top-title { min-width: 205px; color: #fff; font-size: 1.1rem; font-weight: 800; }
        .cg-user-box { padding: 8px 12px; border: 1px solid #263653; border-radius: 8px; background: #111a2a; }
        .cg-user-box b { color: #fff; font-size: .82rem; }
        .cg-user-box small { display: block; color: #7892bb; font-size: .67rem; }
        .cg-kpi-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 14px; margin: 22px 0 16px; }
        .cg-kpi { min-height: 115px; padding: 16px; border: 1px solid #263653; border-radius: 9px; background: #111a2a; }
        .cg-kpi-label { color: #8da5ca; font-size: .72rem; font-weight: 800; letter-spacing: .08em; }
        .cg-kpi-value { margin-top: 10px; color: #f8fafc; font: 700 2rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-kpi-value.risk { color: #ff8c87; }
        .cg-kpi-note { margin-top: 7px; color: #7892bb; font-size: .72rem; }
        .cg-panel { padding: 18px; border: 1px solid #263653; border-radius: 9px; background: #111a2a; }
        .cg-panel h3 { margin: 0; color: #fff; font-size: 1rem; }
        .cg-panel p { margin: 4px 0 16px; color: #7892bb; font-size: .78rem; }
        .cg-trend svg { width: 100%; height: 225px; }
        .cg-ring { width: 142px; height: 142px; margin: 10px auto 14px; display: grid; place-items: center; border-radius: 50%; background: conic-gradient(#ff4d55 var(--score-angle), #243044 0); }
        .cg-ring::after { content: ''; width: 108px; height: 108px; position: absolute; border-radius: 50%; background: #111a2a; }
        .cg-ring-inner { position: relative; z-index: 1; text-align: center; color: #fff; font: 700 1.7rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-ring-inner small { display: block; color: #8da5ca; font: 700 .6rem sans-serif; letter-spacing: .08em; }
        .cg-category-row { margin: 18px 0; }
        .cg-category-head { display: flex; justify-content: space-between; color: #f8fafc; font-size: .82rem; font-weight: 700; }
        .cg-category-head span { color: #8da5ca; font: 700 .72rem ui-monospace, SFMono-Regular, Consolas, monospace; }
        .cg-category-track { height: 7px; margin-top: 9px; background: #0b1220; border: 1px solid #263653; border-radius: 5px; overflow: hidden; }
        .cg-category-fill { height: 100%; background: #25d4a4; }
        .cg-priority { margin-top: 16px; }
        .cg-priority-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
        .cg-priority-head h3 { margin: 0; color: #fff; font-size: 1rem; }
        .cg-priority-head p { margin: 3px 0 0; color: #7892bb; font-size: .76rem; }
        .cg-priority-head .cg-action { padding: 7px 10px; border: 1px solid #2b3e61; border-radius: 6px; color: #fff; font-size: .72rem; font-weight: 700; }
        .cg-table-wrap { overflow-x: auto; border: 1px solid #1e2638; border-radius: 8px; }
        .cg-table { width: 100%; border-collapse: collapse; color: #f1f5f9; font-size: .85rem; }
        .cg-table th { text-align: left; background: #111622; color: #93c5fd; padding: 8px 10px; border-bottom: 1px solid #1e2638; white-space: nowrap; }
        .cg-table td { padding: 8px 10px; border-bottom: 1px solid #1e2638; vertical-align: top; }
        .cg-table tr:last-child td { border-bottom: 0; }
        .cg-severity-label { display: inline-block; width: 90px; color: #cbd5e1; }
        .cg-severity-track { display: inline-block; width: calc(100% - 150px); height: 18px; background: #1e293b; border-radius: 4px; vertical-align: middle; overflow: hidden; }
        .cg-severity-bar { height: 100%; background: #3b82f6; }
        .cg-severity-count { display: inline-block; width: 45px; text-align: right; color: #cbd5e1; }
        @media (max-width: 1100px) { .cg-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .cg-top-title { min-width: 130px; } }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_table(rows: list[dict], columns: list[str] | None = None) -> None:
    """Render tabular data without requiring pandas' native extensions."""
    if not rows:
        st.info("No data available.")
        return

    columns = columns or list(rows[0].keys())

    def cell_text(value: object) -> str:
        if value is None:
            return ""
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, default=str)
        return escape(str(value))

    header = "".join(f"<th>{escape(str(column))}</th>" for column in columns)
    body = "".join(
        "<tr>"
        + "".join(f"<td>{cell_text(row.get(column))}</td>" for column in columns)
        + "</tr>"
        for row in rows
    )
    st.markdown(
        f'<div class="cg-table-wrap"><table class="cg-table"><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table></div>',
        unsafe_allow_html=True,
    )


def render_severity_bars(counts: dict[str, int]) -> None:
    """Render the severity breakdown without relying on st.bar_chart/pandas."""
    maximum = max(counts.values(), default=0)
    bars = []
    for severity, count in counts.items():
        width = round((count / maximum) * 100) if maximum else 0
        bars.append(
            f'<div style="margin:8px 0;">'
            f'<span class="cg-severity-label">{escape(str(severity))}</span>'
            f'<span class="cg-severity-track"><span class="cg-severity-bar" style="display:block;width:{width}%;"></span></span>'
            f'<span class="cg-severity-count">{count}</span>'
            f'</div>'
        )
    st.markdown("".join(bars) or '<span class="cg-muted">No open findings</span>', unsafe_allow_html=True)


def render_trend(history: list[dict]) -> str:
    """Render the posture trend as a lightweight inline SVG."""
    points = list(reversed(history))[:8]
    if not points:
        return '<span class="cg-muted">No historical scans recorded yet.</span>'

    width, height = 720, 220
    left, right, top, bottom = 42, 12, 18, 34
    chart_width = width - left - right
    chart_height = height - top - bottom
    coords = []
    for index, row in enumerate(points):
        score = max(0, min(100, int(row.get("posture_score", 0))))
        x = left + (chart_width * index / max(1, len(points) - 1))
        y = top + chart_height - (score / 100 * chart_height)
        label = str(row.get("timestamp", ""))[:10].replace("-", "/")
        coords.append((x, y, score, label))

    grid = "".join(
        f'<line x1="{left}" y1="{y}" x2="{width - right}" y2="{y}" stroke="#243044" stroke-dasharray="3 5" />'
        f'<text x="4" y="{y + 4}" fill="#6680aa" font-size="11">{value}%</text>'
        for value, y in ((100, top), (50, top + chart_height / 2), (0, top + chart_height))
    )
    polyline = " ".join(f"{x:.1f},{y:.1f}" for x, y, _, _ in coords)
    dots = "".join(
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="#111a2a" stroke="#3b82f6" stroke-width="3" />'
        f'<text x="{x:.1f}" y="{y - 11:.1f}" text-anchor="middle" fill="#f8fafc" font-size="11" font-weight="700">{score}%</text>'
        f'<text x="{x:.1f}" y="{height - 10}" text-anchor="middle" fill="#6680aa" font-size="10">{escape(label)}</text>'
        for x, y, score, label in coords
    )
    return f'<div class="cg-trend"><svg viewBox="0 0 {width} {height}" role="img" aria-label="Posture score trend">{grid}<polyline points="{polyline}" fill="none" stroke="#3b82f6" stroke-width="3" />{dots}</svg></div>'


def category_metrics(rows: list[dict]) -> list[tuple[str, str, int, int, int]]:
    labels = {"S3": "S3 Storage Security", "IAM": "IAM Identity & Privilege", "Network": "VPC & Perimeter Security"}
    result = []
    for category, label in labels.items():
        category_rows = [row for row in rows if row.get("category") == category]
        rule_ids = sorted({row.get("rule_id") for row in category_rows if row.get("rule_id")})
        passed = sum(
            1
            for rule_id in rule_ids
            if all(row.get("status") == "RESOLVED" for row in category_rows if row.get("rule_id") == rule_id)
        )
        result.append((category, label, passed, len(rule_ids), len(category_rows)))
    return result


def render_category_breakdown(rows: list[dict]) -> None:
    items = []
    for _, label, passed, total, _ in category_metrics(rows):
        percentage = round(passed / total * 100) if total else 0
        items.append(
            f'<div class="cg-category-row"><div class="cg-category-head"><b>{escape(label)} ({total} Rules)</b><span>{passed}/{total} ({percentage}%)</span></div>'
            f'<div class="cg-category-track"><div class="cg-category-fill" style="width:{percentage}%;"></div></div></div>'
        )
    st.markdown("".join(items), unsafe_allow_html=True)


def render_priority_table(rows: list[dict]) -> None:
    fields = ["Rule ID", "Severity", "Exposure Title", "Target Resource & ARN", "Category", "CIS Control", "Action"]
    table_rows = []
    for row in rows:
        table_rows.append(
            {
                "Rule ID": row.get("rule_id"),
                "Severity": row.get("severity"),
                "Exposure Title": row.get("title"),
                "Target Resource & ARN": f"{row.get('resource_name')} · {row.get('arn')}",
                "Category": row.get("category"),
                "CIS Control": row.get("cis_control"),
                "Action": "Inspect & Fix",
            }
        )
    render_table(table_rows, fields)


def render_login(conn) -> None:
    inject_theme()
    st.markdown('<div class="cg-login-shell">', unsafe_allow_html=True)
    left, right = st.columns([1.15, .9], gap="large")
    with left:
        st.markdown('<div class="cg-login-brand">🛡️ CloudGuard <span>CSPM</span><span class="cg-version">V4.8.2-ENT</span></div>', unsafe_allow_html=True)
        st.markdown('<div class="cg-status">● &nbsp; ALL COLLECTORS OPERATIONAL • BOTO3 READ-ONLY TELEMETRY SYNCED</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="cg-hero"><h1>Continuous Cloud Security Posture &amp;<br>Configuration Governance</h1>'
            '<p>Real-time policy evaluation engine across multi-account AWS infrastructure. Inspect S3 bucket ACLs, IAM privilege boundaries, and VPC security groups with automated remediation playbooks and SQLite-backed compliance auditing.</p></div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            '<div class="cg-org-card"><div class="cg-org-head"><span>CONNECTED ORGANIZATION SCOPE</span><span class="cg-org-id">org-9948210482</span></div>'
            '<div class="cg-account"><div><b>prod-core-849201948210</b><span>Production Workloads • ap-south-1, us-east-1</span></div><span class="cg-active">ACTIVE COLLECTOR</span></div>'
            '<div class="cg-account"><div><b>staging-sec-391048291044</b><span>Pre-Prod &amp; Security Tooling • ap-south-1, us-east-1</span></div><span class="cg-active">ACTIVE COLLECTOR</span></div>'
            '<div class="cg-org-stats"><div>POLICY RULES<strong>14 CIS Checks</strong></div><div>MONITORED ASSETS<strong>16 Resources</strong></div><div>PERSISTENCE<strong class="cyan">CloudGuardDB</strong></div></div></div>',
            unsafe_allow_html=True,
        )
        st.markdown('<div class="cg-muted" style="margin-top:70px;">CIS AWS Foundations Benchmark v3.0 • NIST 800-53 Rev.5</div>', unsafe_allow_html=True)
    with right:
        st.markdown('<div class="cg-login-card"><h2>Security Operations Sign-In</h2><p>Authenticate against <code>CloudGuardDB.users</code> with RBAC role enforcement</p>', unsafe_allow_html=True)
        login, register = st.tabs(["Sign in", "Register"])
        with login:
            with st.form("login_form"):
                email = st.text_input("Work Email", value="admin@cloudguard.io")
                password = st.text_input("Password", type="password", value="Admin@2026")
                submitted = st.form_submit_button("Authenticate Session", type="primary", use_container_width=True)
            if submitted:
                result = authenticate_user(conn, email, password)
                if result:
                    user, role = result
                    st.session_state.user = asdict(user)
                    st.session_state.role = asdict(role)
                    st.rerun()
                st.error("Invalid email or password.")
            st.markdown('<div class="cg-credential"><b>Security Admin</b> <span class="cg-chip">FULL READ/WRITE</span><small>admin@cloudguard.io &nbsp;/&nbsp; Admin@2026</small></div><div class="cg-credential"><b>Cloud Auditor</b> <span class="cg-chip">READ-ONLY COMPLIANCE</span><small>auditor@cloudguard.io &nbsp;/&nbsp; Auditor@2026</small></div><div class="cg-credential"><b>DevOps Engineer</b> <span class="cg-chip">REMEDIATION &amp; FIXER</span><small>devops@cloudguard.io &nbsp;/&nbsp; Devops@2026</small></div>', unsafe_allow_html=True)
        with register:
            roles = get_roles(conn)
            with st.form("register_form"):
                name = st.text_input("Full name")
                email = st.text_input("Work email")
                password = st.text_input("Password", type="password")
                department = st.text_input("Department", value="Security Operations")
                role_id = st.selectbox("Role", options=[r.role_id for r in roles], format_func=lambda rid: next(r.role_name for r in roles if r.role_id == rid))
                submitted = st.form_submit_button("Create account")
            if submitted:
                try:
                    register_user(conn, name, email, password, role_id, department)
                    st.success("Account created. Use the Sign in tab to continue.")
                except ValueError as exc:
                    st.error(str(exc))
        st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)


def scoped_findings(conn, scope: str) -> list[dict]:
    rows = findings_with_context(conn)
    return [row for row in rows if scope == "ALL" or row["account_id"] == scope]


def dataframe_for_findings(rows: list[dict]) -> list[dict]:
    fields = ["finding_id", "rule_id", "category", "severity", "status", "resource_name", "account_id", "region", "cis_control", "weight"]
    return [{field: row.get(field) for field in fields} for row in rows]


def render_overview(conn, user, role, scope: str) -> None:
    rows = scoped_findings(conn, scope)
    posture = calculate_posture(rows)
    history = fetch_rows(conn, "scan_history", "ORDER BY timestamp DESC LIMIT 10")
    open_count = posture["open_count"]
    passed_count = max(0, len(rows) - open_count)
    monitored_assets = len({row["asset_id"] for row in rows})
    latest_scan = history[0] if history else {}
    last_scan_time = str(latest_scan.get("timestamp", "—")).split("T")[-1][:8]
    risk_label = "AT RISK" if posture["score"] < 60 else "HEALTHY"
    latest_delta = "—"
    if len(history) > 1:
        latest_delta = f"{int(history[0].get('posture_score', 0)) - int(history[1].get('posture_score', 0)):+d}% delta"

    kpis = (
        '<div class="cg-kpi-grid">'
        f'<div class="cg-kpi"><div class="cg-kpi-label">POSTURE SCORE <span class="cg-chip">{risk_label}</span></div><div class="cg-kpi-value risk">{posture["score"]}%</div><div class="cg-kpi-note">Weighted pass/fail ratio across active CIS rules</div></div>'
        f'<div class="cg-kpi"><div class="cg-kpi-label">OPEN CRITICAL / HIGH <span class="cg-chip">{posture["breakdown"].get("Critical", 0)} CRIT</span></div><div class="cg-kpi-value risk">{open_count}</div><div class="cg-kpi-note">{posture["breakdown"].get("Critical", 0)} Critical • {posture["breakdown"].get("High", 0)} High • {posture["breakdown"].get("Medium", 0)} Medium</div></div>'
        f'<div class="cg-kpi"><div class="cg-kpi-label">FAILING VS PASSING <span class="cg-chip">{round(passed_count / len(rows) * 100) if rows else 0}% PASS</span></div><div class="cg-kpi-value">{open_count} / {passed_count}</div><div class="cg-kpi-note">Failing evaluations vs. compliant controls</div></div>'
        f'<div class="cg-kpi"><div class="cg-kpi-label">MONITORED ASSETS <span class="cg-chip">BOTO3 RO</span></div><div class="cg-kpi-value">{monitored_assets}</div><div class="cg-kpi-note">S3 Buckets • IAM • VPC Network</div></div>'
        f'<div class="cg-kpi"><div class="cg-kpi-label">LAST SCAN TELEMETRY <span class="cg-chip">{escape(str(latest_scan.get("scan_id", "—")))}</span></div><div class="cg-kpi-value">{escape(last_scan_time)}</div><div class="cg-kpi-note">By {escape(str(latest_scan.get("triggered_by", "No scan yet")))} • {escape(latest_delta)}</div></div>'
        '</div>'
    )
    st.markdown(kpis, unsafe_allow_html=True)

    left, middle, right = st.columns([1.35, 1, .78], gap="medium")
    with left:
        st.markdown(
            f'<div class="cg-panel"><h3>Posture Score Trend Across Historical Scans</h3><p>Live telemetry persisted in scan_history</p>{render_trend(history)}</div>',
            unsafe_allow_html=True,
        )
    with middle:
        st.markdown('<div class="cg-panel"><h3>Category Risk Breakdown</h3><p>S3 vs. IAM vs. Network compliance</p>', unsafe_allow_html=True)
        render_category_breakdown(rows)
        st.markdown('</div>', unsafe_allow_html=True)
    with right:
        score = max(0, min(100, int(posture["score"])))
        st.markdown(
            f'<div class="cg-panel" style="text-align:center;"><h3>CIS AWS Benchmark v3.0</h3><p>Control pass readiness</p><div class="cg-ring" style="--score-angle:{score * 3.6}deg;"><div class="cg-ring-inner">{score}%<small>CIS SCORE</small></div></div><div class="cg-muted">{passed_count} of {len(rows)} evaluated checks passing</div></div>',
            unsafe_allow_html=True,
        )

    priority = [row for row in rows if row["status"] == "OPEN"][:8]
    st.markdown(
        '<div class="cg-priority"><div class="cg-priority-head"><div><h3>🔴 Priority Attack Paths &amp; Immediate Remediations</h3><p>Highest-weight open exposures sorted by blast radius — inspect any row for JSON evidence and simulated remediation</p></div><span class="cg-action">Open Full Findings Workbench →</span></div>',
        unsafe_allow_html=True,
    )
    render_priority_table(priority)
    st.markdown('</div>', unsafe_allow_html=True)


def render_findings(conn, user, role, scope: str) -> None:
    st.subheader("Findings & evidence")
    rows = scoped_findings(conn, scope)
    f1, f2, f3 = st.columns(3)
    severity = f1.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"], key="finding_severity")
    status = f2.selectbox("Status", ["All", "OPEN", "RESOLVED"], key="finding_status")
    category = f3.selectbox("Category", ["All", "S3", "IAM", "Network"], key="finding_category")
    filtered = [row for row in rows if (severity == "All" or row["severity"] == severity) and (status == "All" or row["status"] == status) and (category == "All" or row["category"] == category)]
    render_table(dataframe_for_findings(filtered))
    if not filtered:
        return
    selected_id = st.selectbox("Inspect finding", [row["finding_id"] for row in filtered])
    row = next(item for item in filtered if item["finding_id"] == selected_id)
    with st.expander(f"{row['rule_id']} — {row['resource_name']}", expanded=True):
        st.markdown(f"**{row['title']}** · `{row['severity']}` · `{row['status']}`")
        st.write(row["description"])
        st.json(json.loads(row["raw_config_json"]))
        st.code(row["remediation_cli"], language="bash")
        if has_permission(role, "can_remediate") and row["status"] == "OPEN":
            if st.button("Apply simulated remediation", type="primary", key=f"remediate_{selected_id}"):
                remediate_finding(conn, selected_id, user.email, role.role_name)
                run_scan(conn, "Post-remediation verification", user.email, role.role_name)
                st.success("Mock configuration patched and verified with a new scan.")
                st.rerun()


def render_assets(conn, user, role, scope: str) -> None:
    st.subheader("Cloud asset inventory")
    assets = [asset for asset in get_assets(conn) if scope == "ALL" or asset.account_id == scope]
    table = [{key: value for key, value in asdict(asset).items() if key != "raw_config_json"} for asset in assets]
    render_table(table)
    if not assets:
        return
    asset_id = st.selectbox("Inspect asset", [asset.asset_id for asset in assets])
    asset = next(item for item in assets if item.asset_id == asset_id)
    st.json(asset.raw_config_json)
    if has_permission(role, "can_remediate") and st.button("Simulate configuration drift", key=f"drift_{asset_id}"):
        simulate_drift(conn, asset_id, user.email, role.role_name)
        run_scan(conn, "Drift verification", user.email, role.role_name)
        st.success("Drift injected into the mock asset and scan findings refreshed.")
        st.rerun()


def render_rules(conn, user, role: object) -> None:
    st.subheader("Rule engine & weight management")
    rules = get_rules(conn)
    table = [{key: value for key, value in asdict(rule).items() if key not in {"description", "remediation_cli", "remediation_tf"}} for rule in rules]
    render_table(table)
    rule_id = st.selectbox("Inspect rule", [rule.rule_id for rule in rules])
    rule = next(item for item in rules if item.rule_id == rule_id)
    st.write(rule.description)
    if has_permission(role, "can_edit_rules"):
        with st.form("rule_edit_form"):
            weight = st.number_input("Weight", min_value=1, max_value=50, value=rule.weight)
            enabled = st.checkbox("Enabled", value=rule.enabled)
            submitted = st.form_submit_button("Save rule policy", type="primary")
        if submitted:
            from database.db_manager import update_rule

            update_rule(conn, rule.rule_id, weight, enabled)
            append_audit_log(conn, user.email, role.role_name, "RULE_POLICY_UPDATED", rule.rule_id, f"Set weight={weight}, enabled={enabled}.")
            run_scan(conn, "Rule policy update", user.email, role.role_name)
            st.success("Rule policy saved and posture recalculated.")
            st.rerun()
    else:
        st.info("Read-only view. Security Admin permission is required to edit rule weights or enabled state.")
    st.code(rule.remediation_cli, language="bash")
    st.code(rule.remediation_tf, language="hcl")


def render_database(conn, user, role: object) -> None:
    st.subheader("SQLite database & RBAC")
    left, right = st.columns([1.1, 1])
    with left:
        table_name = st.selectbox("Explore table", TABLES)
        rows = fetch_rows(conn, table_name, "ORDER BY rowid DESC LIMIT 100")
        if table_name == "users":
            for row in rows:
                row["password_hash"] = "••••••••"
        render_table(rows)
    with right:
        st.markdown("#### RBAC capability matrix")
        render_table([asdict(item) for item in get_roles(conn)])
    if has_permission(role, "can_manage_users"):
        with st.expander("Provision a user"):
            roles = get_roles(conn)
            with st.form("admin_user_form"):
                full_name = st.text_input("Name")
                email = st.text_input("Email")
                password = st.text_input("Temporary password", type="password")
                department = st.text_input("Department")
                role_id = st.selectbox("Assigned role", [item.role_id for item in roles], format_func=lambda rid: next(item.role_name for item in roles if item.role_id == rid))
                submitted = st.form_submit_button("Create user")
            if submitted:
                try:
                    user_id = register_user(conn, full_name, email, password, role_id, department, user.email)
                    st.success(f"Created {user_id}.")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
        if st.button("Restore seeded demo database"):
            reset_database()
            conn.execute("PRAGMA foreign_keys = ON")
            run_scan(conn, "Database reset", user.email, role.role_name)
            st.success("Seven SQLite tables restored and baseline scan completed.")
            st.rerun()


def render_audit_and_reports(conn, user, role, scope: str) -> None:
    st.subheader("Audit trail & executive reports")
    rows = scoped_findings(conn, scope)
    posture = calculate_posture(rows)
    c1, c2, c3 = st.columns(3)
    if has_permission(role, "can_scan") and c1.button("Run posture scan", type="primary"):
        result = run_scan(conn, "Manual Scan", user.email, role.role_name)
        st.success(f"{result.scan_id} complete — posture score {result.score}%.")
        st.rerun()
    if has_permission(role, "can_export"):
        c2.download_button("Download findings CSV", findings_to_csv(rows), f"CloudGuard_Findings_{datetime.now():%Y%m%d}.csv", "text/csv")
        c3.download_button("Download executive PDF", executive_pdf(rows, posture, user.full_name), f"CloudGuard_Executive_Report_{datetime.now():%Y%m%d}.pdf", "application/pdf")
    st.markdown("#### Recent audit events")
    audit = fetch_rows(conn, "audit_logs", "ORDER BY timestamp DESC LIMIT 100")
    render_table(audit)


def render_sidebar(user, role) -> str:
    with st.sidebar:
        st.markdown('<div class="cg-brand">🛡️ CloudGuard <strong>CSPM</strong><small>AWS Security Hub Engine</small></div>', unsafe_allow_html=True)
        st.markdown('<div class="cg-section-label">POSTURE &amp; DETECTION</div>', unsafe_allow_html=True)
        navigation = st.radio(
            "Navigation",
            ["▦  Posture Overview", "△  Findings & Rules   14", "▤  Asset Inventory   16", "⌁  Rule Engine & Scanner   14", "▱  Database & RBAC Admin   7 TBL", "◷  Audit & Reports"],
            label_visibility="collapsed",
            key="app_navigation",
        )
        st.markdown('<div class="cg-section-label">GOVERNANCE &amp; ENGINE</div>', unsafe_allow_html=True)
        st.caption(f"{role.role_name} • {user.department}")
        st.markdown('<div class="cg-sidebar-foot">SQLite Store <b style="float:right;">● PERSISTED</b><br><span>7 tables • audit trail enabled</span></div>', unsafe_allow_html=True)
    return navigation.split("  ", 1)[-1].split("   ", 1)[0]


def render_topbar(conn, user, role, current_scope: str) -> str:
    rows = scoped_findings(conn, current_scope)
    posture = calculate_posture(rows)
    title_col, account_col, region_col, drift_col, scan_col, user_col = st.columns([.86, 1.08, .94, .72, .82, 1.35], gap="small")
    with title_col:
        st.markdown('<div class="cg-top-title">CloudGuard <span class="cg-cyan">CSPM</span></div>', unsafe_allow_html=True)
    with account_col:
        scope = st.selectbox("ACCOUNT", list(ACCOUNT_SCOPES), index=list(ACCOUNT_SCOPES).index(current_scope) if current_scope in ACCOUNT_SCOPES else 0, format_func=lambda item: ACCOUNT_SCOPES[item], key="top_scope")
    with region_col:
        st.selectbox("REGION", ["ALL", "ap-south-1", "us-east-1"], format_func=lambda item: "All Regions" if item == "ALL" else item, key="top_region")
    with drift_col:
        if has_permission(role, "can_remediate") and st.button("⚡ Drift", key="top_drift", use_container_width=True):
            assets = get_assets(conn)
            if assets:
                simulate_drift(conn, assets[0].asset_id, user.email, role.role_name)
                run_scan(conn, "Header Drift Simulation", user.email, role.role_name)
                st.rerun()
    with scan_col:
        if has_permission(role, "can_scan") and st.button("↻ Scan", key="top_scan", type="primary", use_container_width=True):
            run_scan(conn, "Header Posture Scan", user.email, role.role_name)
            st.rerun()
        with st.popover("⇩ Export", use_container_width=True):
            if has_permission(role, "can_export"):
                st.download_button("Findings CSV", findings_to_csv(rows), f"CloudGuard_Findings_{datetime.now():%Y%m%d}.csv", "text/csv", use_container_width=True)
                st.download_button("Executive PDF", executive_pdf(rows, posture, user.full_name), f"CloudGuard_Executive_Report_{datetime.now():%Y%m%d}.pdf", "application/pdf", use_container_width=True)
            else:
                st.caption("Export permission is restricted for this role.")
    with user_col:
        st.markdown(f'<div class="cg-user-box"><b>{escape(user.full_name)} <span class="cg-chip">{escape(role.role_name.upper())}</span></b><small>{escape(user.email)}</small></div>', unsafe_allow_html=True)
        if st.button("Switch Role / Logout", key="header_logout", use_container_width=True):
            st.session_state.clear()
            st.rerun()
    return scope


def main() -> None:
    initialize_database()
    conn = get_connection()
    try:
        if "user" not in st.session_state:
            render_login(conn)
            return

        from database.db_manager import get_user_by_email, get_role

        user = get_user_by_email(conn, st.session_state.user["email"])
        role = get_role(conn, st.session_state.role["role_id"])
        if not user or not role:
            st.session_state.clear()
            st.rerun()

        if conn.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0] == 0:
            run_scan(conn, "Initial Baseline Scan")

        inject_theme()
        navigation = render_sidebar(user, role)
        scope = render_topbar(conn, user, role, st.session_state.get("top_scope", "ALL"))
        if navigation == "Posture Overview":
            render_overview(conn, user, role, scope)
        elif navigation == "Findings & Rules":
            render_findings(conn, user, role, scope)
        elif navigation == "Asset Inventory":
            render_assets(conn, user, role, scope)
        elif navigation == "Rule Engine & Scanner":
            render_rules(conn, user, role)
        elif navigation == "Database & RBAC Admin":
            render_database(conn, user, role)
        else:
            render_audit_and_reports(conn, user, role, scope)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
