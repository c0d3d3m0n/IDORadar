"""
Reporting Module

Generates vulnerability reports in JSON, HTML, and structured formats.
"""

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from src.models.models import (
    TestCampaign,
    TestResult,
    Vulnerability,
    Severity,
    Project,
)


class ReportGenerator:
    """Generates vulnerability reports in multiple formats."""

    def generate_json_report(
        self, db: Session, campaign_id: int
    ) -> dict:
        """Generate a full JSON report for a test campaign."""
        campaign = db.query(TestCampaign).filter(TestCampaign.id == campaign_id).first()
        if not campaign:
            return {"error": "Campaign not found"}

        project = db.query(Project).filter(Project.id == campaign.project_id).first()

        vulnerabilities = (
            db.query(Vulnerability)
            .filter(Vulnerability.campaign_id == campaign_id)
            .order_by(Vulnerability.severity)
            .all()
        )

        test_results = (
            db.query(TestResult)
            .filter(TestResult.campaign_id == campaign_id)
            .all()
        )

        severity_counts = Counter(v.severity.value for v in vulnerabilities)
        type_counts = Counter(v.vulnerability_type.value for v in vulnerabilities)

        return {
            "report_metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "tool": "IDORadar",
                "version": "1.0.0",
            },
            "project": {
                "id": project.id if project else None,
                "name": project.name if project else "Unknown",
                "base_url": project.base_url if project else "",
            },
            "campaign": {
                "id": campaign.id,
                "name": campaign.name,
                "status": campaign.status.value,
                "total_tests": campaign.total_tests,
                "completed_tests": campaign.completed_tests,
                "started_at": campaign.started_at.isoformat() if campaign.started_at else None,
                "finished_at": campaign.finished_at.isoformat() if campaign.finished_at else None,
            },
            "summary": {
                "total_vulnerabilities": len(vulnerabilities),
                "by_severity": dict(severity_counts),
                "by_type": dict(type_counts),
                "total_tests_run": len(test_results),
                "vulnerable_tests": sum(1 for t in test_results if t.is_vulnerable),
            },
            "vulnerabilities": [
                {
                    "id": v.id,
                    "type": v.vulnerability_type.value,
                    "severity": v.severity.value,
                    "status": v.status.value,
                    "endpoint": v.endpoint,
                    "method": v.method.value if hasattr(v.method, 'value') else v.method,
                    "parameter": v.parameter,
                    "title": v.title,
                    "description": v.description,
                    "reproduction_steps": v.reproduction_steps,
                    "evidence": v.evidence,
                    "detected_at": v.detected_at.isoformat() if v.detected_at else None,
                }
                for v in vulnerabilities
            ],
        }

    def generate_html_report(
        self, db: Session, campaign_id: int
    ) -> str:
        """Generate an HTML vulnerability report."""
        data = self.generate_json_report(db, campaign_id)
        if "error" in data:
            return f"<html><body><h1>Error: {data['error']}</h1></body></html>"

        vulns = data["vulnerabilities"]
        summary = data["summary"]
        project = data["project"]
        campaign = data["campaign"]

        severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
            "info": "#17a2b8",
        }

        vuln_rows = ""
        for v in vulns:
            color = severity_colors.get(v["severity"], "#6c757d")
            vuln_rows += f"""
            <tr>
                <td><span style="background:{color};color:white;padding:2px 8px;border-radius:4px;">
                    {v['severity'].upper()}</span></td>
                <td>{v['type'].replace('_', ' ').title()}</td>
                <td><code>{v['method']} {v['endpoint']}</code></td>
                <td>{v['title']}</td>
                <td>{v['parameter'] or '-'}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>IDORadar Vulnerability Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
               margin: 40px; background: #f8f9fa; color: #212529; }}
        h1 {{ color: #343a40; border-bottom: 3px solid #dc3545; padding-bottom: 10px; }}
        h2 {{ color: #495057; margin-top: 30px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 15px; margin: 20px 0; }}
        .summary-card {{ background: white; padding: 20px; border-radius: 8px;
                        text-align: center; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .summary-card .number {{ font-size: 2em; font-weight: bold; }}
        .summary-card .label {{ font-size: 0.9em; color: #6c757d; }}
        table {{ width: 100%; border-collapse: collapse; background: white;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1); border-radius: 8px; overflow: hidden; }}
        th {{ background: #343a40; color: white; padding: 12px 15px; text-align: left; }}
        td {{ padding: 10px 15px; border-bottom: 1px solid #dee2e6; }}
        tr:hover {{ background: #f1f3f5; }}
        code {{ background: #e9ecef; padding: 2px 6px; border-radius: 3px; }}
        .meta {{ color: #6c757d; font-size: 0.9em; }}
    </style>
</head>
<body>
    <h1>IDORadar — Vulnerability Report</h1>
    <p class="meta">Project: <strong>{project['name']}</strong> | Base URL: {project['base_url']}<br>
    Campaign: <strong>{campaign['name']}</strong> | Generated: {data['report_metadata']['generated_at']}</p>

    <h2>Summary</h2>
    <div class="summary-grid">
        <div class="summary-card">
            <div class="number" style="color:#dc3545">{summary['by_severity'].get('critical', 0)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#fd7e14">{summary['by_severity'].get('high', 0)}</div>
            <div class="label">High</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#ffc107">{summary['by_severity'].get('medium', 0)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#28a745">{summary['by_severity'].get('low', 0)}</div>
            <div class="label">Low</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#17a2b8">{summary['by_severity'].get('info', 0)}</div>
            <div class="label">Info</div>
        </div>
    </div>
    <p>Total tests run: <strong>{summary['total_tests_run']}</strong> |
       Vulnerable: <strong>{summary['vulnerable_tests']}</strong> |
       Total vulnerabilities: <strong>{summary['total_vulnerabilities']}</strong></p>

    <h2>Vulnerabilities</h2>
    <table>
        <thead>
            <tr>
                <th>Severity</th>
                <th>Type</th>
                <th>Endpoint</th>
                <th>Title</th>
                <th>Parameter</th>
            </tr>
        </thead>
        <tbody>
            {vuln_rows if vuln_rows else '<tr><td colspan="5" style="text-align:center;">No vulnerabilities detected</td></tr>'}
        </tbody>
    </table>

    <h2>Vulnerability Details</h2>
"""
        for v in vulns:
            color = severity_colors.get(v["severity"], "#6c757d")
            html += f"""
    <div style="background:white;padding:20px;margin:15px 0;border-radius:8px;
                border-left:4px solid {color};box-shadow:0 2px 4px rgba(0,0,0,0.1);">
        <h3 style="margin-top:0;">{v['title']}</h3>
        <p><strong>Severity:</strong> <span style="color:{color}">{v['severity'].upper()}</span> |
           <strong>Type:</strong> {v['type'].replace('_', ' ').title()} |
           <strong>Endpoint:</strong> <code>{v['method']} {v['endpoint']}</code></p>
        <p>{v['description']}</p>
        <h4>Reproduction Steps</h4>
        <pre style="background:#e9ecef;padding:15px;border-radius:4px;">{v['reproduction_steps'] or 'N/A'}</pre>
    </div>
"""
        html += """
    <hr style="margin-top:40px;">
    <p class="meta" style="text-align:center;">Generated by IDORadar v1.0.0</p>
</body>
</html>"""

        return html

    def export_report(
        self,
        db: Session,
        campaign_id: int,
        format: str = "json",
    ) -> str:
        """Export report in the specified format."""
        if format == "html":
            return self.generate_html_report(db, campaign_id)
        else:
            data = self.generate_json_report(db, campaign_id)
            return json.dumps(data, indent=2)
