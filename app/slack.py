import httpx
from typing import Optional


def send_slack_alert(webhook_url: str, project_name: str, vuln_count: int, project_url: str, severity: str = "critical") -> bool:
    """Send a vulnerability alert to a Slack webhook URL."""
    if not webhook_url:
        return False

    colors = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#16a34a"}
    color = colors.get(severity, "#6366f1")

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"🚨 {vuln_count} vulnerability found in {project_name}"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Project:*\n<{project_url}|{project_name}>"},
                {"type": "mrkdwn", "text": f"*Severity:*\n{severity.upper()}"},
                {"type": "mrkdwn", "text": f"*Vulns found:*\n{vuln_count}"},
            ],
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "View Details"},
                    "url": project_url,
                    "style": "danger" if severity == "critical" else "primary",
                }
            ],
        },
    ]

    payload = {"text": f"VulnLedger alert: {vuln_count} vulns in {project_name}", "blocks": blocks}

    try:
        resp = httpx.post(webhook_url, json=payload, timeout=10)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


def send_slack_digest(webhook_url: str, project_name: str, cve_count: int, severity: str, base_url: str = "") -> bool:
    """Send a digest alert to Slack."""
    return send_slack_alert(webhook_url, project_name, cve_count, base_url, severity)
