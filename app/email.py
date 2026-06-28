import os
from html import escape

SENDGRID_API_KEY = os.environ.get("SENDGRID_API_KEY", "")
FROM_EMAIL = os.environ.get("VULNLEDGER_EMAIL", "alerts@vulnledger.dev")


def send_email(to_email: str, subject: str, content: str) -> bool:
    if not SENDGRID_API_KEY:
        print(f"[EMAIL] Would send to {to_email}: {subject}")
        return True

    try:
        from sendgrid import SendGridAPIClient
        from sendgrid.helpers.mail import Mail

        message = Mail(
            from_email=FROM_EMAIL,
            to_emails=to_email,
            subject=subject,
            html_content=content,
        )
        sg = SendGridAPIClient(SENDGRID_API_KEY)
        response = sg.send(message)
        return response.status_code in (200, 201, 202)
    except Exception as e:
        print(f"SendGrid error: {e}")
        return False


def send_critical_vuln_alert(email: str, project_name: str, vuln_count: int, project_url: str) -> bool:
    safe_name = escape(project_name)
    safe_url = escape(project_url)
    subject = f"[VulnLedger] {vuln_count} critical vulns found in {safe_name}"
    content = f"""
    <h2>Critical Vulnerabilities Found</h2>
    <p>Your project <strong>{safe_name}</strong> has <strong>{vuln_count}</strong>
    new critical vulnerabilities that need attention.</p>
    <p><a href="{safe_url}" style="background: #d32f2f; color: white; padding: 10px 20px;
    text-decoration: none; border-radius: 4px;">View in Dashboard</a></p>
    <hr>
    <p style="color: #888; font-size: 0.8em;">VulnLedger - SBOM Compliance</p>
    """
    return send_email(email, subject, content)
