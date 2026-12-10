"""Q2 — Email notifications for completed scans with vulnerabilities.

Sends one email to the user who started the scan, when the scan finished AND
at least one vulnerability was found. Uses Django's configured email backend:
the console backend (default, demo) prints the email to the server log;
set VULNTRACK_EMAIL_BACKEND to the SMTP backend for real delivery.
"""

from django.conf import settings
from django.core.mail import send_mail


def send_scan_completed_email(scan, finding_count):
    """Send the scan-completed email. Returns the recipient address or None."""
    user = scan.initiated_by
    if not user or not user.email:
        return None
    target = scan.target
    subject = (
        f"[VulnTrack] Scan #{scan.id} completed — "
        f"{finding_count} vulnerabilities found on {target.name}"
    )
    lines = [
        f"Hello {user.username},",
        "",
        f"Your scan of {target.name} ({target.domain}) has completed.",
        "",
        f"Result: {scan.summary}",
        f"Scan: /scans/{scan.id}/",
        "",
        "Please review the findings and apply the recommended remediations.",
        "",
        "— VulnTrack",
    ]
    body = "\n".join(lines)
    try:
        send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, [user.email],
                  fail_silently=False)
    except Exception:
        return None
    return user.email
