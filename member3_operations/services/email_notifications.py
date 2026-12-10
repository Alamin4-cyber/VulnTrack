"""Q2 — Email notifications for completed scans with vulnerabilities.

Sends one email to the user who started the scan, when the scan finished AND
at least one vulnerability was found. Uses Django's configured email backend.

IMPORTANT: the default backend is the console backend, which only prints the
email to the server log — nothing reaches a real inbox. For real delivery,
configure SMTP with environment variables (see vulntrack/settings.py), e.g.
for Gmail:

    VULNTRACK_EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend
    VULNTRACK_EMAIL_HOST=smtp.gmail.com
    VULNTRACK_EMAIL_PORT=587
    VULNTRACK_EMAIL_TLS=True
    VULNTRACK_EMAIL_USER=you@gmail.com
    VULNTRACK_EMAIL_PASSWORD=<Gmail app password, not your login password>
    VULNTRACK_FROM_EMAIL=VulnTrack <you@gmail.com>

Returns a (status, detail) tuple so the caller can record what happened:
  ("sent", recipient email)      — email accepted by the backend
  ("no_email", username)         — the user has no email address on file
  ("failed", error message)      — sending raised an exception
"""

import logging

from django.conf import settings
from django.core.mail import send_mail

logger = logging.getLogger(__name__)


def send_scan_completed_email(scan, finding_count):
    """Send the scan-completed email. Returns (status, detail)."""
    user = scan.initiated_by
    if not user or not user.email:
        return ("no_email", user.username if user else "unknown")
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
    except Exception as exc:
        logger.exception("VulnTrack: failed to send scan email to %s", user.email)
        return ("failed", str(exc))
    return ("sent", user.email)
