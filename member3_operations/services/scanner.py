import requests
from django.utils import timezone

from member1_core.models import DNSRecord, Subdomain
from member2_assessment.models import Endpoint, Host, Port, Technology, VulnerabilityFinding
from member3_operations.models import Evidence, Notification, Remediation, ScanJob, ScanLog
from member2_assessment.services import correlate_scan

COMMON_FINDINGS = [
    {"title": "Missing Content-Security-Policy header",
     "vuln_type": "security_misconfiguration", "severity": "medium", "confidence": "certain",
     "description": "The HTTP response lacks a CSP header.",
     "template_id": "headers-csp-missing",
     "recommendation": "Define a restrictive Content-Security-Policy header.",
     "references": "https://owasp.org/www-project-secure-headers/",
     "request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK\n(no CSP)"},
    {"title": "Missing Strict-Transport-Security header",
     "vuln_type": "security_misconfiguration", "severity": "low", "confidence": "certain",
     "description": "HSTS not enabled.",
     "template_id": "headers-hsts-missing",
     "recommendation": "Enable HSTS.", "references": "https://developer.mozilla.org/",
     "request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK\n(no HSTS)"},
]

EXTRA_FINDINGS = [
    {"title": "Exposed .git directory", "vuln_type": "exposed_sensitive_file",
     "severity": "high", "confidence": "firm",
     "description": "/.git/ is publicly accessible.",
     "template_id": "exposed-git-config",
     "recommendation": "Block .git at web server.", "references": "https://owasp.org/",
     "path": "/.git/config", "request": "GET /.git/config HTTP/1.1",
     "response": "HTTP/1.1 200 OK\n[core]"},
    {"title": "Reflected XSS", "vuln_type": "xss",
     "severity": "high", "confidence": "firm",
     "description": "User input reflected without encoding.",
     "template_id": "xss-reflected",
     "recommendation": "Encode output, add CSP.",
     "references": "https://owasp.org/www-community/attacks/xss/",
     "path": "/?q=<script>", "request": "GET /?q=<script>alert(1)</script>",
     "response": "HTTP/1.1 200 OK\n<html>...<script>..."},
]


def _log(scan, msg, level="info"):
    ScanLog.objects.create(scan=scan, message=msg, level=level)


def _stage(scan, progress, stage):
    scan.progress = progress
    scan.current_stage = stage
    scan.save(update_fields=["progress", "current_stage"])
    _log(scan, f"{stage} ({progress}%)")


def _create_finding(scan, target, host, spec, endpoint=None):
    f = VulnerabilityFinding.objects.create(
        scan_id=scan.id, target=target, host=host, endpoint=endpoint,
        title=spec["title"], vuln_type=spec["vuln_type"],
        severity=spec["severity"], confidence=spec["confidence"],
        description=spec["description"],
        matched_at=f"http://{host.hostname}{spec.get('path', '/')}",
        template_id=spec.get("template_id", ""))
    
    Evidence.objects.create(finding=f,
        request_data=f"{spec.get('request','GET / HTTP/1.1')}\nHost: {host.hostname}",
        response_data=spec.get("response", "HTTP/1.1 200 OK"),
        notes="Demo scan evidence.")
    
    Remediation.objects.create(finding=f, recommendation=spec["recommendation"],
        references=spec.get("references", ""), priority=spec["severity"])
    
    return f


def fetch_subdomains_from_crtsh(domain):
    """Fetch real subdomains using crt.sh Certificate Transparency API."""
    subdomains = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            certs = response.json()
            for cert in certs:
                name_value = cert.get("name_value", "")
                for line in name_value.split("\n"):
                    line = line.strip().lower()
                    if line and "*" not in line and line.endswith(domain):
                        subdomains.add(line)
    except Exception as e:
        print(f"Error fetching from crt.sh: {e}")
    
    return sorted(list(subdomains))


def execute_scan(scan_id):
    scan = ScanJob.objects.select_related("target", "initiated_by").get(pk=scan_id)
    target = scan.target
    try:
        if not target.is_authorized:
            raise ValueError("Target not authorized.")
        scan.status = "running"
        scan.started_at = timezone.now()
        scan.progress = 0
        scan.current_stage = "Starting"
        scan.error_message = ""
        scan.summary = ""
        scan.save()

        VulnerabilityFinding.objects.filter(scan_id=scan.id).delete()
        Host.objects.filter(scan_id=scan.id).delete()

        domain = target.domain.lower()
        
        # --- STAGE 1: Subdomain Enumeration using crt.sh ---
        _stage(scan, 10, "Subdomain enumeration (crt.sh)")
        
        real_subdomains = fetch_subdomains_from_crtsh(domain)
        
        if not real_subdomains:
            real_subdomains = [domain]
        
        if domain not in real_subdomains:
            real_subdomains.insert(0, domain)

        for i, name in enumerate(real_subdomains):
            sub, created = Subdomain.objects.update_or_create(
                target=target, name=name,
                defaults={"ip_address": f"192.0.2.{10+(i%200)}", "source": "crt.sh (Certificate Transparency)",
                          "is_active": True, "last_scan_id": scan.id})
            if created:
                Subdomain.objects.filter(pk=sub.pk).update(first_scan_id=scan.id)

            DNSRecord.objects.update_or_create(
                target=target, name=name, record_type="A",
                defaults={"value": f"192.0.2.{10+(i%200)}", "ttl": 300, "scan_id": scan.id})

        # --- STAGE 2: Port and service discovery ---
        _stage(scan, 35, "Port and service discovery")
        hosts = []
        
        scan_targets = real_subdomains[:5]
        
        for i, name in enumerate(scan_targets):
            host, _ = Host.objects.update_or_create(
                scan_id=scan.id, hostname=name,
                defaults={"target": target, "ip_address": f"192.0.2.{10+(i%200)}", "is_alive": True})
            hosts.append(host)
            for p in [22, 80, 443]:
                svc = {22: "ssh", 80: "http", 443: "https"}[p]
                Port.objects.create(host=host, number=p, protocol="tcp", service=svc,
                                    version="OpenSSH 8.2" if p == 22 else "nginx 1.18", state="open")
            Technology.objects.create(host=host, name="nginx", version="1.18", category="web server")
            Endpoint.objects.create(host=host, url=f"http://{name}/", method="GET", status_code=200)

        # --- STAGE 3: Vulnerability assessment ---
        _stage(scan, 65, "Vulnerability assessment")
        for i, host in enumerate(hosts):
            # Fetch the endpoint we just created for this host
            first_endpoint = Endpoint.objects.filter(host=host).first() 

            # Apply COMMON_FINDINGS to every host
            for spec in COMMON_FINDINGS:
                _create_finding(scan, target, host, spec, endpoint=first_endpoint)
            
            # Apply EXTRA_FINDINGS to EVERY host so correlations generate
            for spec in EXTRA_FINDINGS:
                _create_finding(scan, target, host, spec, endpoint=first_endpoint)

        count = VulnerabilityFinding.objects.filter(scan_id=scan.id).count()
        scan.status = "completed"
        scan.progress = 100
        scan.current_stage = "Completed"
        scan.finished_at = timezone.now()
        scan.summary = (
            f"{count} finding{'s' if count != 1 else ''} "
            f"across {len(hosts)} host{'s' if len(hosts) != 1 else ''}."
        )
        scan.save()
        _log(scan, f"Scan completed. Found {len(real_subdomains)} subdomains from crt.sh", "success")

        # 🔥 WEEK 3: AUTO-CORRELATION
        try:
            corr_count = correlate_scan(scan.id)
            if corr_count > 0:
                _log(scan, f"Auto-generated {corr_count} risk correlations.", "success")
        except Exception as e:
            _log(scan, f"Correlation error: {e}", "warning")

        notification = None
        if scan.initiated_by_id:
            notification = Notification.objects.create(
                user=scan.initiated_by, title=f"Scan #{scan.id} completed",
                message=scan.summary, level="success", link=f"/scans/{scan.id}/")

        # Q2: email notification when the scan completed AND vulnerabilities were found
        if count > 0 and scan.initiated_by_id:
            from .email_notifications import send_scan_completed_email
            status, detail = send_scan_completed_email(scan, count)
            if status == "sent":
                _log(scan, f"Email notification sent to {detail}.", "success")
                if notification is not None:
                    notification.message = (
                        f"{scan.summary} Email notification sent to {detail}.")
                    notification.save(update_fields=["message"])
            elif status == "no_email":
                _log(scan,
                     "Email notification skipped — no email address on file "
                     f"for user '{detail}'.", "warning")
            else:  # "failed" — sending raised an exception, show the reason
                _log(scan, f"Email notification failed: {detail}", "error")
        return scan
    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.finished_at = timezone.now()
        scan.save()
        _log(scan, f"Failed: {exc}", "error")
        return scan