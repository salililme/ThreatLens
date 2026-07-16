# backend/app/services/scan_service.py
import asyncio
import ipaddress
import logging
import socket
from typing import List

from sqlalchemy.orm import Session

from .. import models
from .network_scanner import check_dns_records, scan_ports
from .scoring import compute_score
from .ssl_scanner import evaluate as evaluate_ssl
from .ssl_scanner import inspect as inspect_ssl
from .target_parser import InvalidTargetFormatError, ParsedTarget, parse_target
from .vuln_scanner import scan_vulnerabilities
from .web_scanner import analyze_security_headers, check_exposed_files, check_http_to_https

logger = logging.getLogger("threatlens")

RISKY_PORTS = {
    21: ("FTP", "Medium"),
    23: ("Telnet", "High"),
    3306: ("MySQL", "High"),
    3389: ("RDP", "High"),
    5432: ("PostgreSQL", "High"),
}


class InvalidTargetError(ValueError):
    """Raised when a submitted target is malformed, or resolves to a
    private/loopback/link-local address. Kept as a single exception type
    (wrapping both format errors and the SSRF check below) so the router
    layer's error handling doesn't need to change."""


def validate_target(raw: str) -> ParsedTarget:
    """Parses the target and rejects anything that resolves to a
    non-public IP range.

    Why the SSRF check matters: this service makes live TCP connections
    and HTTP requests to whatever host a client supplies. Without it, a
    client could point it at "localhost", an internal hostname, or a
    domain deliberately configured to resolve to an internal IP (e.g.
    10.x.x.x, 169.254.x.x) and use this API to probe internal
    infrastructure -- a classic SSRF pattern.
    """
    try:
        parsed = parse_target(raw)
    except InvalidTargetFormatError as exc:
        raise InvalidTargetError(str(exc)) from exc

    if parsed.is_ip:
        ip = ipaddress.ip_address(parsed.host)
    else:
        try:
            resolved_ip = socket.gethostbyname(parsed.host)
        except socket.gaierror as exc:
            raise InvalidTargetError(f"Could not resolve '{parsed.host}': {exc}") from exc
        ip = ipaddress.ip_address(resolved_ip)

    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        raise InvalidTargetError(
            f"'{parsed.host}' resolves to a non-public address ({ip}); "
            "this scanner only targets public internet hosts."
        )

    return parsed


def _get_or_create_target(db: Session, canonical: str) -> models.Target:
    target = db.query(models.Target).filter(models.Target.domain_or_ip == canonical).first()
    if target is None:
        target = models.Target(domain_or_ip=canonical)
        db.add(target)
        db.commit()
        db.refresh(target)
    return target


def _evaluate_ports(open_ports: List[dict]) -> List[dict]:
    findings = []
    for entry in open_ports:
        port = entry["port"]
        if port in RISKY_PORTS:
            service_name, severity = RISKY_PORTS[port]
            findings.append({
                "type": f"Exposed {service_name} Port",
                "severity": severity,
                "description": f"Port {port} ({service_name}) is open and reachable from the public internet.",
                "evidence": f"TCP connection succeeded on port {port}.",
                "remediation": f"Restrict access to port {port} via firewall rules, VPN, or disable the service if unused.",
            })
    return findings


def _evaluate_dns(dns_records: dict) -> List[dict]:
    """Only flags a vulnerability when a record is definitively "Missing".
    A value of "Unknown (DNS query failed)" means we couldn't determine
    the answer -- not the same as absent, and must not be reported as a
    finding (that conflation was the root cause of earlier false
    positives -- see network_scanner._resolve_txt)."""
    findings = []
    if dns_records.get("SPF") == "Missing":
        findings.append({
            "type": "Missing SPF Record",
            "severity": "Medium",
            "description": "No SPF record was found, making it easier for attackers to spoof emails from this domain.",
            "evidence": "No TXT record starting with 'v=spf1' found.",
            "remediation": "Publish an SPF TXT record specifying authorized mail servers.",
        })
    if dns_records.get("DMARC") == "Missing":
        findings.append({
            "type": "Missing DMARC Record",
            "severity": "Medium",
            "description": "No DMARC record was found, reducing protection against email spoofing and phishing.",
            "evidence": "No TXT record starting with 'v=DMARC1' found at _dmarc subdomain.",
            "remediation": "Publish a DMARC TXT record with at least a monitoring (p=none) policy to start.",
        })
    return findings


def _safe_result(name: str, target_label: str, value, default):
    """Used with asyncio.gather(..., return_exceptions=True): converts an
    individual check's exception into a logged warning + safe default,
    instead of letting one check's bug take down the whole scan.

    FLAW BEING FIXED: previously asyncio.gather() had no
    return_exceptions=True, so ANY single check raising an unhandled
    exception aborted the entire gather -- one edge case in, say, header
    parsing would discard every other check's results and mark the whole
    scan "failed", even though the port scan, DNS, and SSL checks might
    all have completed fine.
    """
    if isinstance(value, BaseException):
        logger.error("Check '%s' failed for %s: %s", name, target_label, value)
        return default
    return value


async def run_scan(target: ParsedTarget, db: Session) -> models.Scan:
    """Runs the full passive scan pipeline and persists the result.

    Takes an already-parsed/validated ParsedTarget (see target_parser.py)
    rather than a raw string -- the router validates+parses once and
    passes the result down, avoiding a second redundant DNS resolution.
    """
    canonical = target.canonical
    db_target = _get_or_create_target(db, canonical)

    scan = models.Scan(target_id=db_target.id, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        results = await asyncio.gather(
            scan_ports(target.host, extra_port=target.explicit_port),
            check_dns_records(target.host),
            check_http_to_https(target),
            analyze_security_headers(target),
            check_exposed_files(target),
            inspect_ssl(target.host, port=target.ssl_port),
            scan_vulnerabilities(target),
            return_exceptions=True,
        )
        (
            open_ports_raw, dns_raw, https_enforced_raw,
            header_findings_raw, file_findings_raw, ssl_result_raw,
            vuln_findings_raw,
        ) = results

        open_ports = _safe_result("port_scan", canonical, open_ports_raw, [])
        dns_result = _safe_result(
            "dns", canonical, dns_raw,
            {"records": {"SPF": "Unknown (check failed)", "DMARC": "Unknown (check failed)", "DKIM": "Unknown (check failed)"}, "findings": []},
        )
        https_enforced = _safe_result("https_enforced", canonical, https_enforced_raw, False)
        header_findings = _safe_result("headers", canonical, header_findings_raw, [])
        file_findings = _safe_result("exposed_files", canonical, file_findings_raw, [])
        ssl_result = _safe_result("ssl", canonical, ssl_result_raw, {"reachable": False, "error": "check failed unexpectedly"})
        vuln_findings = _safe_result("vulnerabilities", canonical, vuln_findings_raw, [])

        dns_records = dns_result["records"]
        all_findings: List[dict] = []
        all_findings.extend(header_findings)
        all_findings.extend(file_findings)
        all_findings.extend(dns_result["findings"])
        all_findings.extend(evaluate_ssl(ssl_result))
        all_findings.extend(_evaluate_ports(open_ports))
        all_findings.extend(_evaluate_dns(dns_records))
        all_findings.extend(vuln_findings)

        if not https_enforced and ssl_result.get("reachable"):
            # Only flag "not enforced" when HTTPS actually exists but isn't
            # the default -- if HTTPS isn't reachable at all, ssl_scanner's
            # own "TLS Not Available" finding already covers that (and is
            # more precise), so this avoids reporting the same underlying
            # problem as two different findings.
            all_findings.append({
                "type": "Missing HTTPS Redirect",
                "severity": "Medium",
                "description": "The server does not force HTTP traffic to HTTPS, allowing potential plain-text interception.",
                "evidence": "HTTP request did not end on an https:// URL after following redirects.",
                "remediation": "Configure the web server to return a 301 redirect for all port 80 traffic.",
            })

        overall_score = compute_score(all_findings)

        for f in all_findings:
            db.add(models.Vulnerability(
                scan_id=scan.id,
                vulnerability_type=f["type"],
                severity=f["severity"],
                description=f["description"],
                evidence=f.get("evidence"),
                remediation=f.get("remediation"),
            ))

        scan.status = "completed"
        scan.overall_score = overall_score
        scan.open_ports = open_ports
        scan.dns_records = dns_records
        scan.https_enforced = https_enforced
        db.commit()
        db.refresh(scan)

        logger.info("Scan %s for %s completed with score %s (%d findings)", scan.id, canonical, overall_score, len(all_findings))
        return scan

    except Exception:
        # Reaching this means something failed OUTSIDE the individual
        # checks themselves (e.g. a DB error) -- the checks' own
        # exceptions are already contained by return_exceptions=True above.
        db.rollback()
        scan.status = "failed"
        db.commit()
        logger.exception("Scan failed for target %s", canonical)
        raise
