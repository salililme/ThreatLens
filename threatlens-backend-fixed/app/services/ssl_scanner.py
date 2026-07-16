# backend/app/services/ssl_scanner.py
"""
Certificate and TLS configuration analysis.

FLAW BEING FIXED: ThreatLens's own description has always claimed
"SSL/TLS issues" as a detection category, but nothing in the codebase
ever checked a certificate or negotiated protocol version. Worse: every
httpx client used elsewhere runs with verify=False (needed so a scan
doesn't just crash on a self-signed/expired cert) -- meaning certificate
problems were being actively ignored, not just unchecked. This module is
the actual implementation: it opens its own raw TLS connection,
independent of httpx, specifically to inspect the certificate and
negotiated protocol, and turns problems into findings instead of
silently discarding them.

Stays passive/non-intrusive: this is exactly what a browser does when it
connects to the site normally -- one TLS handshake, read the certificate
the server already publishes to every visitor. No exploitation, no
brute-forcing, no probing beyond a standard handshake.
"""
import asyncio
import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.x509.oid import NameOID

logger = logging.getLogger("threatlens")

WEAK_TLS_VERSIONS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}
EXPIRY_WARNING_DAYS = 14


def _not_valid_after(cert: x509.Certificate) -> datetime:
    # cryptography >= 42 deprecated the naive not_valid_after in favor of
    # a UTC-aware property; support both so this doesn't break depending
    # on whatever version ends up installed.
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def _not_valid_before(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def _extract_cert_info(der_bytes: bytes) -> Dict:
    cert = x509.load_der_x509_certificate(der_bytes)

    try:
        common_name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        common_name = None
    try:
        issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        issuer_cn = None
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_names = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san_names = []

    not_after = _not_valid_after(cert)
    return {
        "not_after": not_after,
        "not_before": _not_valid_before(cert),
        "common_name": common_name,
        "san": san_names,
        "issuer": issuer_cn,
        "self_signed": cert.issuer == cert.subject,
        "days_until_expiry": (not_after - datetime.now(timezone.utc)).days,
    }


def _inspect_sync(host: str, port: int, timeout: float) -> Dict:
    """Blocking TLS handshake + certificate retrieval. Must only be
    called through inspect() below, via a worker thread."""
    result: Dict = {
        "reachable": False, "cert_valid": None, "hostname_valid": None,
        "protocol_version": None, "error": None, "verification_error": None,
    }

    # Attempt 1: real verification. If this succeeds, we get cert_valid
    # and hostname_valid "for free" (wrap_socket would have raised
    # otherwise) plus the negotiated protocol version.
    strict_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Deliberately allow negotiating down to TLS 1.0 so a weak-but-working
    # config is *detected* as a finding rather than just failing to
    # connect at all with a generic handshake error -- Python/OpenSSL
    # defaults often refuse TLS < 1.2 outright, which would hide exactly
    # the misconfiguration we're trying to report on.
    try:
        strict_ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, OSError):
        pass  # some OpenSSL builds don't allow lowering this; not fatal

    der_bytes: Optional[bytes] = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with strict_ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                result["reachable"] = True
                result["cert_valid"] = True
                result["hostname_valid"] = True
                result["protocol_version"] = tls_sock.version()
                der_bytes = tls_sock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        result["reachable"] = True
        result["cert_valid"] = False
        reason = str(exc)
        result["verification_error"] = reason
        result["hostname_valid"] = "hostname mismatch" not in reason.lower()
        # Reconnect WITHOUT verification purely to read the certificate's
        # own fields -- expiry/issuer/etc still matter even when the cert
        # is untrusted, and Python's ssl module returns an empty dict from
        # getpeercert() for unverified connections, so we parse the raw
        # DER bytes ourselves via `cryptography` instead.
        try:
            insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            insecure_ctx.check_hostname = False
            insecure_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with insecure_ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                    result["protocol_version"] = tls_sock.version()
                    der_bytes = tls_sock.getpeercert(binary_form=True)
        except Exception as inner_exc:  # noqa: BLE001
            logger.warning(
                "Could not retrieve cert details for %s:%s after verification failure: %s",
                host, port, inner_exc,
            )
    except (socket.timeout, TimeoutError, ConnectionRefusedError, socket.gaierror, OSError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Unexpected error during TLS inspection: {exc}"

    if der_bytes:
        try:
            result.update(_extract_cert_info(der_bytes))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not parse certificate for %s:%s -- %s", host, port, exc)

    return result


async def inspect(host: str, port: int = 443, timeout: float = 6.0) -> Dict:
    """Runs the TLS inspection in a worker thread (the ssl/socket calls
    here are all blocking) so it doesn't stall the event loop while other
    scan tasks run concurrently -- same pattern as the DNS checks."""
    return await asyncio.to_thread(_inspect_sync, host, port, timeout)


def evaluate(result: Dict) -> List[Dict]:
    """Turns a raw inspect() result into finding dicts."""
    findings: List[Dict] = []

    if not result.get("reachable"):
        if result.get("error"):
            findings.append({
                "type": "TLS Not Available",
                "severity": "Medium",
                "description": "Could not establish a TLS connection on this port. The site may be serving HTTP only, which exposes traffic to interception and tampering.",
                "evidence": result["error"],
                "remediation": "Deploy a valid TLS certificate and enable HTTPS on this host.",
            })
        return findings

    if result.get("cert_valid") is False:
        if result.get("self_signed"):
            findings.append({
                "type": "Self-Signed TLS Certificate",
                "severity": "High",
                "description": "The server presents a self-signed certificate rather than one issued by a trusted certificate authority. Browsers will show a security warning, and traffic cannot be cryptographically trusted by default.",
                "evidence": f"Issuer matches subject: {result.get('issuer') or 'unknown'}",
                "remediation": "Install a certificate from a publicly trusted CA (e.g. via Let's Encrypt or a commercial CA).",
            })
        elif result.get("hostname_valid") is False:
            findings.append({
                "type": "TLS Certificate Hostname Mismatch",
                "severity": "High",
                "description": "The certificate presented does not cover the hostname being scanned. This breaks the identity guarantee TLS is supposed to provide -- a visitor's browser cannot confirm it's actually talking to this host.",
                "evidence": result.get("verification_error") or "Hostname mismatch during certificate verification.",
                "remediation": "Issue or configure a certificate whose Common Name / Subject Alternative Names include this hostname.",
            })
        else:
            findings.append({
                "type": "Invalid TLS Certificate",
                "severity": "High",
                "description": "The certificate presented by this host failed validation (e.g. untrusted issuer, broken chain).",
                "evidence": result.get("verification_error") or "Certificate verification failed.",
                "remediation": "Install a valid certificate from a trusted CA with a complete chain.",
            })

    days = result.get("days_until_expiry")
    if days is not None:
        if days < 0:
            findings.append({
                "type": "Expired TLS Certificate",
                "severity": "Critical",
                "description": "The TLS certificate has already expired. Modern browsers will block visitors outright with a hard security error.",
                "evidence": f"Certificate expired {abs(days)} day(s) ago (not_after in the cert).",
                "remediation": "Renew the certificate immediately.",
            })
        elif days <= EXPIRY_WARNING_DAYS:
            findings.append({
                "type": "TLS Certificate Expiring Soon",
                "severity": "Medium",
                "description": "The TLS certificate is close to expiry. If it lapses, visitors will be blocked by browser security warnings.",
                "evidence": f"Certificate expires in {days} day(s).",
                "remediation": "Renew the certificate before it expires; consider automated renewal (e.g. certbot) to prevent this recurring.",
            })

    protocol = result.get("protocol_version")
    if protocol in WEAK_TLS_VERSIONS:
        findings.append({
            "type": "Weak TLS Protocol Version Supported",
            "severity": "High",
            "description": f"The server negotiated {protocol}, an outdated TLS/SSL version with known cryptographic weaknesses no longer considered secure.",
            "evidence": f"Negotiated protocol: {protocol}",
            "remediation": "Disable TLS 1.0, TLS 1.1, and all SSL versions server-side; require TLS 1.2 or higher (TLS 1.3 preferred).",
        })

    return findings
