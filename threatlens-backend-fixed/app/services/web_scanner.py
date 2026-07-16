# backend/app/services/web_scanner.py
import logging
import re
from typing import Dict, List, Optional, Tuple

import httpx

from .target_parser import ParsedTarget

logger = logging.getLogger("threatlens")

CLIENT_TIMEOUT = 6.0

# Paths that commonly leak secrets, backups, or admin surfaces. Read-only
# GET requests only -- this is the same thing a browser does visiting the
# path, not an attack.
SENSITIVE_PATHS = {
    "/.env": "Exposed Environment Variables",
    "/.git/config": "Exposed .git Directory",
    "/admin/": "Exposed Admin Panel",
    "/backup.zip": "Public Backup File",
    "/wp-config.php.bak": "Exposed WordPress Config Backup",
}

# A handful of common directories worth checking for autoindex-style
# directory listings (Apache/nginx "Index of /..."), which reveal
# arbitrary file layout to any visitor.
DIRECTORY_LISTING_CANDIDATES = ["/images/", "/uploads/", "/assets/", "/backup/", "/files/"]
_DIRECTORY_LISTING_MARKERS = ("index of /", "<title>index of")

# Disallow entries in robots.txt that look like they're trying to hide
# something sensitive -- purely observational (robots.txt is public by
# definition; we don't visit the disallowed paths, just note they're
# referenced in a file anyone can read).
_SENSITIVE_ROBOTS_KEYWORDS = ("admin", "backup", "config", "private", ".git", "wp-admin", "secret", "internal")

_VERSION_TOKEN_RE = re.compile(r"/\d+(\.\d+){1,3}")


def _client(**overrides) -> httpx.AsyncClient:
    defaults = dict(verify=False, timeout=CLIENT_TIMEOUT, follow_redirects=True)
    defaults.update(overrides)
    return httpx.AsyncClient(**defaults)


async def _get_with_fallback(
    client: httpx.AsyncClient, target: ParsedTarget, path: str = "/"
) -> Tuple[Optional[httpx.Response], Optional[str]]:
    """Requests `path` on the target, trying the preferred scheme first.

    IMPROVEMENT (was a real bug): previously every web check hardcoded
    `https://{domain}` and, on any connection failure, just silently
    returned zero findings -- indistinguishable from "we checked and it's
    fine". A target that only serves plain HTTP (or has HTTPS
    misconfigured) produced a clean-looking scan that had actually
    checked nothing. Now: try the preferred scheme (https unless the user
    explicitly asked for http), and if that fails to *connect* (not just
    a non-2xx status), fall back to the other scheme instead of giving up.

    Returns (response, scheme_used) or (None, None) if both fail.
    """
    primary = target.preferred_scheme
    fallback = target.fallback_scheme

    try:
        response = await client.get(target.url(primary) + path)
        return response, primary
    except httpx.RequestError as exc:
        if target.explicit_scheme is not None:
            # user pinned a scheme explicitly; still try the other one
            # rather than fail outright, but log it since it's a deviation
            # from what they asked for.
            logger.info(
                "%s unreachable on explicitly-requested %s (%s); trying %s as a fallback",
                target.host, primary, exc, fallback,
            )
        try:
            response = await client.get(target.url(fallback) + path)
            return response, fallback
        except httpx.RequestError as exc2:
            logger.info("%s unreachable on both http and https for %s: %s / %s", target.host, path, exc, exc2)
            return None, None


async def check_http_to_https(target: ParsedTarget) -> bool:
    """Checks whether HTTP traffic eventually ends up on HTTPS.

    Always starts from http:// regardless of the target's explicit
    scheme -- this checks the *host's* behavior (does it enforce HTTPS
    network-wide), which is a meaningful question even if the user
    happened to type https:// when submitting the scan.

    Follows the *entire* redirect chain rather than just the first hop's
    Location header -- many real sites (google.com included) redirect
    http://domain -> http://www.domain (still plain HTTP!) before the
    actual http -> https hop happens on the *second* redirect. Checking
    only hop one reports "not enforced" even though HTTPS is enforced by
    the time the chain finishes.
    """
    url = target.url("http")
    async with _client() as client:
        try:
            response = await client.get(url)
            was_redirected = len(response.history) > 0
            ended_on_https = response.url.scheme == "https"
            return was_redirected and ended_on_https
        except (httpx.TooManyRedirects, httpx.RequestError):
            return False


def _parse_max_age(hsts_value: str) -> Optional[int]:
    match = re.search(r"max-age\s*=\s*(\d+)", hsts_value, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _evaluate_headers(headers: Dict[str, str]) -> List[Dict]:
    """Validates header *values*, not just presence.

    IMPROVEMENT (was a real bug / false-negative source): the old checks
    only tested `"header" not in headers`. That misses cases where a
    header is present but ineffective:
      - Strict-Transport-Security: max-age=0 disables HSTS entirely, but
        `"strict-transport-security" in headers` is still True.
      - Content-Security-Policy without a frame-ancestors directive does
        NOT mitigate clickjacking (a common misconception) -- CSP being
        merely present was previously treated as sufficient.
      - X-Frame-Options with a non-standard value (not DENY/SAMEORIGIN)
        may be ignored by browsers, same practical effect as missing.
    """
    findings: List[Dict] = []

    xfo = headers.get("x-frame-options", "")
    csp = headers.get("content-security-policy", "")
    has_valid_xfo = xfo.strip().upper() in ("DENY", "SAMEORIGIN")
    has_frame_ancestors = "frame-ancestors" in csp.lower()

    if not has_valid_xfo and not has_frame_ancestors:
        if xfo and not has_valid_xfo:
            evidence = f"X-Frame-Options present but has a non-standard value ('{xfo}') browsers may ignore, and no CSP frame-ancestors directive is set."
        elif csp and not has_frame_ancestors:
            evidence = "Content-Security-Policy is present but has no frame-ancestors directive (CSP alone does not prevent framing without it), and X-Frame-Options is not set."
        else:
            evidence = "Headers missing: X-Frame-Options, Content-Security-Policy (frame-ancestors)"
        findings.append({
            "type": "Missing Clickjacking Protection",
            "severity": "High",
            "description": "The site does not effectively prevent itself from being embedded in an iframe, which allows attackers to trick users into clicking disguised UI elements.",
            "evidence": evidence,
            "remediation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN', and/or a CSP with an explicit 'frame-ancestors' directive.",
        })

    hsts = headers.get("strict-transport-security")
    if hsts is None:
        findings.append({
            "type": "Missing HSTS Header",
            "severity": "Medium",
            "description": "HTTP Strict Transport Security (HSTS) is not enforced, leaving users vulnerable to man-in-the-middle downgrade attacks.",
            "evidence": "Header missing: Strict-Transport-Security",
            "remediation": "Implement the HSTS header with a strong max-age directive (e.g. max-age=31536000).",
        })
    else:
        max_age = _parse_max_age(hsts)
        if max_age == 0:
            findings.append({
                "type": "HSTS Disabled via max-age=0",
                "severity": "Medium",
                "description": "The Strict-Transport-Security header is present but set to max-age=0, which actively disables HSTS rather than enforcing it.",
                "evidence": f"Strict-Transport-Security: {hsts}",
                "remediation": "Set a meaningful max-age (e.g. max-age=31536000) rather than 0.",
            })
        elif max_age is not None and max_age < 86400:
            findings.append({
                "type": "Weak HSTS max-age",
                "severity": "Low",
                "description": "The HSTS max-age is set very low (under 1 day), providing only brief protection between visits.",
                "evidence": f"Strict-Transport-Security: {hsts}",
                "remediation": "Increase max-age to at least 6 months (15552000) once you're confident HTTPS is stable; 1 year (31536000) is standard.",
            })

    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    for label, value in (("Server", server), ("X-Powered-By", powered_by)):
        if value and _VERSION_TOKEN_RE.search(value):
            findings.append({
                "type": "Server Version Disclosure",
                "severity": "Low",
                "description": f"The {label} header reveals specific software version information, which helps attackers identify known vulnerabilities to target.",
                "evidence": f"{label}: {value}",
                "remediation": f"Configure the web server to omit version numbers from the {label} header (or remove the header entirely).",
            })

    return findings


def _evaluate_cookies(cookie_headers: List[str]) -> List[Dict]:
    """Per-cookie analysis of Secure, HttpOnly, and SameSite -- checks
    every Set-Cookie header individually (a single combined check across
    all cookies at once would miss a specific insecure cookie hiding
    among several secure ones)."""
    if not cookie_headers:
        return []

    missing_flags = []
    samesite_none_without_secure = []
    missing_samesite = []

    for raw in cookie_headers:
        lowered = raw.lower()
        name = raw.split("=", 1)[0].strip()
        has_secure = "secure" in lowered
        has_httponly = "httponly" in lowered
        samesite_match = re.search(r"samesite\s*=\s*(\w+)", raw, re.IGNORECASE)
        samesite_value = samesite_match.group(1).lower() if samesite_match else None

        if not has_secure or not has_httponly:
            missing_flags.append(name)
        if samesite_value == "none" and not has_secure:
            samesite_none_without_secure.append(name)
        if samesite_value is None:
            missing_samesite.append(name)

    findings: List[Dict] = []
    if missing_flags:
        findings.append({
            "type": "Insecure Cookie Configuration",
            "severity": "Medium",
            "description": f"{len(missing_flags)} of {len(cookie_headers)} cookie(s) are missing the Secure or HttpOnly flag, increasing exposure to interception or XSS-based theft.",
            "evidence": f"Affected cookie name(s): {', '.join(missing_flags[:5])}",
            "remediation": "Set both the 'Secure' and 'HttpOnly' flags on all session/auth cookies.",
        })
    if samesite_none_without_secure:
        findings.append({
            "type": "SameSite=None Cookie Without Secure Flag",
            "severity": "Medium",
            "description": "A cookie sets SameSite=None without also setting Secure. This combination is invalid per spec and will be rejected by modern browsers, potentially breaking functionality that depends on it.",
            "evidence": f"Affected cookie name(s): {', '.join(samesite_none_without_secure[:5])}",
            "remediation": "Add the 'Secure' flag to any cookie using SameSite=None.",
        })
    if missing_samesite:
        findings.append({
            "type": "Cookie Missing SameSite Attribute",
            "severity": "Low",
            "description": f"{len(missing_samesite)} of {len(cookie_headers)} cookie(s) don't explicitly set SameSite. Browsers default to Lax, but explicit configuration is best practice and avoids relying on browser-specific defaults.",
            "evidence": f"Affected cookie name(s): {', '.join(missing_samesite[:5])}",
            "remediation": "Explicitly set SameSite=Lax (or Strict for sensitive cookies) rather than relying on the browser default.",
        })
    return findings


async def analyze_security_headers(target: ParsedTarget) -> List[Dict]:
    """Fetches the site (with scheme fallback), follows redirects to the
    real final page, and evaluates headers/cookies across the whole chain
    since some sites set a given header on one hop but not the other."""
    async with _client() as client:
        response, scheme_used = await _get_with_fallback(client, target, "/")
        if response is None:
            return []

        all_responses = list(response.history) + [response]
        headers: Dict[str, str] = {}
        cookie_headers: List[str] = []
        for r in all_responses:
            for k, v in r.headers.items():
                headers.setdefault(k.lower(), v)
            cookie_headers.extend(r.headers.get_list("set-cookie"))

        findings = _evaluate_headers(headers)
        findings.extend(_evaluate_cookies(cookie_headers))
        return findings


async def check_exposed_files(target: ParsedTarget) -> List[Dict]:
    """Non-intrusive check for common information-disclosure paths, plus
    directory-listing and robots.txt review."""
    findings: List[Dict] = []

    async with _client(timeout=4.0) as client:
        for path, vuln_name in SENSITIVE_PATHS.items():
            response, _ = await _get_with_fallback(client, target, path)
            if response is not None and response.status_code == 200:
                findings.append({
                    "type": vuln_name,
                    "severity": "Critical",
                    "description": f"Sensitive file or directory ({path}) is publicly accessible.",
                    "evidence": f"HTTP 200 OK on {path}",
                    "remediation": "Restrict access to this path immediately using web server configuration or authentication.",
                })

        for path in DIRECTORY_LISTING_CANDIDATES:
            response, _ = await _get_with_fallback(client, target, path)
            if response is not None and response.status_code == 200:
                body_start = response.text[:2000].lower() if response.text else ""
                if any(marker in body_start for marker in _DIRECTORY_LISTING_MARKERS):
                    findings.append({
                        "type": "Directory Listing Enabled",
                        "severity": "Medium",
                        "description": f"Directory listing (autoindex) is enabled at {path}, revealing the file layout to any visitor.",
                        "evidence": f"Response body at {path} matches a directory-index page.",
                        "remediation": "Disable directory autoindexing in the web server configuration (e.g. 'Options -Indexes' in Apache, 'autoindex off' in nginx).",
                    })
                    break  # one confirmed instance is enough signal; avoid noisy duplicates

        robots_resp, _ = await _get_with_fallback(client, target, "/robots.txt")
        if robots_resp is not None and robots_resp.status_code == 200 and robots_resp.text:
            sensitive_lines = [
                line.strip() for line in robots_resp.text.splitlines()
                if line.strip().lower().startswith("disallow:")
                and any(kw in line.lower() for kw in _SENSITIVE_ROBOTS_KEYWORDS)
            ]
            if sensitive_lines:
                findings.append({
                    "type": "robots.txt Discloses Sensitive-Looking Paths",
                    "severity": "Info",
                    "description": "robots.txt is a public file, but it lists paths whose names suggest admin panels, backups, or config -- worth confirming those aren't otherwise reachable without authentication.",
                    "evidence": "; ".join(sensitive_lines[:5]),
                    "remediation": "Ensure any paths referenced here are also properly access-controlled, not just excluded from search engines.",
                })

        security_txt_resp, _ = await _get_with_fallback(client, target, "/.well-known/security.txt")
        if security_txt_resp is None or security_txt_resp.status_code != 200:
            findings.append({
                "type": "No security.txt Found",
                "severity": "Info",
                "description": "This site does not publish a security.txt file (RFC 9116), which gives security researchers a standard way to report vulnerabilities responsibly.",
                "evidence": "No 200 response for /.well-known/security.txt",
                "remediation": "Consider publishing a security.txt with a contact and disclosure policy.",
            })

    return findings
