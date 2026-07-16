# backend/app/services/vuln_scanner.py
"""Light, non-destructive checks for three of the most common web app
vulnerability classes: reflected XSS, error-based SQL injection, and
missing CSRF protection on state-changing forms.

Design constraints (matching the rest of this scanner's philosophy):
  - Read-only in effect: every probe is a GET request. We never submit a
    form, never attempt to actually change data, and never use
    time-based/blind payloads that could load a target's database.
  - Bounded: we only crawl the homepage (no recursive spidering) and cap
    the number of parameters we probe, so a single scan can't turn into
    an unbounded flood of requests against someone else's server.
  - Evidence-based: every finding includes the exact request that
    triggered it so a human can verify (and, if it's a false positive,
    understand why) before acting on it.
"""
import logging
import re
import secrets
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx

from .target_parser import ParsedTarget
from .web_scanner import _client, _get_with_fallback

logger = logging.getLogger("threatlens")

MAX_PARAMS_TO_PROBE = 4

_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_METHOD_RE = re.compile(r"method\s*=\s*['\"]?(\w+)", re.IGNORECASE)
_INPUT_NAME_RE = re.compile(r"<input\b([^>]*)>", re.IGNORECASE)
_NAME_ATTR_RE = re.compile(r"name\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_TYPE_ATTR_RE = re.compile(r"type\s*=\s*['\"]?(\w+)", re.IGNORECASE)
_HREF_QUERY_RE = re.compile(r"href\s*=\s*['\"]([^'\"]+\?[^'\"]+)['\"]", re.IGNORECASE)

# Names that indicate a form already carries an anti-CSRF token. Not
# exhaustive, but covers the conventions used by Django, Rails, Laravel,
# Express/csurf, and hand-rolled "csrf_token"/"_token" fields.
_CSRF_TOKEN_NAME_RE = re.compile(
    r"csrf|authenticity_token|_token|nonce|xsrf", re.IGNORECASE
)

# Error strings that different databases emit verbatim when a query is
# malformed -- seeing one of these back after injecting a stray quote is
# a strong signal the input reached a SQL statement unsanitized.
_SQL_ERROR_SIGNATURES = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"you have an error in your sql syntax",
        r"warning: mysqli?_",
        r"unclosed quotation mark after the character string",
        r"quoted string not properly terminated",
        r"pg_query\(\)",
        r"postgresql.*error",
        r"sqlite3?::query",
        r"sqlstate\[",
        r"ora-\d{5}",
        r"microsoft ole db provider for odbc drivers",
        r"unterminated string literal",
    ]
]


def _extract_forms(html: str) -> List[Dict]:
    """Parsed with regex rather than a full HTML parser -- consistent
    with the rest of this codebase (see web_scanner's directory-listing
    check) and sufficient for well-formed forms; deliberately not a
    security boundary, just a signal source."""
    forms = []
    for match in _FORM_RE.finditer(html):
        attrs, body = match.group(1), match.group(2)
        method_match = _METHOD_RE.search(attrs)
        method = (method_match.group(1) if method_match else "get").lower()
        field_names = []
        has_token_field = False
        for input_match in _INPUT_NAME_RE.finditer(body):
            input_attrs = input_match.group(1)
            name_match = _NAME_ATTR_RE.search(input_attrs)
            if not name_match:
                continue
            name = name_match.group(1)
            field_names.append(name)
            if _CSRF_TOKEN_NAME_RE.search(name):
                has_token_field = True
        forms.append({"method": method, "fields": field_names, "has_token_field": has_token_field})
    return forms


def _extract_query_params(html: str, base_url: str) -> List[Tuple[str, str, str]]:
    """Finds `<a href="...?param=value">` links on the page and returns
    (full_url, param_name, base_without_that_param) tuples -- candidates
    for GET-parameter injection testing."""
    candidates = []
    seen_params = set()
    for match in _HREF_QUERY_RE.finditer(html):
        href = match.group(1)
        try:
            parts = urlsplit(href if "://" in href else base_url.rstrip("/") + "/" + href.lstrip("/"))
        except ValueError:
            continue
        query = parse_qs(parts.query, keep_blank_values=True)
        for param in query:
            if param in seen_params:
                continue
            seen_params.add(param)
            candidates.append((parts, param))
            if len(candidates) >= MAX_PARAMS_TO_PROBE:
                return [(urlunsplit(p), name, p) for p, name in candidates]
    return [(urlunsplit(p), name, p) for p, name in candidates]


def _build_probe_url(parts, param: str, value: str) -> str:
    query = parse_qs(parts.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


async def _check_reflected_xss(
    client: httpx.AsyncClient, probes: List[Tuple[str, str, object]]
) -> List[Dict]:
    findings = []
    for _, param, parts in probes:
        canary = f"tl{secrets.token_hex(4)}"
        payload = f"<{canary}>"
        probe_url = _build_probe_url(parts, param, payload)
        try:
            response = await client.get(probe_url)
        except httpx.RequestError:
            continue
        if payload in response.text:
            findings.append({
                "type": "Reflected Cross-Site Scripting (XSS)",
                "severity": "Critical",
                "description": (
                    f"The '{param}' parameter is reflected back into the page "
                    "without HTML-encoding, so an attacker-controlled script tag "
                    "in the URL would execute in a victim's browser."
                ),
                "evidence": f"GET {probe_url} -> response body contains unescaped '{payload}'.",
                "remediation": (
                    "HTML-encode all user-controlled values before rendering them, "
                    "and set a Content-Security-Policy that restricts inline scripts."
                ),
            })
    return findings


async def _check_sql_injection(
    client: httpx.AsyncClient, probes: List[Tuple[str, str, object]]
) -> List[Dict]:
    findings = []
    for _, param, parts in probes:
        probe_url = _build_probe_url(parts, param, "'")
        try:
            response = await client.get(probe_url)
        except httpx.RequestError:
            continue
        body_sample = response.text[:4000] if response.text else ""
        for pattern in _SQL_ERROR_SIGNATURES:
            hit = pattern.search(body_sample)
            if hit:
                findings.append({
                    "type": "SQL Injection",
                    "severity": "Critical",
                    "description": (
                        f"Submitting a single quote in the '{param}' parameter "
                        "produced a database error in the response, indicating "
                        "the value is concatenated into a SQL query unsanitized."
                    ),
                    "evidence": f"GET {probe_url} -> response contains database error matching '{hit.group(0)}'.",
                    "remediation": (
                        "Use parameterized queries / prepared statements for all "
                        "database access, and never build SQL by string concatenation."
                    ),
                })
                break  # one confirmed signature per parameter is enough
    return findings


def _check_csrf_protection(forms: List[Dict]) -> List[Dict]:
    unprotected_post_forms = [f for f in forms if f["method"] == "post" and not f["has_token_field"]]
    if not unprotected_post_forms:
        return []
    return [{
        "type": "Missing CSRF Protection",
        "severity": "High",
        "description": (
            f"{len(unprotected_post_forms)} state-changing form(s) on the page "
            "submit via POST without an anti-CSRF token field, allowing a "
            "malicious site to forge requests on behalf of a logged-in user."
        ),
        "evidence": (
            "POST form(s) found with no field name matching csrf/token/nonce "
            f"conventions (fields seen: {', '.join(sorted({n for f in unprotected_post_forms for n in f['fields']})[:8]) or 'none'})."
        ),
        "remediation": (
            "Include a per-session anti-CSRF token as a hidden field in every "
            "state-changing form and reject submissions that don't include it, "
            "or rely on SameSite=Strict/Lax cookies plus origin checks."
        ),
    }]


async def scan_vulnerabilities(target: ParsedTarget) -> List[Dict]:
    """Fetches the homepage once and runs XSS, SQLi, and CSRF checks off
    of that single page -- no recursive crawling, bounded request count."""
    async with _client(timeout=6.0) as client:
        response, _ = await _get_with_fallback(client, target, "/")
        if response is None or not response.text:
            return []

        html = response.text
        base_url = str(response.url)

        forms = _extract_forms(html)
        probes = _extract_query_params(html, base_url)

        findings: List[Dict] = []
        findings.extend(_check_csrf_protection(forms))
        if probes:
            findings.extend(await _check_reflected_xss(client, probes))
            findings.extend(await _check_sql_injection(client, probes))
        return findings
