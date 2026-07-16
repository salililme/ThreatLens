# backend/app/services/target_parser.py
"""
Parses and normalizes user-supplied scan targets.

FLAW BEING FIXED: the original scanner only ever accepted a bare domain
(`domain.com`) as the path parameter passed straight to f-strings like
f"https://{domain}" everywhere. That silently broke (wrong host, or a
plain routing 404) for every other format a real user would reasonably
type in: "domain.com:8080", "http://domain.com", "https://domain.com",
raw IPs, and "IP:PORT". This module is the single place that turns any of
those into a consistent, structured target every checker can rely on.

It also fixes a subtler bug: without normalization, "domain.com" and
"https://domain.com" would be stored as two different Target rows with
two separate histories, silently breaking the Posture Drift feature for
anyone who typed the scheme once and not the next time.
"""
import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}

# RFC 1035-ish hostname validation: labels of 1-63 chars, alphanumeric
# plus hyphens (not leading/trailing), dot-separated, 253 chars max overall.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class InvalidTargetFormatError(ValueError):
    """Raised when the input doesn't parse into a usable host/port at all.

    Distinct from the SSRF/reachability checks in scan_service.validate_target,
    which run against the *result* of a successful parse.
    """


@dataclass(frozen=True)
class ParsedTarget:
    original: str                     # exactly what the user typed, for error messages
    host: str                         # bare hostname or IP -- no scheme, no port
    is_ip: bool
    explicit_scheme: Optional[str]    # "http" | "https" | None if not given
    explicit_port: Optional[int]      # None if not given

    @property
    def canonical(self) -> str:
        """The stable identity used as Target.domain_or_ip / the API's
        `target` field. Scheme is deliberately excluded from identity --
        it's a connection preference, not a different target. Port is
        included only when it's non-default for the given scheme (or
        there's no scheme to infer a default from), since a non-standard
        port is plausibly a genuinely different service worth tracking
        separately (e.g. domain.com vs domain.com:8080).
        """
        if self.explicit_port is None:
            return self.host
        default = DEFAULT_PORTS.get(self.explicit_scheme or "https")
        if self.explicit_port == default:
            return self.host
        return f"{self.host}:{self.explicit_port}"

    def url(self, scheme: str) -> str:
        """Builds a URL for the web-layer checks using the given scheme,
        respecting an explicit port if one was given."""
        port = self.explicit_port or DEFAULT_PORTS.get(scheme)
        if port and port != DEFAULT_PORTS.get(scheme):
            return f"{scheme}://{self.host}:{port}"
        return f"{scheme}://{self.host}"

    @property
    def preferred_scheme(self) -> str:
        """https unless the user explicitly said http and gave no reason
        to think https also applies."""
        return self.explicit_scheme or "https"

    @property
    def fallback_scheme(self) -> str:
        return "http" if self.preferred_scheme == "https" else "https"

    @property
    def ssl_port(self) -> int:
        """Which port to run the TLS/certificate inspection against.

        Any explicit port the user gave (with or without a scheme, e.g.
        "example.com:8443" or "http://example.com:8443") is what they mean
        to have inspected -- the scheme prefix is a connection preference
        for the web-layer checks, not a gate on which port TLS runs
        against. Only fall back to the default HTTPS port when no port
        was given at all.
        """
        if self.explicit_port:
            return self.explicit_port
        return DEFAULT_PORTS["https"]


def parse_target(raw: str) -> ParsedTarget:
    """Pure format parsing -- no network calls. Raises
    InvalidTargetFormatError for anything that isn't a usable host."""
    original = raw
    text = raw.strip()
    if not text:
        raise InvalidTargetFormatError("Target is empty.")

    has_scheme = "://" in text
    scheme: Optional[str] = None
    if has_scheme:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise InvalidTargetFormatError(
                f"Unsupported scheme '{scheme}'; use http:// or https://."
            )

    # urlsplit needs *some* leading "//" to parse a netloc (host[:port])
    # correctly rather than reading "domain.com:8080" as scheme="domain.com".
    parsed = urlsplit(text if has_scheme else f"//{text}")

    host = parsed.hostname
    if not host:
        raise InvalidTargetFormatError(f"Could not parse a host from '{original}'.")
    host = host.lower().rstrip(".")

    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidTargetFormatError(f"Invalid port in '{original}': {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise InvalidTargetFormatError(f"Port {port} is out of range (1-65535).")

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            raise InvalidTargetFormatError(f"'{host}' is not a valid hostname or IP address.")

    return ParsedTarget(
        original=original, host=host, is_ip=is_ip,
        explicit_scheme=scheme, explicit_port=port,
    )
