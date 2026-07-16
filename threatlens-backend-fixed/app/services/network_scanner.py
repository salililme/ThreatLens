# backend/app/services/network_scanner.py
import asyncio
import logging
import socket
from typing import Dict, List, Optional

import dns.exception
import dns.resolver

logger = logging.getLogger("threatlens")

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 443: "HTTPS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
}

PUBLIC_FALLBACK_NAMESERVERS = ["8.8.8.8", "1.1.1.1"]

# Common DKIM selectors used by major mail providers and generic setups.
# DKIM records live at "<selector>._domainkey.<domain>" and the selector
# is arbitrary per-provider -- there's no fixed lookup location the way
# there is for SPF or DMARC. This list is a best-effort passive check,
# not exhaustive; findings say so explicitly rather than overclaiming.
COMMON_DKIM_SELECTORS = [
    "google", "selector1", "selector2", "default", "dkim", "k1", "k2",
    "s1", "s2", "mail", "smtp", "mandrill", "sendgrid", "mx",
]

# RFC 7208 mechanisms that count toward SPF's 10-DNS-lookup limit. Rough
# heuristic, not a full recursive resolver -- flags records that are
# very likely already over budget so a scan doesn't need to actually
# perform the full recursive lookup chain to give a useful signal.
_SPF_LOOKUP_MECHANISMS = ("include:", "a:", "a ", "mx:", "mx ", "exists:", "redirect=", "ptr:", "ptr ")


async def check_single_port(ip: str, port: int, timeout: int = 2) -> Dict:
    """Attempts a non-blocking TCP connection to a specific port, against
    an already-resolved IP (see scan_ports for why)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return {"port": port, "service": COMMON_PORTS.get(port, "Unknown"), "status": "open"}
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return {"port": port, "service": COMMON_PORTS.get(port, "Unknown"), "status": "closed"}


async def scan_ports(host: str, extra_port: Optional[int] = None) -> List[Dict]:
    """Scans the common port list (plus `extra_port` if the user
    explicitly targeted a non-standard port) concurrently.

    IMPROVEMENT: previously each of the 11 concurrent connections resolved
    `host` independently via its own DNS lookup inside asyncio.open_connection
    -- 11 redundant lookups for one scan, slower and noisier on the
    resolver, and if DNS round-robins across multiple IPs, different ports
    could silently end up probing *different* servers. Resolving once
    upfront and connecting by IP fixes both the wasted lookups and that
    consistency problem.
    """
    ports_to_check = set(COMMON_PORTS.keys())
    if extra_port is not None:
        ports_to_check.add(extra_port)

    try:
        # host could already be a literal IP (getaddrinfo handles that fine)
        infos = await asyncio.get_event_loop().getaddrinfo(host, None)
        ip = infos[0][4][0]
    except (socket.gaierror, OSError, IndexError) as exc:
        logger.warning("Could not resolve %s for port scanning: %s", host, exc)
        return []

    tasks = [check_single_port(ip, port) for port in ports_to_check]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    open_ports = []
    for port, res in zip(ports_to_check, results):
        if isinstance(res, Exception):
            logger.warning("Port check for %s:%s raised %s", host, port, res)
            continue
        if res["status"] == "open":
            open_ports.append(res)
    return open_ports


def _txt_rdata_to_string(rdata) -> str:
    """Reconstructs the full TXT record value.

    A TXT record's value can be split across multiple <character-string>
    segments (each up to 255 bytes) at the DNS wire-protocol level -- SPF
    records with several 'include:' mechanisms commonly exceed 255 bytes
    and get split this way. dnspython's rdata.to_text() renders each
    segment in its own quotes for zone-file display, and naively stripping
    only the outer quotes leaves stray artifacts mid-string. Per RFC 7208 /
    RFC 1035 the segments concatenate with NO separator, so we read the
    raw byte segments directly instead of parsing the display text.
    """
    return b"".join(rdata.strings).decode("utf-8", errors="replace")


def _resolve_txt(name: str, timeout: float = 6.0):
    """Resolves TXT records.

    Domains with many TXT records (site-verification tokens, DKIM
    selectors, SPF, etc.) can produce a combined answer too big for a
    plain (non-EDNS) UDP DNS packet, forcing a TCP fallback -- and TCP
    port 53 is commonly blocked by firewalls that otherwise allow plain
    UDP DNS, causing the whole query to time out even though the record
    exists. Requesting a larger UDP payload via EDNS0 avoids the TCP
    fallback entirely. A public-resolver fallback is a second line of
    defense for genuinely broken local resolvers.
    """
    resolver_attempts = [dns.resolver.Resolver()]
    fallback = dns.resolver.Resolver(configure=False)
    fallback.nameservers = PUBLIC_FALLBACK_NAMESERVERS
    resolver_attempts.append(fallback)

    last_exc: Exception = dns.exception.Timeout()
    for resolver in resolver_attempts:
        resolver.lifetime = timeout
        resolver.use_edns(0, ednsflags=0, payload=4096)
        try:
            return resolver.resolve(name, "TXT")
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            last_exc = exc
            continue
    raise last_exc


def _lookup_txt_prefixed(name: str, prefix: str) -> Optional[str]:
    """Returns the first TXT record at `name` starting with `prefix`
    (case-insensitive), or None if there's definitively no such record.
    Raises on a failed *query* (timeout etc) so callers can distinguish
    "doesn't exist" from "couldn't check" -- conflating those two is what
    caused false "missing" reports before (see _check_dns_records_sync).
    """
    answers = _resolve_txt(name)
    for rdata in answers:
        text = _txt_rdata_to_string(rdata)
        if text.lower().startswith(prefix.lower()):
            return text
    return None


def _evaluate_spf_syntax(spf_record: str) -> List[Dict]:
    """Basic SPF content validation -- not just "does it exist"."""
    findings: List[Dict] = []
    lowered = spf_record.lower()

    if "+all" in lowered:
        findings.append({
            "type": "Overly Permissive SPF Record",
            "severity": "High",
            "description": "This SPF record ends in '+all', which explicitly allows ANY server to send email as this domain -- effectively disabling SPF's protection entirely.",
            "evidence": spf_record,
            "remediation": "Change the terminal mechanism to '-all' (hard fail) or at minimum '~all' (soft fail).",
        })
    elif not any(tok in lowered for tok in ("-all", "~all", "?all")):
        findings.append({
            "type": "SPF Record Missing Terminal Mechanism",
            "severity": "Low",
            "description": "This SPF record doesn't end with an explicit 'all' mechanism, leaving the default handling of non-matching senders ambiguous/permissive.",
            "evidence": spf_record,
            "remediation": "Add a terminal '-all' (recommended) or '~all' mechanism.",
        })

    lookup_count = sum(lowered.count(tok) for tok in _SPF_LOOKUP_MECHANISMS)
    if lookup_count > 10:
        findings.append({
            "type": "SPF Record Likely Exceeds DNS Lookup Limit",
            "severity": "Medium",
            "description": "RFC 7208 caps SPF evaluation at 10 DNS lookups; records exceeding this limit can fail with a PermError, which many mail providers treat as an SPF failure for ALL mail from this domain.",
            "evidence": f"Approximately {lookup_count} lookup-triggering mechanisms found in the record.",
            "remediation": "Flatten includes or remove unnecessary mechanisms to bring the record under the 10-lookup limit.",
        })

    return findings


def _evaluate_dmarc_policy(dmarc_record: str) -> List[Dict]:
    """Flags a weak/monitor-only DMARC policy. Distinct from "missing
    entirely" -- publishing p=none is a real, common, and legitimate
    first step, but it doesn't actually block spoofed mail yet, which is
    worth surfacing separately rather than treating identically to either
    "no DMARC" or "fully enforced DMARC"."""
    findings: List[Dict] = []
    lowered = dmarc_record.lower()

    if "p=none" in lowered:
        findings.append({
            "type": "DMARC Policy Set to Monitor-Only",
            "severity": "Low",
            "description": "DMARC is published but set to p=none, which only requests reporting -- it does not instruct receiving mail servers to quarantine or reject spoofed mail.",
            "evidence": dmarc_record,
            "remediation": "Once monitoring confirms legitimate mail flows are correctly authenticated, move the policy to p=quarantine and eventually p=reject.",
        })

    return findings


def _check_dkim(domain: str) -> Dict[str, str]:
    """Best-effort DKIM check against a list of common selectors.

    Being explicit about the limitation matters: DKIM has no fixed DNS
    location the way SPF/DMARC do, so a miss here means "not found under
    a common selector," not "definitively absent" -- reporting it as a
    flat "Missing" would be a false positive for any domain using a
    selector outside this list.
    """
    for selector in COMMON_DKIM_SELECTORS:
        try:
            record = _lookup_txt_prefixed(f"{selector}._domainkey.{domain}", "v=DKIM1")
            if record is None:
                # also accept records that carry DKIM tags without the
                # optional v= prefix, which some providers omit
                answers = _resolve_txt(f"{selector}._domainkey.{domain}")
                for rdata in answers:
                    text = _txt_rdata_to_string(rdata)
                    if "p=" in text.lower() and "k=" in text.lower():
                        record = text
                        break
            if record:
                return {"status": f"Found (selector: {selector})", "record": record}
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except Exception as exc:  # noqa: BLE001
            logger.debug("DKIM selector '%s' check failed for %s: %s", selector, domain, exc)
            continue
    return {"status": f"Not detected (checked {len(COMMON_DKIM_SELECTORS)} common selectors)", "record": None}


def _check_dns_records_sync(domain: str) -> Dict:
    """Passively queries public DNS records for security misconfigurations.

    "Missing" is only reported when the DNS answer definitively contains
    no such record (NXDOMAIN / NoAnswer). A failed query (timeout,
    unreachable resolver) is reported as "Unknown (DNS query failed)"
    instead, so a network hiccup during the scan is never mistaken for
    "this domain has no SPF/DMARC record".
    """
    records: Dict = {"SPF": "Missing", "DMARC": "Missing", "DKIM": None}
    findings: List[Dict] = []

    try:
        spf = _lookup_txt_prefixed(domain, "v=spf1")
        if spf:
            records["SPF"] = spf
            findings.extend(_evaluate_spf_syntax(spf))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass  # domain definitively has no TXT records / doesn't exist -> genuinely Missing
    except Exception as exc:  # noqa: BLE001 - the query failed, that's not the same as "absent"
        records["SPF"] = "Unknown (DNS query failed)"
        logger.warning("SPF lookup failed for %s: %s", domain, exc)

    try:
        dmarc = _lookup_txt_prefixed(f"_dmarc.{domain}", "v=DMARC1")
        if dmarc:
            records["DMARC"] = dmarc
            findings.extend(_evaluate_dmarc_policy(dmarc))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    except Exception as exc:  # noqa: BLE001
        records["DMARC"] = "Unknown (DNS query failed)"
        logger.warning("DMARC lookup failed for %s: %s", domain, exc)

    dkim_result = _check_dkim(domain)
    records["DKIM"] = dkim_result["status"]

    return {"records": records, "findings": findings}


async def check_dns_records(domain: str) -> Dict:
    """Runs the blocking DNS lookups in a worker thread so they don't
    stall the event loop while other scan tasks run concurrently.

    Returns {"records": {...}, "findings": [...]} -- the raw record
    strings (persisted on the Scan as before) plus any SPF/DMARC content
    findings (syntax/policy issues), which are new in this audit.
    """
    return await asyncio.to_thread(_check_dns_records_sync, domain)
