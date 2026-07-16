# backend/app/services/drift_service.py
"""
Posture Drift Engine.

Most scanners are point-in-time: they tell you what's wrong right now and
forget everything the moment the next scan runs. ThreatLens persists every
scan per target already, so instead of throwing that history away, this
turns it into the product's core differentiator: tracking how a target's
security posture changes between scans, not just what it looks like today.

For a target's two most recent COMPLETED scans, every finding is classified as:
  - "new"        : present in the latest scan, absent from the one before it
  - "resolved"   : present in the previous scan, absent from the latest one
  - "persistent" : present in both

For "new" and "persistent" findings we also compute how long the *current*
occurrence has been open, by walking backward through the full scan history
until hitting a scan where the finding wasn't present (its "streak"). If a
finding disappeared and later came back, it's correctly reported as "new"
again rather than silently treated as one unbroken multi-year streak -- but
flagged with `regression=True` so "we've never fixed this" is distinguishable
from "we fixed this and it came back".
"""

from datetime import datetime
from typing import Dict, List, Optional

from .. import models


def _types_in_scan(scan: models.Scan) -> set:
    return {v.vulnerability_type for v in scan.vulnerabilities}


def _streak_start_index(vuln_type: str, scans_chrono: List[models.Scan], end_index: int) -> int:
    """Walks backward from end_index while vuln_type is present in each
    preceding scan. Returns the index of the earliest scan in that
    unbroken run (i.e. where the *current* occurrence started)."""
    idx = end_index
    while idx - 1 >= 0 and vuln_type in _types_in_scan(scans_chrono[idx - 1]):
        idx -= 1
    return idx


def _seen_before_index(vuln_type: str, scans_chrono: List[models.Scan], before_index: int) -> bool:
    """True if vuln_type appeared in any scan strictly before before_index --
    meaning this isn't the first time it's ever shown up, even though the
    current streak just started (i.e. a regression)."""
    return any(vuln_type in _types_in_scan(s) for s in scans_chrono[:before_index])


def _finding_dict(
    vuln: models.Vulnerability,
    status: str,
    first_seen: Optional[datetime] = None,
    days_open: Optional[int] = None,
    regression: Optional[bool] = None,
) -> Dict:
    return {
        "vulnerability_type": vuln.vulnerability_type,
        "severity": vuln.severity,
        "description": vuln.description,
        "evidence": vuln.evidence,
        "remediation": vuln.remediation,
        "status": status,
        "first_seen": first_seen,
        "days_open": days_open,
        "regression": regression,
    }


def compute_drift(target: models.Target) -> Dict:
    """Computes the drift report for a target's most recent two completed scans."""
    completed = sorted(
        (s for s in target.scans if s.status == "completed"),
        key=lambda s: s.scan_date,
    )

    score_trend = [
        {"scan_id": s.id, "scan_date": s.scan_date, "overall_score": s.overall_score}
        for s in completed
    ]

    if not completed:
        return {
            "target": target.domain_or_ip,
            "has_baseline": False,
            "latest_scan_id": None,
            "previous_scan_id": None,
            "score_delta": None,
            "score_trend": [],
            "new": [], "resolved": [], "persistent": [],
        }

    latest = completed[-1]
    latest_index = len(completed) - 1
    previous = completed[-2] if len(completed) >= 2 else None

    latest_vulns_by_type = {v.vulnerability_type: v for v in latest.vulnerabilities}

    if previous is None:
        # First-ever completed scan for this target -- nothing to diff against yet,
        # so every finding is reported as the initial baseline.
        new_findings = [
            _finding_dict(v, "new", first_seen=latest.scan_date, days_open=0, regression=False)
            for v in latest.vulnerabilities
        ]
        return {
            "target": target.domain_or_ip,
            "has_baseline": False,
            "latest_scan_id": latest.id,
            "previous_scan_id": None,
            "score_delta": None,
            "score_trend": score_trend,
            "new": new_findings,
            "resolved": [],
            "persistent": [],
        }

    previous_index = len(completed) - 2
    previous_vulns_by_type = {v.vulnerability_type: v for v in previous.vulnerabilities}

    latest_types = set(latest_vulns_by_type)
    previous_types = set(previous_vulns_by_type)

    new_types = latest_types - previous_types
    resolved_types = previous_types - latest_types
    persistent_types = latest_types & previous_types

    new_findings = []
    for vt in new_types:
        streak_idx = _streak_start_index(vt, completed, latest_index)  # == latest_index by definition
        regression = _seen_before_index(vt, completed, streak_idx)
        new_findings.append(_finding_dict(
            latest_vulns_by_type[vt], "new",
            first_seen=completed[streak_idx].scan_date, days_open=0, regression=regression,
        ))

    persistent_findings = []
    for vt in persistent_types:
        streak_idx = _streak_start_index(vt, completed, latest_index)
        first_seen = completed[streak_idx].scan_date
        days_open = (latest.scan_date - first_seen).days
        persistent_findings.append(_finding_dict(
            latest_vulns_by_type[vt], "persistent",
            first_seen=first_seen, days_open=days_open, regression=None,
        ))

    resolved_findings = []
    for vt in resolved_types:
        streak_idx = _streak_start_index(vt, completed, previous_index)
        first_seen = completed[streak_idx].scan_date
        days_open = (previous.scan_date - first_seen).days  # how long it was open before being fixed
        resolved_findings.append(_finding_dict(
            previous_vulns_by_type[vt], "resolved",
            first_seen=first_seen, days_open=days_open, regression=None,
        ))

    score_delta = None
    if latest.overall_score is not None and previous.overall_score is not None:
        score_delta = latest.overall_score - previous.overall_score

    return {
        "target": target.domain_or_ip,
        "has_baseline": True,
        "latest_scan_id": latest.id,
        "previous_scan_id": previous.id,
        "score_delta": score_delta,
        "score_trend": score_trend,
        "new": new_findings,
        "resolved": resolved_findings,
        "persistent": persistent_findings,
    }
