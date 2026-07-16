# backend/app/services/scoring.py
"""
Severity-weighted scoring engine.

FLAW BEING FIXED: previously every check hand-picked its own point
deduction (10, 15, 25...) as a magic number at the call site, independent
of the `severity` string attached to that same finding. Nothing enforced
that every "High" finding cost the same number of points -- a future
check could label something "Critical" and only deduct 10 points by
copy-paste mistake, and nothing would catch the mismatch. With this audit
roughly doubling the number of finding types, that stopped being a
theoretical risk.

FIX: severity is now the single source of truth for score impact. Every
checker function just returns finding dicts with a `severity` string;
this module derives ALL deductions from ONE table, so severity and score
impact can never diverge, and adding a new check just means picking the
right severity -- no new number to invent.
"""
from typing import Dict, List

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

# Unknown/missing severity strings degrade to a mid-weight rather than
# silently costing 0 points (which would make a bug -- a typo'd severity
# string -- invisible in the score instead of loudly wrong).
_DEFAULT_WEIGHT = SEVERITY_WEIGHTS["medium"]


def weight_for(severity: str) -> int:
    return SEVERITY_WEIGHTS.get((severity or "").strip().lower(), _DEFAULT_WEIGHT)


def compute_score(findings: List[dict]) -> int:
    """Sums each finding's severity-derived weight and floors at 0."""
    total_deduction = sum(weight_for(f.get("severity", "")) for f in findings)
    return max(0, 100 - total_deduction)
