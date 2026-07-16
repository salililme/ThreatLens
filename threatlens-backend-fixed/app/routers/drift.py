# backend/app/routers/drift.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from ..schemas import DriftOut
from ..services.drift_service import compute_drift
from ..services.target_parser import InvalidTargetFormatError, parse_target

router = APIRouter(prefix="/api/v1", tags=["drift"])


@router.get("/targets/{domain:path}/drift", response_model=DriftOut)
def get_target_drift(domain: str, db: Session = Depends(get_db)):
    """Returns the Posture Drift report for a target: which findings are
    new, resolved, or persistent since the previous scan, how long
    persistent findings have been open, and the score trend across every
    completed scan on record.

    Normalizes `domain` (format only, no live DNS) before lookup so this
    resolves the same target regardless of which format it's queried with.
    """
    try:
        canonical = parse_target(domain).canonical
    except InvalidTargetFormatError as exc:
        raise HTTPException(status_code=404, detail=f"'{domain}' is not a recognizable target: {exc}") from exc

    target = db.query(models.Target).filter(models.Target.domain_or_ip == canonical).first()
    if target is None:
        raise HTTPException(status_code=404, detail=f"No scans found for target '{domain}'.")

    has_completed = any(s.status == "completed" for s in target.scans)
    if not has_completed:
        raise HTTPException(status_code=404, detail=f"No completed scans found for target '{domain}'.")

    return compute_drift(target)
