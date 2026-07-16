# backend/app/routers/explain.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from ..schemas import ExplainRequest, ExplainResponse
from ..services.explain_service import ExplainServiceError, explain

router = APIRouter(prefix="/api/v1", tags=["explain"])


@router.post("/vulnerabilities/{vuln_id}/explain", response_model=ExplainResponse)
async def explain_finding(vuln_id: int, body: ExplainRequest, db: Session = Depends(get_db)):
    """Chat about ONE specific finding. Scoped strictly to that finding's
    own data -- not a general security chatbot. See explain_service.py for
    why that scoping matters here.
    """
    vuln = db.query(models.Vulnerability).filter(models.Vulnerability.id == vuln_id).first()
    if vuln is None:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found.")

    target_domain = vuln.scan.target.domain_or_ip

    try:
        answer = await explain(
            vuln,
            target_domain,
            body.question,
            [turn.model_dump() for turn in body.history],
        )
    except ExplainServiceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return ExplainResponse(vulnerability_id=vuln.id, answer=answer)
