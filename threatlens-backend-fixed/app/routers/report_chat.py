# backend/app/routers/report_chat.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models
from ..database import get_db
from ..schemas import ReportAskRequest, ReportAskResponse
from ..services.claude_client import ClaudeServiceError
from ..services.report_chat_service import ask_about_report
from ..services.target_parser import InvalidTargetFormatError, parse_target

router = APIRouter(prefix="/api/v1", tags=["report-chat"])


@router.post("/targets/{domain:path}/ask", response_model=ReportAskResponse)
async def ask_about_target_report(domain: str, body: ReportAskRequest, db: Session = Depends(get_db)):
    """Chat about ONE target's latest scan + drift history. Broader scope
    than /vulnerabilities/{id}/explain, but still not a general chatbot --
    see report_chat_service.py for exactly what it can and can't see.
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

    try:
        answer = await ask_about_report(
            target, body.question, [turn.model_dump() for turn in body.history]
        )
    except ClaudeServiceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return ReportAskResponse(target=canonical, answer=answer)
