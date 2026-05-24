from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.database.db import SessionLocal
from backend.correlation_engine.lateral_movement import detect_lateral_movement
from backend.response_engine.blast_radius import generate_incident_response_plan


router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/correlation/lateral-movement")
def lateral_movement_findings(
    minutes: int = 15,
    db: Session = Depends(get_db)
):
    findings = detect_lateral_movement(db, minutes)
    response_plan = generate_incident_response_plan(findings)

    return {
        "window_minutes": minutes,
        "findings": findings,
        "containment_plan": response_plan,
        "count": len(findings)
    }