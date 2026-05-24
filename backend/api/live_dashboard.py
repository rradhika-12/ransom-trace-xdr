from fastapi import APIRouter
from sqlalchemy.orm import Session

from backend.database.db import SessionLocal
from backend.models.event import EvidenceEvent

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"]
)


@router.get("/metrics")

def get_dashboard_metrics():

    db: Session = SessionLocal()

    total_events = db.query(
        EvidenceEvent
    ).count()

    critical = db.query(
        EvidenceEvent
    ).filter(
        EvidenceEvent.severity == "critical"
    ).count()

    high = db.query(
        EvidenceEvent
    ).filter(
        EvidenceEvent.severity == "high"
    ).count()

    medium = db.query(
        EvidenceEvent
    ).filter(
        EvidenceEvent.severity == "medium"
    ).count()

    endpoints = db.query(
        EvidenceEvent.host
    ).distinct().count()

    return {

        "total_events": total_events,

        "critical": critical,

        "high": high,

        "medium": medium,

        "protected_hosts": endpoints
    }