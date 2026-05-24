from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from backend.database.db import SessionLocal

from backend.models.event import EvidenceEvent

from backend.correlation_engine.ransomware_chain_builder import (
    build_attack_chain
)

router = APIRouter(
    prefix="/attack-chain",
    tags=["Attack Chain"]
)


# =====================================================
# DB SESSION
# =====================================================

def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# =====================================================
# GET LIVE ATTACK CHAIN
# =====================================================

@router.get("/live")

def get_live_attack_chain(

    db: Session = Depends(get_db)

):

    events = db.query(
        EvidenceEvent
    ).all()

    event_data = []

    for event in events:

        event_data.append({

            "host":
            event.host,

            "user":
            event.user,

            "source_ip":
            event.source_ip,

            "destination_ip":
            event.destination_ip,

            "process_name":
            event.process_name,

            "mitre_stage":
            event.mitre_stage,

            "mitre_technique":
            event.mitre_technique,

            "risk_score":
            event.risk_score,

            "severity":
            event.severity,

            "detection_reason":
            event.detection_reason,

            "suspicious":
            getattr(event, "suspicious", False),

            "lateral_movement":
            getattr(event, "lateral_movement", False),

            "encryption_indicator":
            getattr(event, "encryption_indicator", False)

        })

    result = build_attack_chain(
        event_data
    )

    return result
