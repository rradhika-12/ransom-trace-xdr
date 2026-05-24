from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from backend.database.db import SessionLocal

from backend.models.event import EvidenceEvent

from backend.correlation_engine.maturity_engine import (
    calculate_attack_maturity
)

router = APIRouter(
    prefix="/killchain",
    tags=["KillChain"]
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
# GET MATURITY
# =====================================================

@router.get("/maturity")

def get_killchain_maturity(

    db: Session = Depends(get_db)

):

    events = db.query(
        EvidenceEvent
    ).all()

    event_data = []

    for event in events:

        event_data.append({

            "mitre_stage":
            event.mitre_stage

        })

    result = calculate_attack_maturity(
        event_data
    )

    return result
