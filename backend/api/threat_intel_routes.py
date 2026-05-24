from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.db import SessionLocal
from backend.models.threat_indicator import ThreatIndicator

router = APIRouter()


class ThreatIndicatorCreate(BaseModel):
    indicator_type: str
    indicator_value: str
    source: str | None = None
    ransomware_family: str | None = None
    confidence: int = 50
    description: str | None = None


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/threat-intel/indicator")
def add_indicator(
    indicator: ThreatIndicatorCreate,
    db: Session = Depends(get_db)
):
    db_indicator = ThreatIndicator(**indicator.model_dump())
    db.add(db_indicator)
    db.commit()
    db.refresh(db_indicator)

    return {
        "status": "indicator_added",
        "id": db_indicator.id
    }


@router.get("/threat-intel/indicators")
def get_indicators(db: Session = Depends(get_db)):
    return db.query(ThreatIndicator).all()