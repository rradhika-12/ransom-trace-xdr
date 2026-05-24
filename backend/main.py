import hashlib
import json
import asyncio

from fastapi import FastAPI, Depends, WebSocket
from fastapi.middleware.cors import CORSMiddleware

from pydantic import BaseModel

from sqlalchemy.orm import Session

from backend.database.db import (
    Base,
    engine,
    SessionLocal
)

from backend.models.event import EvidenceEvent
from backend.models.endpoint import Endpoint
from backend.models.baseline import BehaviorBaseline
from backend.models.threat_indicator import ThreatIndicator
from backend.models.activity_passport import ActivityPassport

from backend.detection_engine.analyzer import analyze_event

from backend.api.dashboard import (
    router as dashboard_router
)

from backend.api.endpoint_routes import (
    router as endpoint_router
)

from backend.api.correlation_routes import (
    router as correlation_router
)

from backend.api.deception_routes import (
    router as deception_router
)

from backend.api.threat_intel_routes import (
    router as threat_intel_router
)

from backend.api.shadow_routes import (
    router as shadow_router
)

from backend.provenance_engine.baseline_engine import (
    update_baseline_from_event,
    baseline_rarity_score
)

from backend.provenance_engine.activity_passport import (
    update_activity_passport,
    evaluate_activity_passport
)

from backend.threat_intel.intel_matcher import (
    apply_threat_intel_to_event
)

from backend.evidence_vault.evidence_ledger import (
    enrich_evidence
)

from backend.response_engine.shadow_execution import (
    apply_shadow_decision
)

from backend.live_events import manager

from backend.simulator.live_attack_simulator import (
    simulate_attack_stream
)

from backend.api.live_dashboard import (
    router as live_dashboard_router
)

from backend.api.killchain_routes import (
    router as killchain_router
)

from backend.api.attack_chain_routes import (
    router as attack_chain_router
)
# =====================================================
# DATABASE
# =====================================================

Base.metadata.create_all(bind=engine)


# =====================================================
# FASTAPI APP
# =====================================================

app = FastAPI(
    title="Enterprise Ransomware Early Interception Platform",
    version="1.0.0"
)


# =====================================================
# CORS
# =====================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =====================================================
# ROUTERS
# =====================================================

app.include_router(dashboard_router)
app.include_router(endpoint_router)
app.include_router(correlation_router)
app.include_router(deception_router)
app.include_router(threat_intel_router)
app.include_router(shadow_router)
app.include_router(live_dashboard_router)
app.include_router(killchain_router)
app.include_router(attack_chain_router)

# =====================================================
# EVENT SCHEMA
# =====================================================

class EvidenceEventCreate(BaseModel):

    # =====================================
    # ENDPOINT / IDENTITY
    # =====================================

    host: str

    user: str | None = None

    source_ip: str | None = None

    destination_ip: str | None = None

    source_mac: str | None = None

    destination_mac: str | None = None

    device_name: str | None = None

    geo_country: str | None = None

    geo_city: str | None = None

    # =====================================
    # EVENT
    # =====================================

    event_type: str

    event_source: str | None = None

    event_origin_type: str | None = None

    # =====================================
    # PROCESS
    # =====================================

    process_name: str | None = None

    parent_process: str | None = None

    command_line: str | None = None

    process_hash: str | None = None

    signer: str | None = None

    # =====================================
    # FILE ACTIVITY
    # =====================================

    file_path: str | None = None

    file_hash: str | None = None

    file_entropy: float | None = None

    extension_change: bool = False

    mass_file_access: bool = False

    # =====================================
    # PERSISTENCE
    # =====================================

    registry_key: str | None = None

    scheduled_task: str | None = None

    service_name: str | None = None

    # =====================================
    # ATTACK INTELLIGENCE
    # =====================================

    mitre_stage: str | None = None

    mitre_technique: str | None = None

    actor_match: str | None = None

    actor_confidence: int = 0

    attack_chain_id: str | None = None

    # =====================================
    # RISK / CORRELATION
    # =====================================

    risk_score: int = 0

    provenance_score: int = 0

    confidence_score: int = 0

    severity: str = "low"

    suspicious: bool = False

    trusted_activity: bool = False

    lateral_movement: bool = False

    encryption_indicator: bool = False

    c2_indicator: bool = False

    shadow_routed: bool = False

    # =====================================
    # DETECTION
    # =====================================

    detection_reason: str | None = None

    signature_difference: str | None = None

    recommended_action: str | None = None

    response_status: str = "monitoring"

    # =====================================
    # EVIDENCE
    # =====================================

    evidence_hash: str | None = None

    correlation_id: str | None = None


# =====================================================
# DATABASE SESSION
# =====================================================

def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# =====================================================
# HASH GENERATION
# =====================================================

def generate_evidence_hash(data: dict) -> str:

    encoded = json.dumps(
        data,
        sort_keys=True,
        default=str
    ).encode()

    return hashlib.sha256(encoded).hexdigest()


# =====================================================
# ROOT
# =====================================================

@app.get("/")

def root():

    return {
        "message":
        "Enterprise Ransomware Early Interception Platform Running"
    }


# =====================================================
# LIVE WEBSOCKET
# =====================================================

@app.websocket("/ws/live")

async def websocket_endpoint(websocket: WebSocket):

    await manager.connect(websocket)

    try:

        while True:

            await websocket.receive_text()

    except Exception:

        manager.disconnect(websocket)


# =====================================================
# CREATE EVENT
# =====================================================

@app.post("/events")

async def create_event(

    event: EvidenceEventCreate,

    db: Session = Depends(get_db)
):

    # ----------------------------------------
    # Analyze Event
    # ----------------------------------------

    event_data = analyze_event(
        event.model_dump()
    )

    event_data = apply_threat_intel_to_event(
        db,
        event_data
    )

    event_data = apply_shadow_decision(
        event_data
    )

    event_data = enrich_evidence(
        event_data
    )

    # ----------------------------------------
    # Activity Passport
    # ----------------------------------------

    passport_result = evaluate_activity_passport(
        db,
        event_data
    )

    event_data["risk_score"] = min(
        100,
        (event_data.get("risk_score") or 0)
        + passport_result["passport_risk"]
    )

    if passport_result["reasons"]:

        existing_reason = (
            event_data.get("detection_reason") or ""
        )

        event_data["detection_reason"] = (

            existing_reason
            + " | "
            + " | ".join(passport_result["reasons"])

        ).strip(" | ")

    # ----------------------------------------
    # Baseline Difference Engine
    # ----------------------------------------

    rarity_score, rarity_reason = baseline_rarity_score(

        db,

        event_data.get("host"),

        event_data.get("user"),

        "process_name",

        event_data.get("process_name")
    )

    if rarity_score:

        event_data["risk_score"] = min(

            100,

            (event_data.get("risk_score") or 0)
            + rarity_score
        )

        existing_reason = (
            event_data.get("detection_reason") or ""
        )

        event_data["detection_reason"] = (

            existing_reason
            + " | "
            + rarity_reason

        ).strip(" | ")

        existing_diff = (
            event_data.get("signature_difference") or ""
        )

        event_data["signature_difference"] = (

            existing_diff
            + " | Activity differs from learned endpoint baseline."

        ).strip(" | ")

    # ----------------------------------------
    # Store Event
    # ----------------------------------------

    db_event = EvidenceEvent(**event_data)

    db.add(db_event)

    db.commit()

    db.refresh(db_event)

    # ----------------------------------------
    # Update Activity Passport
    # ----------------------------------------

    update_activity_passport(

        db,

        event_data.get("host"),

        event_data.get("user"),

        "process_name",

        event_data.get("process_name")
    )

    db.commit()

    # ----------------------------------------
    # Update Baseline
    # ----------------------------------------

    update_baseline_from_event(
        db,
        event_data
    )

    db.commit()

        # ----------------------------------------
    # LIVE EVENT BROADCAST
    # ----------------------------------------

    # ========================================
    # NORMALIZE MITRE STAGE
    # ========================================

    normalized_stage = (
        event_data.get("mitre_stage")
        or "SAFE"
    ).strip()

    # ========================================
    # LIVE EVENT BROADCAST
    # ========================================

    await manager.broadcast({

        "id": db_event.id,

        "timestamp": str(db_event.timestamp),

        "host": event_data.get("host"),

        "user": event_data.get("user"),

        "source_ip": event_data.get("source_ip"),

        "destination_ip": event_data.get("destination_ip"),

        "event_type": event_data.get("event_type"),

        "process_name": event_data.get("process_name"),

        "parent_process": event_data.get("parent_process"),

        "command_line": event_data.get("command_line"),

        "risk_score": event_data.get("risk_score"),

        "severity": event_data.get("severity"),

        "mitre_stage": normalized_stage,

        "mitre_technique": event_data.get("mitre_technique"),

        "detection_reason": event_data.get("detection_reason"),

        "signature_difference": event_data.get("signature_difference"),

        "recommended_action": event_data.get("recommended_action"),

        "lateral_movement": event_data.get("lateral_movement", False),

        "encryption_indicator": event_data.get("encryption_indicator", False),

        "c2_indicator": event_data.get("c2_indicator", False),

        "actor_match": event_data.get("actor_match")

    })


    # ----------------------------------------
    # RESPONSE
    # ----------------------------------------

    return {

        "status": "stored",

        "event_id": db_event.id,

        "evidence_hash": db_event.evidence_hash
    }


# =====================================================
# GET EVENTS
# =====================================================

@app.get("/events")

def get_events(

    db: Session = Depends(get_db)
):

    events = db.query(
        EvidenceEvent
    ).order_by(
        EvidenceEvent.timestamp.desc()
    ).all()

    return events

@app.on_event("startup")

async def startup_event():

    asyncio.create_task(
        simulate_attack_stream()
    )