from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Text,
    Boolean,
    Float
)

from datetime import datetime

from backend.database.db import Base


class EvidenceEvent(Base):

    __tablename__ = "evidence_events"

    # =====================================
    # CORE
    # =====================================

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    timestamp = Column(
        DateTime,
        default=datetime.utcnow
    )

    # =====================================
    # ENDPOINT / IDENTITY
    # =====================================

    host = Column(
        String(255),
        nullable=False
    )

    user = Column(
        String(255),
        nullable=True
    )

    source_ip = Column(
        String(100),
        nullable=True
    )

    destination_ip = Column(
        String(100),
        nullable=True
    )

    source_mac = Column(
        String(100),
        nullable=True
    )

    destination_mac = Column(
        String(100),
        nullable=True
    )

    device_name = Column(
        String(255),
        nullable=True
    )

    geo_country = Column(
        String(255),
        nullable=True
    )

    geo_city = Column(
        String(255),
        nullable=True
    )

    # =====================================
    # EVENT
    # =====================================

    event_type = Column(
        String(255),
        nullable=False
    )

    event_source = Column(
        String(255),
        nullable=True
    )

    event_origin_type = Column(
        String(255),
        nullable=True
    )

    # =====================================
    # PROCESS
    # =====================================

    process_name = Column(
        String(255),
        nullable=True
    )

    parent_process = Column(
        String(255),
        nullable=True
    )

    command_line = Column(
        Text,
        nullable=True
    )

    process_hash = Column(
        String(255),
        nullable=True
    )

    signer = Column(
        String(255),
        nullable=True
    )

    # =====================================
    # FILE ACTIVITY
    # =====================================

    file_path = Column(
        Text,
        nullable=True
    )

    file_hash = Column(
        String(255),
        nullable=True
    )

    file_entropy = Column(
        Float,
        nullable=True
    )

    extension_change = Column(
        Boolean,
        default=False
    )

    mass_file_access = Column(
        Boolean,
        default=False
    )

    # =====================================
    # PERSISTENCE
    # =====================================

    registry_key = Column(
        Text,
        nullable=True
    )

    scheduled_task = Column(
        Text,
        nullable=True
    )

    service_name = Column(
        String(255),
        nullable=True
    )

    # =====================================
    # ATTACK INTEL
    # =====================================

    mitre_stage = Column(
        String(255),
        nullable=True
    )

    mitre_technique = Column(
        String(255),
        nullable=True
    )

    actor_match = Column(
        String(255),
        nullable=True
    )

    actor_confidence = Column(
        Integer,
        default=0
    )

    attack_chain_id = Column(
        String(255),
        nullable=True
    )

    # =====================================
    # RISK
    # =====================================

    risk_score = Column(
        Integer,
        default=0
    )

    provenance_score = Column(
        Integer,
        default=0
    )

    confidence_score = Column(
        Integer,
        default=0
    )

    severity = Column(
        String(50),
        default="low"
    )

    suspicious = Column(
        Boolean,
        default=False
    )

    trusted_activity = Column(
        Boolean,
        default=False
    )

    lateral_movement = Column(
        Boolean,
        default=False
    )

    encryption_indicator = Column(
        Boolean,
        default=False
    )

    c2_indicator = Column(
        Boolean,
        default=False
    )

    shadow_routed = Column(
        Boolean,
        default=False
    )

    # =====================================
    # DETECTION
    # =====================================

    detection_reason = Column(
        Text,
        nullable=True
    )

    recommended_action = Column(
        Text,
        nullable=True
    )

    signature_difference = Column(
        Text,
        nullable=True
    )

    response_status = Column(
        String(100),
        default="monitoring"
    )

    # =====================================
    # EVIDENCE
    # =====================================

    evidence_hash = Column(
        String(255),
        nullable=True
    )

    correlation_id = Column(
        String(255),
        nullable=True
    )
