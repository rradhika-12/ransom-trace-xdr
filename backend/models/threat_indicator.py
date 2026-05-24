
from sqlalchemy import Column, Integer, String, DateTime, Text
from datetime import datetime

from backend.database.db import Base


class ThreatIndicator(Base):

    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)

    indicator_type = Column(String(100), nullable=False)

    indicator_value = Column(String(500), nullable=False)

    source = Column(String(255), nullable=True)

    ransomware_family = Column(String(255), nullable=True)

    confidence = Column(Integer, default=50)

    description = Column(Text, nullable=True)

    # =====================================
    # ENTERPRISE INTELLIGENCE
    # =====================================

    actor_name = Column(String(255), nullable=True)

    mitre_technique = Column(String(100), nullable=True)

    mitre_stage = Column(String(100), nullable=True)

    indicator_category = Column(String(100), nullable=True)

    severity = Column(String(50), default="medium")

    recommendation = Column(Text, nullable=True)

    # =====================================
    # TIMESTAMPS
    # =====================================

    first_seen = Column(
        DateTime,
        default=datetime.utcnow
    )

    last_updated = Column(
        DateTime,
        default=datetime.utcnow
    )