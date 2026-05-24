from sqlalchemy import Column, Integer, String, DateTime
from datetime import datetime

from backend.database.db import Base


class BehaviorBaseline(Base):
    __tablename__ = "behavior_baselines"

    id = Column(Integer, primary_key=True, index=True)

    host = Column(String(255), nullable=False)
    user = Column(String(255), nullable=True)

    baseline_type = Column(String(100), nullable=False)
    baseline_value = Column(String(500), nullable=False)

    seen_count = Column(Integer, default=1)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)