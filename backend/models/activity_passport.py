from sqlalchemy import Column, Integer, String, DateTime
from datetime import datetime

from backend.database.db import Base


class ActivityPassport(Base):
    __tablename__ = "activity_passports"

    id = Column(Integer, primary_key=True, index=True)

    host = Column(String(255), nullable=False)
    user = Column(String(255), nullable=True)

    activity_type = Column(String(255), nullable=False)

    activity_value = Column(String(1000), nullable=True)

    activity_hour = Column(Integer, nullable=True)

    occurrence_count = Column(Integer, default=1)

    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)