from sqlalchemy import Column, Integer, String, DateTime
from datetime import datetime

from backend.database.db import Base


class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)

    agent_id = Column(String(255), unique=True, nullable=False)

    hostname = Column(String(255), nullable=False)
    username = Column(String(255), nullable=True)

    current_ip = Column(String(255), nullable=True)
    mac_address = Column(String(255), nullable=True)

    os_version = Column(String(255), nullable=True)

    last_seen = Column(DateTime, default=datetime.utcnow)

    status = Column(String(50), default="online")