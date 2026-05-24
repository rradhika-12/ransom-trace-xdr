from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.db import SessionLocal
from backend.models.endpoint import Endpoint

router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class EndpointHeartbeat(BaseModel):
    agent_id: str
    hostname: str
    username: str | None = None

    current_ip: str | None = None
    mac_address: str | None = None

    os_version: str | None = None


@router.post("/endpoint/heartbeat")
def endpoint_heartbeat(
    heartbeat: EndpointHeartbeat,
    db: Session = Depends(get_db)
):

    endpoint = db.query(Endpoint).filter(
        Endpoint.agent_id == heartbeat.agent_id
    ).first()

    if endpoint:

        endpoint.hostname = heartbeat.hostname
        endpoint.username = heartbeat.username
        endpoint.current_ip = heartbeat.current_ip
        endpoint.mac_address = heartbeat.mac_address
        endpoint.os_version = heartbeat.os_version

        endpoint.last_seen = datetime.utcnow()
        endpoint.status = "online"

    else:

        endpoint = Endpoint(
            agent_id=heartbeat.agent_id,
            hostname=heartbeat.hostname,
            username=heartbeat.username,
            current_ip=heartbeat.current_ip,
            mac_address=heartbeat.mac_address,
            os_version=heartbeat.os_version,
            status="online"
        )

        db.add(endpoint)

    db.commit()

    return {
        "status": "heartbeat_received",
        "agent_id": heartbeat.agent_id
    }


@router.get("/endpoints")
def get_endpoints(db: Session = Depends(get_db)):
    return db.query(Endpoint).all()