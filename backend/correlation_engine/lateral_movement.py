from datetime import datetime, timedelta
from sqlalchemy.orm import Session

from backend.models.event import EvidenceEvent


LATERAL_PORTS = {
    "445": "SMB file share / admin share movement",
    "3389": "RDP remote desktop movement",
    "5985": "WinRM remote management",
    "5986": "WinRM secure remote management",
    "135": "RPC remote service activity"
}


def is_internal_ip(ip: str | None) -> bool:
    if not ip:
        return False

    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("172.")
    )


def detect_lateral_movement(db: Session, minutes: int = 15):
    since_time = datetime.utcnow() - timedelta(minutes=minutes)

    events = db.query(EvidenceEvent).filter(
        EvidenceEvent.timestamp >= since_time,
        EvidenceEvent.event_type == "network_connection_observed"
    ).all()

    source_to_targets = {}

    for event in events:
        source = event.source_ip
        destination = event.destination_ip

        if not source or not destination:
            continue

        if not is_internal_ip(destination):
            continue

        if source not in source_to_targets:
            source_to_targets[source] = set()

        source_to_targets[source].add(destination)

    findings = []

    for source, targets in source_to_targets.items():
        target_count = len(targets)

        if target_count >= 3:
            findings.append({
                "source_ip": source,
                "target_count": target_count,
                "targets": list(targets),
                "risk": "high",
                "reason": "One endpoint contacted multiple internal systems in a short time window, indicating possible lateral movement or propagation."
            })

    return findings