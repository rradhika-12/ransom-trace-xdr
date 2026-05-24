import hashlib
import json
from datetime import datetime


def generate_event_hash(event_data: dict) -> str:
    clean_data = {
        key: str(value)
        for key, value in event_data.items()
        if value is not None
    }

    encoded = json.dumps(
        clean_data,
        sort_keys=True
    ).encode()

    return hashlib.sha256(encoded).hexdigest()


def build_evidence_summary(event_data: dict) -> str:
    return (
        f"Host={event_data.get('host')} | "
        f"User={event_data.get('user')} | "
        f"SourceIP={event_data.get('source_ip')} | "
        f"DestinationIP={event_data.get('destination_ip')} | "
        f"Process={event_data.get('process_name')} | "
        f"Parent={event_data.get('parent_process')} | "
        f"File={event_data.get('file_path')} | "
        f"Stage={event_data.get('mitre_stage')} | "
        f"Risk={event_data.get('risk_score')} | "
        f"Time={datetime.utcnow()}"
    )


def enrich_evidence(event_data: dict) -> dict:
    event_data["evidence_hash"] = generate_event_hash(event_data)

    summary = build_evidence_summary(event_data)

    existing_reason = event_data.get("detection_reason") or ""

    event_data["detection_reason"] = (
        existing_reason
        + " | Evidence summary: "
        + summary
    ).strip(" | ")

    return event_data