from pathlib import Path
from datetime import datetime


SHADOW_ROOT = Path("shadow_sandbox")


def create_shadow_environment():
    SHADOW_ROOT.mkdir(exist_ok=True)

    folders = [
        "shadow_documents",
        "shadow_shared_drive",
        "shadow_finance",
        "shadow_backups"
    ]

    for folder in folders:
        (SHADOW_ROOT / folder).mkdir(parents=True, exist_ok=True)

    marker = SHADOW_ROOT / "README_SHADOW_ENVIRONMENT.txt"

    if not marker.exists():
        marker.write_text(
            "Shadow sandbox environment for suspicious activity observation.\n"
            f"Created: {datetime.utcnow()}\n",
            encoding="utf-8"
        )

    return {
        "status": "shadow_environment_ready",
        "path": str(SHADOW_ROOT.resolve())
    }


def should_route_to_shadow(event_data: dict) -> dict:
    risk = event_data.get("risk_score") or 0
    stage = (event_data.get("mitre_stage") or "").lower()
    reason = (event_data.get("detection_reason") or "").lower()

    shadow_reasons = []

    if risk >= 75:
        shadow_reasons.append("High risk score requires shadow routing consideration.")

    if "lateral movement" in stage:
        shadow_reasons.append("Lateral movement stage detected.")

    if "pre-encryption" in stage or "impact" in stage:
        shadow_reasons.append("Pre-encryption/impact behavior detected.")

    if "deception" in stage:
        shadow_reasons.append("Deception asset activity detected.")

    if "delete shadows" in reason or "vssadmin" in reason:
        shadow_reasons.append("Recovery inhibition behavior detected.")

    if not shadow_reasons:
        return {
            "shadow_required": False,
            "reason": None,
            "shadow_path": None
        }

    create_shadow_environment()

    return {
        "shadow_required": True,
        "reason": " | ".join(shadow_reasons),
        "shadow_path": str(SHADOW_ROOT.resolve())
    }


def apply_shadow_decision(event_data: dict) -> dict:
    decision = should_route_to_shadow(event_data)

    if decision["shadow_required"]:
        existing_reason = event_data.get("detection_reason") or ""

        event_data["detection_reason"] = (
            existing_reason
            + " | Shadow routing recommended: "
            + decision["reason"]
        ).strip(" | ")

        existing_action = event_data.get("recommended_action") or ""

        event_data["recommended_action"] = (
            existing_action
            + " | Route suspicious activity to shadow sandbox / deception assets before production impact."
        ).strip(" | ")

        existing_diff = event_data.get("signature_difference") or ""

        event_data["signature_difference"] = (
            existing_diff
            + " | Shadow routing condition met based on ransomware-stage risk."
        ).strip(" | ")

    return event_data