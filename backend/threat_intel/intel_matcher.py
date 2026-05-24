from sqlalchemy.orm import Session

from backend.models.threat_indicator import (
    ThreatIndicator
)


# =====================================================
# MATCH THREAT INTELLIGENCE
# =====================================================

def match_threat_intel(
    db: Session,
    event_data: dict
) -> list[dict]:

    matches = []

    candidates = []

    # =====================================
    # IPS
    # =====================================

    if event_data.get("destination_ip"):

        candidates.append((
            "ip",
            event_data.get("destination_ip")
        ))

    if event_data.get("source_ip"):

        candidates.append((
            "ip",
            event_data.get("source_ip")
        ))

    # =====================================
    # HASHES
    # =====================================

    if event_data.get("file_hash"):

        candidates.append((
            "hash",
            event_data.get("file_hash")
        ))

    # =====================================
    # FILE PATHS
    # =====================================

    if event_data.get("file_path"):

        file_path = (
            event_data
            .get("file_path")
            .lower()
        )

        candidates.append((
            "text",
            file_path
        ))

    # =====================================
    # SEARCH DATABASE
    # =====================================

    for indicator_type, value in candidates:

        if not value:
            continue

        query = db.query(
            ThreatIndicator
        ).filter(
            ThreatIndicator.indicator_value == value
        ).all()

        for indicator in query:

            matches.append({

                # =========================
                # BASIC INTEL
                # =========================

                "type":
                indicator.indicator_type,

                "value":
                indicator.indicator_value,

                "source":
                indicator.source,

                "ransomware_family":
                indicator.ransomware_family,

                "confidence":
                indicator.confidence,

                "description":
                indicator.description,

                # =========================
                # ENTERPRISE INTELLIGENCE
                # =========================

                "actor_name":
                indicator.actor_name,

                "mitre_technique":
                indicator.mitre_technique,

                "mitre_stage":
                indicator.mitre_stage,

                "indicator_category":
                indicator.indicator_category,

                "severity":
                indicator.severity,

                "recommendation":
                indicator.recommendation

            })

    return matches


# =====================================================
# APPLY THREAT INTEL
# =====================================================

def apply_threat_intel_to_event(
    db: Session,
    event_data: dict
) -> dict:

    matches = match_threat_intel(
        db,
        event_data
    )

    if not matches:

        return event_data

    # =====================================
    # CONFIDENCE
    # =====================================

    highest_confidence = max(

        match["confidence"]

        for match in matches

    )

    # =====================================
    # RISK SCORE
    # =====================================

    event_data["risk_score"] = min(

        100,

        (
            event_data.get("risk_score")
            or 0
        )

        + highest_confidence

    )

    # =====================================
    # CRITICAL SEVERITY
    # =====================================

    event_data["severity"] = "critical"

    event_data["suspicious"] = True

    # =====================================
    # RANSOMWARE FAMILIES
    # =====================================

    families = [

        match["ransomware_family"]

        for match in matches

        if match.get("ransomware_family")

    ]

    # =====================================
    # SOURCES
    # =====================================

    sources = [

        match["source"]

        for match in matches

        if match.get("source")

    ]

    # =====================================
    # DETECTION REASON
    # =====================================

    existing_reason = (
        event_data.get("detection_reason")
        or ""
    )

    event_data["detection_reason"] = (

        existing_reason

        + " | Threat intelligence match found from: "

        + ", ".join(set(sources))

    ).strip(" | ")

    # =====================================
    # SIGNATURE DIFFERENCE
    # =====================================

    existing_diff = (
        event_data.get("signature_difference")
        or ""
    )

    event_data["signature_difference"] = (

        existing_diff

        + " | Event matched known malicious indicator from threat intelligence database."

    ).strip(" | ")

    # =====================================
    # MITRE ENRICHMENT
    # =====================================

    if families:

        event_data["mitre_stage"] = (

            (
                event_data.get("mitre_stage")
                or ""
            )

            + " → Threat Actor Match"

        ).strip(" → ")

        event_data["mitre_technique"] = (

            (
                event_data.get("mitre_technique")
                or ""
            )

            + " / IOC Match"

        ).strip(" / ")

    # =====================================
    # RECOMMENDATIONS
    # =====================================

    recommendations = [

        match["recommendation"]

        for match in matches

        if match.get("recommendation")

    ]

    event_data["recommended_action"] = (

        " | ".join(recommendations)

        if recommendations

        else

        "Critical: isolate endpoint, preserve evidence, and investigate threat-intel match."

    )

    # =====================================
    # ACTOR MATCH
    # =====================================

    event_data["actor_match"] = (

        families[0]

        if families

        else None

    )

    # =====================================
    # CONFIDENCE SCORE
    # =====================================

    event_data["confidence_score"] = (
        highest_confidence
    )

    # =====================================
    # STORE MATCHES
    # =====================================

    event_data["intel_matches"] = matches

    return event_data