# =====================================================
# ENTERPRISE RANSOMWARE CHAIN BUILDER
# =====================================================

CHAIN_ORDER = [

    "SAFE",

    "Initial Access",

    "Execution",

    "Credential Access",

    "Discovery",

    "Lateral Movement",

    "Defense Evasion",

    "Impact"

]


# =====================================================
# BUILD ATTACK CHAIN
# =====================================================

def build_attack_chain(events: list):

    grouped = {}

    for stage in CHAIN_ORDER:

        grouped[stage] = []

    # =====================================
    # CORRELATE EVENTS
    # =====================================

    for event in events:

        stage = (
            event.get("mitre_stage")
            or "SAFE"
        ).strip()

        # =================================
        # NORMALIZE STAGES
        # =================================

        mapping = {

            "Initial Access / Execution":
            "Execution",

            "Impact / Pre-Encryption":
            "Impact",

            "Recovery Inhibition":
            "Defense Evasion"

        }

        if stage in mapping:

            stage = mapping[stage]

        # =================================
        # SAFE EVENTS
        # =================================

        if (

            not event.get("suspicious")

            and not event.get("lateral_movement")

            and not event.get("encryption_indicator")

            and event.get("risk_score", 0) < 40

        ):

            grouped["SAFE"].append(event)

            continue

        # =================================
        # STAGE EVENTS
        # =================================

        if stage in grouped:

            grouped[stage].append(event)

        else:

            grouped["SAFE"].append(event)

    # =====================================
    # BUILD METADATA
    # =====================================

    result = []

    total_events = len(events)

    for stage in CHAIN_ORDER:

        stage_events = grouped[stage]

        count = len(stage_events)

        percent = (

            round((count / total_events) * 100)

            if total_events > 0

            else 0

        )

        result.append({

            "stage":
            stage,

            "event_count":
            count,

            "percent":
            percent,

            "events":
            stage_events

        })

    return result
