# =====================================================
# RANSOMWARE ATTACK MATURITY ENGINE
# =====================================================

STAGE_WEIGHTS = {

    "SAFE": 0,

    "Initial Access": 10,

    "Execution": 25,

    "Credential Access": 45,

    "Discovery": 55,

    "Lateral Movement": 75,

    "Defense Evasion": 85,

    "Impact": 100

}


# =====================================================
# CALCULATE ATTACK MATURITY
# =====================================================

def calculate_attack_maturity(events: list):

    highest_stage = "SAFE"

    highest_score = 0

    stage_counts = {}

    for event in events:

        stage = (
            event.get("mitre_stage")
            or "SAFE"
        )

        stage_counts[stage] = (

            stage_counts.get(stage, 0)

            + 1

        )

        weight = STAGE_WEIGHTS.get(stage, 0)

        if weight > highest_score:

            highest_score = weight

            highest_stage = stage

    # =====================================
    # THREAT LEVEL
    # =====================================

    if highest_score >= 85:

        threat_level = "CRITICAL"

    elif highest_score >= 65:

        threat_level = "HIGH"

    elif highest_score >= 35:

        threat_level = "MEDIUM"

    else:

        threat_level = "LOW"

    return {

        "highest_stage":
        highest_stage,

        "maturity_score":
        highest_score,

        "threat_level":
        threat_level,

        "stage_counts":
        stage_counts

    }
