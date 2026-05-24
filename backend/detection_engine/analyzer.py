from backend.detection_engine.rules import (
    SUSPICIOUS_PROCESSES,
    HIGH_RISK_COMMAND_KEYWORDS,
    OFFICE_PROCESSES,
    RANSOMWARE_FILE_INDICATORS
)

from backend.detection_engine.response_recommender import (
    recommend_action
)

from backend.detection_engine.stage_detector import (
    detect_ransomware_stages
)

from backend.provenance_engine.difference_engine import (
    analyze_provenance
)

from backend.response_engine.deception_fabric import (
    evaluate_deception_access
)

from backend.detection_engine.encryption_behavior import (
    analyze_encryption_behavior
)

from backend.threat_intel.actor_fingerprints import (
    fingerprint_actor
)


def unique_join(items, separator=" | "):

    clean_items = []

    for item in items:

        if item and item not in clean_items:

            clean_items.append(item)

    return separator.join(clean_items)


def analyze_event(event_data: dict) -> dict:

    process = (
        event_data.get("process_name") or ""
    ).lower()

    parent = (
        event_data.get("parent_process") or ""
    ).lower()

    command = (
        event_data.get("command_line") or ""
    ).lower()

    file_path = (
        event_data.get("file_path") or ""
    ).lower()

    event_type = (
        event_data.get("event_type") or ""
    ).lower()

    destination_ip = event_data.get(
        "destination_ip"
    )

    # =====================================================
    # INITIAL VARIABLES
    # =====================================================

    risk_score = (
        event_data.get("risk_score", 0) or 0
    )

    reasons = []

    signature_differences = []

    matched_stages = []

    matched_techniques = []

    # =====================================================
    # PROVENANCE ANALYSIS
    # =====================================================

    provenance = analyze_provenance(
        event_data
    )

    risk_score += provenance[
        "provenance_score"
    ]

    reasons.extend(
        provenance["reasons"]
    )

    # =====================================================
    # DECEPTION ANALYSIS
    # =====================================================

    deception_result = evaluate_deception_access(
        file_path
    )

    if deception_result:

        risk_score += deception_result[
            "risk_boost"
        ]

        matched_stages.append(
            "Deception Trigger / Suspicious Access"
        )

        matched_techniques.append(
            "TA0009/TA0040"
        )

        reasons.append(
            deception_result["reason"]
        )

        signature_differences.append(
            "A legitimate user should not normally access monitored deception assets."
        )

    # =====================================================
    # ENCRYPTION ANALYSIS
    # =====================================================

    encryption_result = analyze_encryption_behavior(
        event_data
    )

    if encryption_result["risk_boost"]:

        risk_score += encryption_result[
            "risk_boost"
        ]

        if encryption_result["stage"]:

            matched_stages.append(
                encryption_result["stage"]
            )

        if encryption_result["technique"]:

            matched_techniques.append(
                encryption_result["technique"]
            )

        reasons.extend(
            encryption_result["reasons"]
        )

        signature_differences.extend(
            encryption_result[
                "signature_differences"
            ]
        )

    # =====================================================
    # EXISTING MITRE DATA
    # =====================================================

    mitre_stage = event_data.get(
        "mitre_stage"
    )

    mitre_technique = event_data.get(
        "mitre_technique"
    )

    if mitre_stage:

        matched_stages.append(
            mitre_stage
        )

    if mitre_technique:

        matched_techniques.append(
            mitre_technique
        )

    # =====================================================
    # 1. SUSPICIOUS PROCESS DETECTION
    # =====================================================

    if process in SUSPICIOUS_PROCESSES:

        rule = SUSPICIOUS_PROCESSES[
            process
        ]

        risk_score += rule["risk"]

        matched_stages.append(
            rule["stage"]
        )

        matched_techniques.append(
            rule["technique"]
        )

        reasons.append(
            rule["reason"]
        )

        signature_differences.append(
            f"{process} is a legitimate Windows utility, but ransomware operators commonly abuse it for {rule['stage']}."
        )

    # =====================================================
    # 2. HIGH-RISK COMMAND DETECTION
    # =====================================================

    for keyword, score in HIGH_RISK_COMMAND_KEYWORDS.items():

        if keyword in command:

            risk_score += score

            reasons.append(
                f"High-risk command keyword detected: {keyword}"
            )

            signature_differences.append(
                f"Command line contains ransomware-relevant marker: {keyword}"
            )

    # =====================================================
    # 3. OFFICE -> SCRIPT EXECUTION
    # =====================================================

    if (
        parent in OFFICE_PROCESSES
        and process in [
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe"
        ]
    ):

        risk_score += 45

        matched_stages.extend([
            "Initial Access",
            "Execution"
        ])

        matched_techniques.extend([
            "T1204",
            "T1059"
        ])

        reasons.append(
            "Office application spawned a command/script interpreter, commonly seen in phishing-based ransomware execution."
        )

        signature_differences.append(
            "Normal Office document activity should not spawn PowerShell, cmd, WScript, CScript, or MSHTA."
        )

    # =====================================================
    # 4. SHADOW COPY DELETION
    # =====================================================

    if (
        "vssadmin" in command
        or "delete shadows" in command
        or "wbadmin" in command
        or "bcdedit" in command
        or process == "vssadmin.exe"
    ):

        risk_score += 45

        matched_stages.append(
            "Recovery Inhibition"
        )

        matched_techniques.append(
            "T1490"
        )

        reasons.append(
            "Possible backup/shadow-copy recovery inhibition behavior detected."
        )

        signature_differences.append(
            "Legitimate users rarely delete shadow copies, modify boot recovery, or remove backups during normal work."
        )

    # =====================================================
    # 5. LATERAL MOVEMENT
    # =====================================================

    if (
        "\\\\" in command
        or "net use" in command
        or "wmic" in command
        or "psexec" in command
        or "winrm" in command
        or "rdp" in command
    ):

        risk_score += 35

        matched_stages.append(
            "Lateral Movement"
        )

        matched_techniques.append(
            "T1021/T1047"
        )

        reasons.append(
            "Possible remote service usage, admin-share access, or lateral movement behavior detected."
        )

        signature_differences.append(
            "This activity may indicate movement from one enterprise endpoint toward another host or shared resource."
        )

    # =====================================================
    # 6. PERSISTENCE
    # =====================================================

    if (
        "schtasks" in command
        or "startup" in command
        or "runonce" in command
        or "run key" in command
        or process == "schtasks.exe"
    ):

        risk_score += 35

        matched_stages.append(
            "Persistence"
        )

        matched_techniques.append(
            "T1053/T1060"
        )

        reasons.append(
            "Possible persistence behavior detected through scheduled task/startup/Run-key style activity."
        )

        signature_differences.append(
            "Normal user workflows rarely create hidden persistence mechanisms."
        )

    # =====================================================
    # 7. CREDENTIAL ACCESS
    # =====================================================

    if (
        "lsass" in command
        or "mimikatz" in command
        or "credential" in command
        or "dump" in command
    ):

        risk_score += 50

        matched_stages.append(
            "Credential Access"
        )

        matched_techniques.append(
            "T1003"
        )

        reasons.append(
            "Possible credential access or credential dumping behavior detected."
        )

        signature_differences.append(
            "Credential access behavior is highly abnormal for standard user activity."
        )

    # =====================================================
    # 8. DISCOVERY
    # =====================================================

    if (
        "whoami" in command
        or "net user" in command
        or "net group" in command
        or "nltest" in command
        or "systeminfo" in command
        or "ipconfig /all" in command
    ):

        risk_score += 25

        matched_stages.append(
            "Discovery"
        )

        matched_techniques.append(
            "T1087/T1082"
        )

        reasons.append(
            "Possible account, domain, host, or environment discovery behavior detected."
        )

        signature_differences.append(
            "Attackers commonly perform discovery before privilege escalation or lateral movement."
        )

    # =====================================================
    # 9. DEFENSE EVASION
    # =====================================================

    if (
        "disable" in command
        or "defender" in command
        or "exclusion" in command
        or "wevtutil cl" in command
        or "clear-eventlog" in command
        or "tamper" in command
        or "stop-service" in command
    ):

        risk_score += 45

        matched_stages.append(
            "Defense Evasion"
        )

        matched_techniques.append(
            "T1562"
        )

        reasons.append(
            "Possible security-tool tampering, log clearing, or defense evasion behavior detected."
        )

        signature_differences.append(
            "Security control disabling or event log clearing is abnormal and strongly suspicious."
        )

    # =====================================================
    # 10. COMMAND & CONTROL
    # =====================================================

    if destination_ip:

        risk_score += 10

        matched_stages.append(
            "Command and Control"
        )

        matched_techniques.append(
            "T1071"
        )

        reasons.append(
            "Outbound destination IP observed; requires reputation and threat-intel validation."
        )

        signature_differences.append(
            "External communication becomes suspicious when combined with execution, persistence, or file activity."
        )

    # =====================================================
    # 11. FILE INDICATORS
    # =====================================================

    for indicator in RANSOMWARE_FILE_INDICATORS:

        if indicator in file_path:

            risk_score += 35

            matched_stages.append(
                "Impact / Pre-Encryption"
            )

            matched_techniques.append(
                "T1486"
            )

            reasons.append(
                f"Ransomware-like file indicator observed: {indicator}"
            )

            signature_differences.append(
                f"File path/name contains ransomware-style marker: {indicator}"
            )

    # =====================================================
    # 12. WINDOWS EVENT LOGS
    # =====================================================

    if "windows_event_" in event_type:

        reasons.append(
            "Real Windows Event Log telemetry collected from endpoint."
        )

        signature_differences.append(
            "This evidence is generated from real endpoint logging, not manual/dummy data."
        )

    # =====================================================
    # 13. STAGE DETECTION
    # =====================================================

    stage_matches = detect_ransomware_stages(
        event_data
    )

    if stage_matches:

        risk_score += len(stage_matches) * 10

        for match in stage_matches:

            matched_stages.append(
                match["stage"]
            )

            matched_techniques.append(
                match["technique"]
            )

            reasons.append(
                match["reason"]
            )

            signature_differences.append(
                f"Stage-wise ransomware TTP matched using keyword: {match['matched_keyword']}"
            )

    # =====================================================
    # 14. MULTI-STAGE CORRELATION
    # =====================================================

    unique_stages = list(
        dict.fromkeys(matched_stages)
    )

    if len(unique_stages) >= 2:

        risk_score += 15

        reasons.append(
            "Multiple ransomware kill-chain stages matched in the same event context."
        )

        signature_differences.append(
            "Multi-stage correlation increases confidence beyond a single isolated alert."
        )

    if len(unique_stages) >= 3:

        risk_score += 20

        reasons.append(
            "Three or more ransomware stages detected, indicating stronger attack progression."
        )

        signature_differences.append(
            "This behavior resembles ransomware intrusion progression rather than normal activity."
        )

    # =====================================================
    # FALSE POSITIVE REDUCTION
    # =====================================================

    if (
        provenance["trusted_context"]
        and not provenance["external_origin"]
        and risk_score < 70
    ):

        risk_score = max(
            5,
            risk_score - 30
        )

        reasons.append(
            "Risk reduced because behavior matches trusted local activity context."
        )

        signature_differences.append(
            "Behavior aligns with trusted user/device baseline and lacks external-origin indicators."
        )

    # =====================================================
    # SEVERITY
    # =====================================================

    risk_score = min(risk_score, 100)

    if risk_score >= 85:

        severity = "critical"

    elif risk_score >= 70:

        severity = "high"

    elif risk_score >= 45:

        severity = "medium"

    else:

        severity = "low"

    # =====================================================
    # FINAL STAGE / TECHNIQUE
    # =====================================================

    final_stage = (
        " → ".join(
            dict.fromkeys(matched_stages)
        )
        if matched_stages
        else "Monitoring"
    )

    final_technique = (
        " / ".join(
            dict.fromkeys(matched_techniques)
        )
        if matched_techniques
        else None
    )

    # =====================================================
    # THREAT ACTOR MATCHING
    # =====================================================

    actor_result = fingerprint_actor(
        event_data
    )

    if actor_result["matched"]:

        top_match = actor_result[
            "matches"
        ][0]

        risk_score = min(
            100,
            risk_score + int(
                top_match["confidence"] / 4
            )
        )

        reasons.append(
            f"Threat actor behavioral fingerprint matched: {top_match['actor']} with confidence {top_match['confidence']}%."
        )

        signature_differences.append(
            f"Matched ransomware actor behavior keywords: {', '.join(top_match['matched_keywords'])}."
        )

        matched_stages.append(
            "Threat Actor Fingerprinting"
        )

        matched_techniques.append(
            "Actor Behavioral Match"
        )

    # =====================================================
    # FINAL EVENT UPDATE
    # =====================================================

    event_data["risk_score"] = risk_score

    event_data["severity"] = severity

    event_data["mitre_stage"] = final_stage

    event_data["mitre_technique"] = final_technique

    event_data["detection_reason"] = unique_join(
        reasons
    )

    event_data["signature_difference"] = (
        unique_join(signature_differences)
        or
        "No strong signature difference identified yet."
    )

    event_data["recommended_action"] = (
        recommend_action(
            risk_score,
            final_stage
        )
    )

    return event_data