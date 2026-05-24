import random
import asyncio
import uuid
import httpx


# =====================================================
# ENTERPRISE RANSOMWARE ATTACK CHAINS
# =====================================================

ATTACK_CHAINS = [

    # =========================================
    # INITIAL ACCESS
    # =========================================

    {
        "host": "HR-LAPTOP-22",
        "user": "employee01",
        "source_ip": "185.220.101.44",
        "destination_ip": "192.168.1.44",
        "event_type": "phishing_attachment",
        "process_name": "winword.exe",
        "parent_process": "outlook.exe",
        "command_line": "Opened malicious attachment",
        "risk_score": 45,
        "severity": "medium",
        "mitre_stage": "Initial Access",
        "mitre_technique": "T1566",
        "detection_reason":
        "Suspicious attachment execution from Outlook.",
        "signature_difference":
        "Rare Office child process behavior detected."
    },

    # =========================================
    # EXECUTION
    # =========================================

    {
        "host": "HR-LAPTOP-22",
        "user": "employee01",
        "source_ip": "185.220.101.44",
        "destination_ip": "192.168.1.44",
        "event_type": "powershell_execution",
        "process_name": "powershell.exe",
        "parent_process": "winword.exe",
        "command_line":
        "powershell -enc SQBFAFgA",
        "risk_score": 78,
        "severity": "high",
        "mitre_stage": "Execution",
        "mitre_technique": "T1059",
        "detection_reason":
        "Encoded PowerShell command executed.",
        "signature_difference":
        "User rarely executes encoded PowerShell."
    },

    # =========================================
    # CREDENTIAL ACCESS
    # =========================================

    {
        "host": "DB-SERVER",
        "user": "sqladmin",
        "source_ip": "192.168.1.44",
        "destination_ip": "192.168.1.9",
        "event_type": "credential_access",
        "process_name": "mimikatz.exe",
        "parent_process": "powershell.exe",
        "command_line":
        "sekurlsa::logonpasswords",
        "risk_score": 92,
        "severity": "critical",
        "mitre_stage": "Credential Access",
        "mitre_technique": "T1003",
        "detection_reason":
        "Credential dumping activity detected.",
        "signature_difference":
        "LSASS credential access is highly abnormal."
    },

    # =========================================
    # DISCOVERY
    # =========================================

    {
        "host": "FINANCE-SERVER",
        "user": "administrator",
        "source_ip": "192.168.1.44",
        "destination_ip": "192.168.1.15",
        "event_type": "network_discovery",
        "process_name": "net.exe",
        "parent_process": "cmd.exe",
        "command_line":
        "net view /domain",
        "risk_score": 70,
        "severity": "high",
        "mitre_stage": "Discovery",
        "mitre_technique": "T1018",
        "detection_reason":
        "Enterprise network discovery detected.",
        "signature_difference":
        "User rarely performs enterprise enumeration."
    },

    # =========================================
    # LATERAL MOVEMENT
    # =========================================

    {
        "host": "FINANCE-SERVER",
        "user": "administrator",
        "source_ip": "192.168.1.44",
        "destination_ip": "192.168.1.15",
        "event_type": "lateral_movement",
        "process_name": "wmic.exe",
        "parent_process": "powershell.exe",
        "command_line":
        "wmic process call create payload.exe",
        "risk_score": 95,
        "severity": "critical",
        "mitre_stage": "Lateral Movement",
        "mitre_technique": "T1021",
        "detection_reason":
        "Remote execution over WMI detected.",
        "signature_difference":
        "Cross-host WMI execution is abnormal.",
        "lateral_movement": True
    },

    # =========================================
    # SHADOW COPY DELETION
    # =========================================

    {
        "host": "BACKUP-SERVER",
        "user": "administrator",
        "source_ip": "192.168.1.44",
        "destination_ip": "192.168.1.55",
        "event_type": "shadow_copy_deletion",
        "process_name": "vssadmin.exe",
        "parent_process": "cmd.exe",
        "command_line":
        "vssadmin delete shadows /all /quiet",
        "risk_score": 96,
        "severity": "critical",
        "mitre_stage": "Defense Evasion",
        "mitre_technique": "T1490",
        "detection_reason":
        "Shadow copy deletion detected.",
        "signature_difference":
        "Backup destruction behavior identified."
    },

    # =========================================
    # ENCRYPTION
    # =========================================

    {
        "host": "DEV-STATION",
        "user": "developer",
        "source_ip": "192.168.1.44",
        "destination_ip": "192.168.1.77",
        "event_type": "encryption_behavior",
        "process_name": "locker.exe",
        "parent_process": "powershell.exe",
        "command_line":
        "Rapid file encryption activity",
        "risk_score": 99,
        "severity": "critical",
        "mitre_stage": "Impact",
        "mitre_technique": "T1486",
        "detection_reason":
        "Mass encryption behavior detected.",
        "signature_difference":
        "Rapid entropy/file-write spike detected.",
        "encryption_indicator": True
    }

]


# =====================================================
# SIMULATE ATTACK STREAM
# =====================================================

async def simulate_attack_stream():

    attack_chain_id = str(uuid.uuid4())

    while True:

        for event in ATTACK_CHAINS:

            try:

                event["attack_chain_id"] = (
                    attack_chain_id
                )

                async with httpx.AsyncClient() as client:

                    await client.post(

                        "http://127.0.0.1:8000/events",

                        json=event

                    )

                    print(

                        f"[ATTACK] "
                        f"{event['mitre_stage']} "
                        f"-> "
                        f"{event['host']}"

                    )

            except Exception as e:

                print(
                    f"Simulation Error: {e}"
                )

            await asyncio.sleep(6)

        attack_chain_id = str(uuid.uuid4())

        await asyncio.sleep(10)
