import os
import socket
import getpass
from pathlib import Path


WATCH_PATHS = [
    str(Path.home() / "Documents"),
    str(Path.cwd() / "deception_assets")
]

RANSOM_NOTE_KEYWORDS = [
    "readme",
    "recover",
    "decrypt",
    "ransom",
    "restore"
]

RANSOMWARE_EXTENSIONS = [
    ".locked",
    ".encrypted",
    ".akira",
    ".lockbit",
    ".blackcat",
    ".conti"
]


def collect_file_activity_events(max_files_per_path=50):
    hostname = socket.gethostname()
    username = getpass.getuser()

    events = []

    for watch_path in WATCH_PATHS:
        if not os.path.exists(watch_path):
            continue

        scanned = 0

        for root, _, files in os.walk(watch_path):
            for file_name in files:
                if scanned >= max_files_per_path:
                    break

                scanned += 1

                full_path = os.path.join(root, file_name)
                lower_name = file_name.lower()

                risk_score = 5
                severity = "low"
                reasons = []

                if any(keyword in lower_name for keyword in RANSOM_NOTE_KEYWORDS):
                    risk_score += 50
                    severity = "high"
                    reasons.append("Possible ransom note style filename detected.")

                if any(lower_name.endswith(ext) for ext in RANSOMWARE_EXTENSIONS):
                    risk_score += 60
                    severity = "critical"
                    reasons.append("Possible ransomware-encrypted file extension detected.")

                if "deception_assets" in full_path.lower():
                    risk_score += 50
                    severity = "high"
                    reasons.append("Access/discovery of deception asset path detected.")

                if risk_score > 10:
                    event = {
                        "host": hostname,
                        "user": username,
                        "source_ip": None,
                        "destination_ip": None,
                        "event_type": "file_activity_observed",
                        "process_name": None,
                        "parent_process": None,
                        "command_line": None,
                        "file_path": full_path,
                        "file_hash": None,
                        "mitre_stage": "Pre-Encryption / Impact",
                        "mitre_technique": "T1486",
                        "risk_score": risk_score,
                        "severity": severity,
                        "detection_reason": " | ".join(reasons)
                    }

                    events.append(event)

            if scanned >= max_files_per_path:
                break

    return events