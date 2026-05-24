RANSOMWARE_STAGE_RULES = [
    {
        "stage": "Initial Access",
        "technique": "T1204",
        "keywords": ["downloads", "invoice", ".docm", ".xlsm", ".js", ".hta"],
        "reason": "Possible phishing/download-based initial access indicator."
    },
    {
        "stage": "Execution",
        "technique": "T1059",
        "keywords": ["powershell", "cmd.exe", "wscript", "cscript", "mshta", "-enc", "encodedcommand"],
        "reason": "Suspicious command/script execution indicator."
    },
    {
        "stage": "Persistence",
        "technique": "T1053/T1060",
        "keywords": ["schtasks", "startup", "runonce", "run key", "scheduled task"],
        "reason": "Possible persistence mechanism detected."
    },
    {
        "stage": "Privilege Escalation",
        "technique": "T1548",
        "keywords": ["uac", "admin", "whoami /priv", "token", "privilege"],
        "reason": "Possible privilege escalation activity."
    },
    {
        "stage": "Credential Access",
        "technique": "T1003",
        "keywords": ["lsass", "mimikatz", "credential", "dump"],
        "reason": "Possible credential access or dumping behavior."
    },
    {
        "stage": "Discovery",
        "technique": "T1087/T1083",
        "keywords": ["whoami", "net user", "net group", "nltest", "dir ", "tree"],
        "reason": "Possible account, file, or domain discovery behavior."
    },
    {
        "stage": "Lateral Movement",
        "technique": "T1021/T1047",
        "keywords": ["net use", "\\\\", "wmic", "psexec", "winrm", "rdp"],
        "reason": "Possible lateral movement across enterprise systems."
    },
    {
        "stage": "Command and Control",
        "technique": "T1071",
        "keywords": ["http", "https", "tor", ".onion", "beacon"],
        "reason": "Possible external command-and-control communication."
    },
    {
        "stage": "Defense Evasion",
        "technique": "T1562",
        "keywords": ["disable", "defender", "exclusion", "wevtutil cl", "clear-eventlog"],
        "reason": "Possible security control evasion or log clearing."
    },
    {
        "stage": "Recovery Inhibition",
        "technique": "T1490",
        "keywords": ["vssadmin", "delete shadows", "wbadmin", "bcdedit"],
        "reason": "Possible backup or recovery inhibition behavior."
    },
    {
        "stage": "Pre-Encryption",
        "technique": "T1486",
        "keywords": ["rename", "mass_write", "bulk_file_access", "entropy", "locked"],
        "reason": "Possible pre-encryption ransomware file activity."
    },
    {
        "stage": "Impact",
        "technique": "T1486",
        "keywords": ["readme", "recover", "decrypt", "ransom", ".locked", ".encrypted"],
        "reason": "Possible ransomware impact or ransom note indicator."
    }
]


def detect_ransomware_stages(event_data: dict) -> list[dict]:
    searchable_text = " ".join([
        str(event_data.get("event_type") or ""),
        str(event_data.get("process_name") or ""),
        str(event_data.get("parent_process") or ""),
        str(event_data.get("command_line") or ""),
        str(event_data.get("file_path") or ""),
        str(event_data.get("detection_reason") or "")
    ]).lower()

    matches = []

    for rule in RANSOMWARE_STAGE_RULES:
        for keyword in rule["keywords"]:
            if keyword.lower() in searchable_text:
                matches.append({
                    "stage": rule["stage"],
                    "technique": rule["technique"],
                    "matched_keyword": keyword,
                    "reason": rule["reason"]
                })
                break

    return matches