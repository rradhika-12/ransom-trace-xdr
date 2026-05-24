RANSOMWARE_ACTOR_FINGERPRINTS = {
    "LockBit-like": {
        "keywords": [
            "vssadmin",
            "delete shadows",
            "rundll32",
            "powershell",
            "smb",
            "net use",
            ".lockbit"
        ],
        "description": "Behavior resembles LockBit-style ransomware operations including shadow deletion, PowerShell usage, and SMB movement."
    },
    "BlackCat/ALPHV-like": {
        "keywords": [
            "esxi",
            "powershell",
            "admin",
            "token",
            ".blackcat",
            "bcdedit"
        ],
        "description": "Behavior resembles BlackCat/ALPHV-style activity involving privilege abuse, recovery tampering, and server targeting."
    },
    "Conti-like": {
        "keywords": [
            "smb",
            "net use",
            "credential",
            "lsass",
            "mimikatz",
            "psexec",
            ".conti"
        ],
        "description": "Behavior resembles Conti-style intrusion behavior including credential access and lateral movement."
    },
    "Akira-like": {
        "keywords": [
            "vpn",
            "rdp",
            "backup",
            "esxi",
            ".akira",
            "vssadmin"
        ],
        "description": "Behavior resembles Akira-style ransomware behavior involving remote access, backups, and encryption indicators."
    }
}


def fingerprint_actor(event_data: dict) -> dict:
    searchable_text = " ".join([
        str(event_data.get("event_type") or ""),
        str(event_data.get("process_name") or ""),
        str(event_data.get("parent_process") or ""),
        str(event_data.get("command_line") or ""),
        str(event_data.get("file_path") or ""),
        str(event_data.get("detection_reason") or ""),
        str(event_data.get("signature_difference") or ""),
        str(event_data.get("mitre_stage") or "")
    ]).lower()

    matches = []

    for actor_name, actor_data in RANSOMWARE_ACTOR_FINGERPRINTS.items():
        matched_keywords = []

        for keyword in actor_data["keywords"]:
            if keyword.lower() in searchable_text:
                matched_keywords.append(keyword)

        if matched_keywords:
            confidence = min(100, len(matched_keywords) * 20)

            matches.append({
                "actor": actor_name,
                "confidence": confidence,
                "matched_keywords": matched_keywords,
                "description": actor_data["description"]
            })

    if not matches:
        return {
            "matched": False,
            "matches": []
        }

    matches = sorted(
        matches,
        key=lambda item: item["confidence"],
        reverse=True
    )

    return {
        "matched": True,
        "matches": matches
    }