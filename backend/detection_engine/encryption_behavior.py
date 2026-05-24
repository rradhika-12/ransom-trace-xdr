RANSOM_NOTE_MARKERS = [
    "readme",
    "recover",
    "decrypt",
    "restore",
    "ransom",
    "payment",
    "bitcoin"
]

RANSOMWARE_EXTENSIONS = [
    ".locked",
    ".encrypted",
    ".akira",
    ".lockbit",
    ".blackcat",
    ".conti",
    ".crypt",
    ".enc"
]

SENSITIVE_PATH_MARKERS = [
    "documents",
    "desktop",
    "finance",
    "backup",
    "payroll",
    "credentials",
    "server",
    "deception_assets"
]


def analyze_encryption_behavior(event_data: dict) -> dict:
    file_path = (event_data.get("file_path") or "").lower()
    event_type = (event_data.get("event_type") or "").lower()

    result = {
        "risk_boost": 0,
        "stage": None,
        "technique": None,
        "reasons": [],
        "signature_differences": []
    }

    if not file_path:
        return result

    if event_type == "file_activity_observed":
        result["stage"] = "Pre-Encryption / Impact"
        result["technique"] = "T1486"

    for marker in RANSOM_NOTE_MARKERS:
        if marker in file_path:
            result["risk_boost"] += 35
            result["stage"] = "Impact"
            result["technique"] = "T1486"
            result["reasons"].append(
                f"Ransom-note style marker found in file path: {marker}"
            )
            result["signature_differences"].append(
                "Normal user files rarely contain ransomware recovery/payment wording."
            )

    for ext in RANSOMWARE_EXTENSIONS:
        if file_path.endswith(ext):
            result["risk_boost"] += 50
            result["stage"] = "Encryption / Impact"
            result["technique"] = "T1486"
            result["reasons"].append(
                f"Ransomware-style encrypted extension detected: {ext}"
            )
            result["signature_differences"].append(
                "File extension resembles known ransomware-encrypted output."
            )

    for marker in SENSITIVE_PATH_MARKERS:
        if marker in file_path:
            result["risk_boost"] += 10
            result["reasons"].append(
                f"Sensitive/high-value path marker observed: {marker}"
            )

    if "deception_assets" in file_path:
        result["risk_boost"] += 50
        result["stage"] = "Deception Trigger / Suspicious File Access"
        result["technique"] = "TA0009/TA0040"
        result["reasons"].append(
            "Access to deception/honey asset detected."
        )
        result["signature_differences"].append(
            "A legitimate user should not normally access monitored deception assets."
        )

    return result