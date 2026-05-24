from backend.provenance_engine.trust_context import (
    TRUSTED_USERS,
    TRUSTED_HOSTS,
    TRUSTED_LOCAL_IPS,
    REMOTE_EXECUTION_KEYWORDS,
    HIGH_RISK_EXTERNAL_KEYWORDS
)


def is_trusted_ip(ip: str | None):
    if not ip:
        return True

    ip = ip.lower()

    for trusted in TRUSTED_LOCAL_IPS:
        if trusted in ip:
            return True

    return False


def analyze_provenance(event_data: dict):

    user = (event_data.get("user") or "").lower()
    host = (event_data.get("host") or "").lower()
    source_ip = (event_data.get("source_ip") or "").lower()

    command = (event_data.get("command_line") or "").lower()
    process = (event_data.get("process_name") or "").lower()

    result = {
        "trusted_context": False,
        "external_origin": False,
        "provenance_score": 0,
        "reasons": []
    }

    trusted_user = user in TRUSTED_USERS
    trusted_host = host in TRUSTED_HOSTS
    trusted_ip = is_trusted_ip(source_ip)

    # Trusted local activity
    if trusted_user and trusted_host and trusted_ip:
        result["trusted_context"] = True
        result["provenance_score"] -= 20
        result["reasons"].append(
            "Activity originates from trusted local user/host context."
        )

    # Remote execution indicators
    for keyword in REMOTE_EXECUTION_KEYWORDS:
        if keyword in command:
            result["external_origin"] = True
            result["provenance_score"] += 35
            result["reasons"].append(
                f"Remote/lateral execution indicator detected: {keyword}"
            )

    # High-risk external execution
    for keyword in HIGH_RISK_EXTERNAL_KEYWORDS:
        if keyword in command:
            result["provenance_score"] += 25
            result["reasons"].append(
                f"High-risk external execution behavior detected: {keyword}"
            )

    # Suspicious external context
    if not trusted_ip:
        result["external_origin"] = True
        result["provenance_score"] += 40
        result["reasons"].append(
            "Activity originated from untrusted or unknown IP context."
        )

    return result