def generate_blast_radius_action(finding: dict) -> dict:
    source_ip = finding.get("source_ip")
    targets = finding.get("targets", [])
    target_count = finding.get("target_count", 0)

    actions = []

    if target_count >= 3:
        actions.extend([
            "Temporarily isolate the source endpoint from east-west internal traffic.",
            "Block SMB/RDP/WinRM from the source endpoint.",
            "Restrict access from the source endpoint to file servers and shared drives.",
            "Preserve all endpoint, process, and network logs for forensic investigation.",
            "Enable enhanced monitoring on all contacted target systems."
        ])

    return {
        "source_ip": source_ip,
        "affected_targets": targets,
        "target_count": target_count,
        "containment_priority": "high" if target_count >= 3 else "low",
        "recommended_actions": actions
    }


def generate_incident_response_plan(findings: list[dict]) -> list[dict]:
    response_plan = []

    for finding in findings:
        response_plan.append(
            generate_blast_radius_action(finding)
        )

    return response_plan