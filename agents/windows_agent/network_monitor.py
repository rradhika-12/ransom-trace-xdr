import socket
import psutil


SUSPICIOUS_PORTS = {
    4444: "Possible reverse shell / Metasploit",
    1337: "Suspicious remote control port",
    3389: "RDP remote access",
    445: "SMB lateral movement",
    5985: "WinRM remote execution",
    5986: "Secure WinRM remote execution",
    22: "SSH remote access"
}


def is_private_ip(ip: str | None):

    if not ip:
        return True

    return (
        ip.startswith("127.")
        or ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("172.")
    )


def collect_network_connections():

    events = []

    try:

        connections = psutil.net_connections(kind="inet")

        hostname = socket.gethostname()

        for conn in connections:

            try:

                if not conn.raddr:
                    continue

                local_ip = conn.laddr.ip
                local_port = conn.laddr.port

                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port

                status = conn.status

                process_name = None

                if conn.pid:
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name()
                    except:
                        process_name = "unknown"

                risk_score = 5
                severity = "low"
                reasons = []

                # External connection detection
                if not is_private_ip(remote_ip):
                    risk_score += 20
                    reasons.append(
                        "Outbound connection to external/public IP observed."
                    )

                # Suspicious port detection
                if remote_port in SUSPICIOUS_PORTS:
                    risk_score += 35
                    severity = "medium"

                    reasons.append(
                        SUSPICIOUS_PORTS[remote_port]
                    )

                # Established external connection
                if (
                    status == "ESTABLISHED"
                    and not is_private_ip(remote_ip)
                ):
                    risk_score += 20
                    reasons.append(
                        "Established external network communication detected."
                    )

                # PowerShell external communication
                if (
                    process_name
                    and process_name.lower() == "powershell.exe"
                    and not is_private_ip(remote_ip)
                ):
                    risk_score += 40
                    severity = "high"

                    reasons.append(
                        "PowerShell communicating with external IP."
                    )

                # SMB/RDP lateral movement indicators
                if remote_port in [445, 3389, 5985, 5986]:
                    risk_score += 30
                    severity = "high"

                    reasons.append(
                        "Possible enterprise lateral movement protocol observed."
                    )

                risk_score = min(risk_score, 100)

                if risk_score >= 85:
                    severity = "critical"
                elif risk_score >= 70:
                    severity = "high"
                elif risk_score >= 45:
                    severity = "medium"

                event = {
                    "host": hostname,
                    "user": None,
                    "source_ip": local_ip,
                    "destination_ip": remote_ip,
                    "event_type": "network_connection_observed",
                    "process_name": process_name,
                    "parent_process": None,
                    "command_line": None,
                    "file_path": None,
                    "file_hash": None,
                    "mitre_stage": "Command and Control",
                    "mitre_technique": "T1071",
                    "risk_score": risk_score,
                    "severity": severity,
                    "detection_reason": " | ".join(reasons)
                }

                events.append(event)

            except:
                continue

    except Exception as e:
        print(f"[NETWORK MONITOR ERROR] {e}")

    return events