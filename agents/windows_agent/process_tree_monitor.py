import socket
import getpass
import psutil


SUSPICIOUS_PARENT_CHILD_CHAINS = [
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("outlook.exe", "powershell.exe"),
    ("chrome.exe", "powershell.exe"),
    ("powershell.exe", "cmd.exe"),
    ("cmd.exe", "vssadmin.exe"),
    ("powershell.exe", "vssadmin.exe"),
    ("cmd.exe", "schtasks.exe"),
    ("powershell.exe", "schtasks.exe")
]


def collect_process_tree_events():
    hostname = socket.gethostname()
    username = getpass.getuser()

    events = []

    for proc in psutil.process_iter(["pid", "name", "ppid", "exe", "cmdline", "username"]):
        try:
            child_name = (proc.info.get("name") or "").lower()
            parent_name = None

            try:
                parent = proc.parent()
                if parent:
                    parent_name = (parent.name() or "").lower()
            except:
                parent_name = None

            if not parent_name:
                continue

            chain = (parent_name, child_name)

            if chain in SUSPICIOUS_PARENT_CHILD_CHAINS:
                risk_score = 75
                severity = "high"

                if child_name in ["vssadmin.exe", "schtasks.exe"]:
                    risk_score = 90
                    severity = "critical"

                event = {
                    "host": hostname,
                    "user": proc.info.get("username") or username,
                    "source_ip": None,
                    "destination_ip": None,
                    "event_type": "suspicious_process_tree",
                    "process_name": child_name,
                    "parent_process": parent_name,
                    "command_line": " ".join(proc.info.get("cmdline") or []),
                    "file_path": proc.info.get("exe"),
                    "file_hash": None,
                    "mitre_stage": "Execution / Defense Evasion",
                    "mitre_technique": "T1059 / T1218",
                    "risk_score": risk_score,
                    "severity": severity,
                    "detection_reason": f"Suspicious parent-child process chain detected: {parent_name} -> {child_name}"
                }

                events.append(event)

        except:
            continue

    return events