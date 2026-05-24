from pathlib import Path
from datetime import datetime


DECEPTION_ROOT = Path("deception_assets")


def create_deception_assets():
    DECEPTION_ROOT.mkdir(exist_ok=True)

    folders = [
        "Finance_Backups",
        "HR_Payroll",
        "Admin_Credentials",
        "Critical_Server_Keys"
    ]

    files = {
        "Finance_Backups/Q4_financial_backup.xlsx": "DECOY FINANCE BACKUP FILE",
        "HR_Payroll/employee_salary_data.xlsx": "DECOY HR PAYROLL FILE",
        "Admin_Credentials/admin_passwords.txt": "DECOY ADMIN CREDENTIAL FILE",
        "Critical_Server_Keys/domain_controller_keys.txt": "DECOY SERVER KEY FILE"
    }

    for folder in folders:
        (DECEPTION_ROOT / folder).mkdir(parents=True, exist_ok=True)

    for file_path, content in files.items():
        full_path = DECEPTION_ROOT / file_path
        if not full_path.exists():
            full_path.write_text(
                f"{content}\nCreated: {datetime.utcnow()}\n",
                encoding="utf-8"
            )

    return {
        "status": "created",
        "path": str(DECEPTION_ROOT.resolve()),
        "files_created": list(files.keys())
    }


def evaluate_deception_access(file_path: str | None):
    if not file_path:
        return None

    normalized = file_path.lower()

    if "deception_assets" in normalized:
        return {
            "deception_triggered": True,
            "reason": "Access to deception/honey asset detected.",
            "risk_boost": 50,
            "recommended_action": "Treat as high-confidence suspicious activity; investigate user/process and isolate if correlated with ransomware stages."
        }

    return None