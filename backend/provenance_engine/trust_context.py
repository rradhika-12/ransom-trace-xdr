TRUSTED_USERS = [
    "radhika"
]

TRUSTED_HOSTS = [
    "desktop-fgdrimn"
]

TRUSTED_LOCAL_IPS = [
    "10.2.0.2",
    "127.0.0.1",
    "192.168.",
    "10.",
    "172.16."
]

TRUSTED_PARENT_PROCESSES = [
    "explorer.exe",
    "services.exe",
    "wininit.exe",
    "svchost.exe"
]

REMOTE_EXECUTION_KEYWORDS = [
    "psexec",
    "wmic",
    "winrm",
    "net use",
    "\\\\",
    "rdp",
    "mstsc"
]

HIGH_RISK_EXTERNAL_KEYWORDS = [
    "encodedcommand",
    "-enc",
    "downloadstring",
    "iex",
    "invoke-expression",
    "bypass",
    "vssadmin",
    "delete shadows",
    "mimikatz",
    "lsass"
]