"""MITRE ATT&CK technique mapping for SHIELD finding categories."""
from __future__ import annotations

MITRE_MAP: dict[str, dict[str, str]] = {
    "open_port": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "brute_force": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "sqli": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "sqli_attempt": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "missing_header": {
        "id": "T1189",
        "name": "Drive-by Compromise",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1189/",
    },
    "hidden_file": {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1083/",
    },
    "secret_file": {
        "id": "T1552.001",
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1552/001/",
    },
    "subdomain": {
        "id": "T1590.002",
        "name": "Gather Victim Network Information: DNS",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1590/002/",
    },
}

UNKNOWN = {"id": "T0000", "name": "Unmapped", "tactic": "Unknown", "url": ""}


def map_category(category: str) -> dict[str, str]:
    """Return the ATT&CK technique for a finding category."""
    return dict(MITRE_MAP.get(category, UNKNOWN))
