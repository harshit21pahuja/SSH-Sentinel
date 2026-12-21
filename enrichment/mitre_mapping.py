"""MITRE ATT&CK mappings for SSH Sentinel detection rules."""

from __future__ import annotations

from typing import TypedDict


class MitreMapping(TypedDict):
    technique_id: str
    technique_name: str
    tactic: str


MITRE_BY_RULE: dict[str, MitreMapping] = {
    "SSH-SENTINEL-001": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
    },
    "SSH-SENTINEL-002": {
        "technique_id": "T1110.003",
        "technique_name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
    },
    "SSH-SENTINEL-003": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts (post-failure login correlation)",
        "tactic": "Credential Access / Initial Access",
    },
    "SSH-SENTINEL-004": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing (Low-and-Slow)",
        "tactic": "Credential Access",
    },
}


def get_mitre_mapping(rule_id: str) -> MitreMapping:
    """Return MITRE ATT&CK metadata for a detection rule ID."""
    return MITRE_BY_RULE.get(
        rule_id,
        {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access",
        },
    )
