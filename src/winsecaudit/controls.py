"""Control catalogue: weights, titles and remediation guidance.

Weights sum to 100 across the scored controls. ``system_info`` is
informational only (weight 0) and never affects the score.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    key: str
    title: str
    weight: int
    remediation: str
    # Severity used when the control fails outright.
    fail_severity: str = "high"


CONTROLS: dict[str, Control] = {
    c.key: c
    for c in [
        Control(
            "system_info",
            "System information",
            0,
            "No action required; this section records OS build, hardware and uptime context.",
            "info",
        ),
        Control(
            "defender",
            "Microsoft Defender",
            20,
            "Enable Microsoft Defender Antivirus real-time protection and cloud-delivered "
            "protection, then update signatures (Windows Security > Virus & threat protection).",
            "critical",
        ),
        Control(
            "firewall",
            "Windows Firewall",
            15,
            "Turn on Windows Defender Firewall for the Domain, Private and Public profiles "
            "(Windows Security > Firewall & network protection).",
            "critical",
        ),
        Control(
            "bitlocker",
            "BitLocker encryption",
            15,
            "Enable BitLocker on the operating-system drive and back up the recovery key to a "
            "safe location (Settings > Privacy & security > Device encryption).",
            "high",
        ),
        Control(
            "windows_update",
            "Windows Update",
            15,
            "Install pending Windows updates and enable automatic updates "
            "(Settings > Windows Update > Check for updates).",
            "high",
        ),
        Control(
            "secure_boot_tpm",
            "Secure Boot & TPM",
            10,
            "Enable Secure Boot and TPM 2.0 in UEFI firmware settings; verify with "
            "Confirm-SecureBootUEFI and Get-Tpm in an elevated PowerShell session.",
            "high",
        ),
        Control(
            "local_admins",
            "Local administrator auditing",
            10,
            "Remove unnecessary accounts from the local Administrators group and use a "
            "standard account for day-to-day work; keep one break-glass admin account.",
            "medium",
        ),
        Control(
            "password_policy",
            "Password policy",
            5,
            "Require passwords of at least 12 characters with complexity, a maximum age of "
            "90 days or less, and account lockout after repeated failures (net accounts / "
            "Local Security Policy).",
            "medium",
        ),
        Control(
            "network_ports",
            "Network port analysis",
            5,
            "Close or firewall listening ports that are not required, especially SMB (445), "
            "RDP (3389) and Telnet (23) exposed on untrusted networks.",
            "medium",
        ),
        Control(
            "failed_logins",
            "Failed login monitoring",
            5,
            "Review repeated failed logons, enable account lockout, and consider Windows "
            "Hello / MFA for remote access. Investigate unfamiliar source addresses.",
            "medium",
        ),
    ]
}

SCORED_CONTROLS = [c for c in CONTROLS.values() if c.weight > 0]
assert sum(c.weight for c in SCORED_CONTROLS) == 100

VALID_STATUSES = ("pass", "warn", "fail", "unknown")
STATUS_POINTS = {"pass": 1.0, "warn": 0.5, "fail": 0.0}  # unknown: excluded
