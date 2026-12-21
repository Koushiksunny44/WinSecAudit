# WinSecAudit audit JSON schema (v1)

The PowerShell collector (`scripts/Collect-WinSecAudit.ps1`) writes one JSON
document per audit. The Python package and dashboard consume exactly this
format; `examples/sample_audit.json` is a complete, labelled sample.

```json
{
  "schema_version": "1.0",
  "audit_id": "unique id (GUID from the collector)",
  "collected_at": "2026-12-01T09:30:00+01:00",
  "hostname": "MACHINE-NAME",
  "is_sample": false,
  "collector": {"name": "Collect-WinSecAudit.ps1", "version": "1.0.0", "elevated": true},
  "system": { "...": "free-form system context, mirrored from controls.system_info.details" },
  "controls": {
    "defender": {
      "status": "pass | warn | fail | unknown",
      "summary": "one human-readable sentence",
      "details": { "...": "control-specific evidence" }
    }
  }
}
```

## Rules

- `schema_version` must be a `1.x` string. Extra fields are tolerated.
- `audit_id`, `collected_at` (ISO 8601) and `hostname` are required.
- `is_sample` must be `true` for demo data and `false`/absent for real audits.
  Sample data must never be presented as a real machine.
- `controls` must contain **every** control below. A check that cannot run
  (for example, reading the Security log without administrator rights) uses
  status `unknown` with an explanatory summary — it is excluded from scoring
  and reported via coverage, rather than silently passing or failing.

## Controls

| Key | What is checked | Weight |
|---|---|---:|
| `system_info` | OS build, hardware, uptime (informational) | 0 |
| `defender` | Defender AV, real-time & cloud protection, signature age | 20 |
| `firewall` | Firewall enabled on Domain/Private/Public profiles | 15 |
| `bitlocker` | OS-drive encryption and protection status | 15 |
| `windows_update` | Pending/critical updates, days since last install | 15 |
| `secure_boot_tpm` | Secure Boot state, TPM presence/readiness/version | 10 |
| `local_admins` | Accounts in the local Administrators group | 10 |
| `password_policy` | Minimum length, max age, lockout threshold (`net accounts`) | 5 |
| `network_ports` | Listening TCP ports, high-risk exposures (23/3389/5900) | 5 |
| `failed_logins` | Failed logons (event 4625) in the last N days, top sources | 5 |

Weights sum to 100. `pass` earns the full weight, `warn` half, `fail` none,
`unknown` is excluded from the denominator (see README “Scoring”).
