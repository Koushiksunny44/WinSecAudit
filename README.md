# WinSecAudit 🛡️

A Windows Endpoint Security Auditing and Compliance Assessment Toolkit built
using PowerShell, CMD and Python.

WinSecAudit collects a Windows machine's security posture with a **read-only**
PowerShell collector, scores it transparently out of 100, and presents
findings with remediation guidance in a Streamlit dashboard and in
Markdown/HTML reports. Audit history is stored in SQLite so improvement over
time is visible at a glance.

## What it checks

- System information (OS build, hardware, uptime)
- Microsoft Defender status (real-time/cloud protection, signature age)
- Windows Firewall (Domain / Private / Public profiles)
- BitLocker encryption of the OS drive
- Windows Update (pending and critical updates, days since last install)
- Secure Boot and TPM
- Local administrator auditing
- Password policy (length, age, lockout — via `net accounts`)
- Network port analysis (listening TCP ports, high-risk exposures)
- Failed login monitoring (Security log event 4625)
- Security scoring with remediation recommendations
- Interactive dashboard and automated report generation

## Architecture

```
Windows endpoint                          Any machine (incl. Linux/macOS)
─────────────────                         ───────────────────────────────
scripts/Collect-WinSecAudit.ps1           src/winsecaudit/   validation, scoring,
  read-only, built-in cmdlets only   ──▶    findings, SQLite storage, reports, CLI
  writes audit JSON (schema v1)           dashboard/app.py   Streamlit + Plotly UI
                                          examples/          labelled sample audits
```

The collector and the analysis side are deliberately decoupled by the JSON
schema ([docs/schema.md](docs/schema.md)): collect on Windows, analyse
anywhere. A check that cannot run (e.g. without administrator rights) is
reported as `unknown`, excluded from scoring, and surfaced via a coverage
percentage instead of silently passing or failing.

## Quick start

### 1. Collect an audit (Windows)

```powershell
# From the repository root. Administrator PowerShell recommended
# (needed for BitLocker details and the failed-logon check).
powershell -ExecutionPolicy Bypass -File .\scripts\Collect-WinSecAudit.ps1
# Optional: -OutputPath C:\Audits\audit.json -FailedLoginDays 14
```

This writes `winsecaudit-<hostname>-<timestamp>.json` and changes nothing on
the machine.

### 2. Analyse it (Python 3.10+, no dependencies for the core package)

```bash
PYTHONPATH=src python -m winsecaudit analyze winsecaudit-*.json \
    --db data/winsecaudit.db \
    --report-md reports/report.md --report-html reports/report.html

PYTHONPATH=src python -m winsecaudit history --db data/winsecaudit.db
PYTHONPATH=src python -m winsecaudit validate examples/sample_audit.json
```

On Windows PowerShell, set the path first: `$env:PYTHONPATH = "src"`.

### 3. Dashboard (Streamlit + Plotly)

```bash
pip install -r requirements.txt
streamlit run dashboard/app.py
```

No Windows machine handy? The dashboard opens on **bundled sample data**
(clearly labelled — it is not a real machine): a “before remediation” audit
scoring ~21/100 and an “after” audit scoring 87.5/100, so the gauge, findings
filter and history trend all demo immediately. You can also upload a real
audit JSON or browse runs stored in SQLite.

### 4. Tests

```bash
pip install pytest
python -m pytest
```

## Scoring

Transparent fixed weights, summing to 100:

| Control | Weight |
|---|---:|
| Microsoft Defender | 20 |
| Windows Firewall | 15 |
| BitLocker | 15 |
| Windows Update | 15 |
| Secure Boot & TPM | 10 |
| Local administrators | 10 |
| Password policy | 5 |
| Network ports | 5 |
| Failed logins | 5 |

`pass` earns the full weight, `warn` half, `fail` none. `unknown` controls
are excluded from the denominator and reported as coverage (e.g. “95%
coverage” means one 5-point control could not be assessed). Grades:
A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 55, F < 55. Every non-passing control produces
a finding with severity (critical/high/medium/low) and concrete remediation
steps.

## Project structure

```
WinSecAudit/
├── scripts/Collect-WinSecAudit.ps1   # read-only Windows collector
├── src/winsecaudit/                  # Python package (stdlib only)
│   ├── controls.py                   # control catalogue, weights, remediation
│   ├── validation.py                 # schema v1 loading/validation
│   ├── scoring.py                    # weighted score + grade + coverage
│   ├── findings.py                   # severity + remediation findings
│   ├── storage.py                    # SQLite run history
│   ├── report.py                     # Markdown / HTML reports
│   └── cli.py                        # analyze / history / validate
├── dashboard/app.py                  # Streamlit + Plotly dashboard
├── examples/                         # labelled sample audits (demo/trend)
├── tests/                            # pytest suite
├── docs/schema.md                    # audit JSON schema
├── requirements.txt                  # dashboard + test dependencies
└── LICENSE                           # MIT
```

## Security and privacy

- The collector is **read-only**: it queries built-in Windows cmdlets/commands
  (`Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-BitLockerVolume`,
  `Get-Tpm`, `Get-LocalGroupMember`, `net accounts`, `Get-NetTCPConnection`,
  `Get-WinEvent`, Windows Update Agent search) and writes one JSON file.
  It changes no settings, collects no credentials, and sends nothing anywhere.
- Run it only on endpoints you own or are authorised to assess.
- Real audit JSON, reports and databases are excluded from version control
  via `.gitignore`; only the labelled samples in `examples/` are tracked.
  Treat real audit files as sensitive — they describe a machine's weaknesses.

## Project status

**v1.0 — complete and runnable.** Collector, scoring engine, CLI, SQLite
history, Markdown/HTML reports, Streamlit dashboard, sample data and tests
are all in place. The Python side and dashboard are verified against the
sample audits; the PowerShell collector follows documented cmdlet behaviour
and should be smoke-tested on a real Windows 10/11 machine (elevated and
non-elevated) before relying on it in production.

Roadmap ideas: CIS-benchmark mapping, scheduled collection with trend alerts,
multi-host comparison view, PDF export, and additional controls (LSA
protection, Credential Guard, SMB signing, guest account state).

## Author

Surya Koushik Palla

## License

MIT — see [LICENSE](LICENSE).
