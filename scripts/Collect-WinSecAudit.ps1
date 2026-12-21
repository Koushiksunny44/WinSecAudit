<#
.SYNOPSIS
    WinSecAudit collector: read-only Windows endpoint security assessment.

.DESCRIPTION
    Collects security posture information using only built-in Windows cmdlets
    and commands, and writes a structured JSON audit file (schema v1, see
    docs/schema.md). Every check runs in its own try/catch: a check that
    cannot run (for example without administrator rights) is reported as
    "unknown" instead of aborting the audit.

    This script is strictly READ-ONLY. It does not change any system setting,
    does not collect credentials, and does not send data anywhere. Run it only
    on endpoints you own or are authorised to assess.

.PARAMETER OutputPath
    Where to write the JSON audit file.
    Default: .\winsecaudit-<hostname>-<yyyyMMdd-HHmmss>.json

.PARAMETER FailedLoginDays
    How many days of failed-logon events (Security log, event 4625) to count.
    Default: 7. Reading the Security log normally requires administrator rights.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\Collect-WinSecAudit.ps1

.EXAMPLE
    .\scripts\Collect-WinSecAudit.ps1 -OutputPath C:\Audits\audit.json -FailedLoginDays 14
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [ValidateRange(1, 90)]
    [int]$FailedLoginDays = 7
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CollectorVersion = '1.0.0'
$Hostname = $env:COMPUTERNAME
if (-not $OutputPath) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $OutputPath = Join-Path (Get-Location) "winsecaudit-$Hostname-$stamp.json"
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-Control {
    param([string]$Status, [string]$Summary, [hashtable]$Details = @{})
    return [ordered]@{ status = $Status; summary = $Summary; details = $Details }
}

function Invoke-Check {
    # Runs a check scriptblock; any failure becomes an "unknown" control.
    param([string]$Name, [scriptblock]$Body)
    try {
        return & $Body
    }
    catch {
        Write-Warning "$Name check could not run: $($_.Exception.Message)"
        return New-Control 'unknown' "$Name could not be assessed: $($_.Exception.Message)" @{}
    }
}

# ---------------------------------------------------------------- system info
$systemInfo = Invoke-Check 'System information' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $uptimeDays = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
    $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 0)
    New-Control 'pass' "$($os.Caption) build $($os.BuildNumber), $ramGb GB RAM, uptime $uptimeDays days." @{
        os_caption    = $os.Caption
        os_version    = $os.Version
        os_build      = $os.BuildNumber
        manufacturer  = $cs.Manufacturer
        model         = $cs.Model
        total_ram_gb  = $ramGb
        uptime_days   = $uptimeDays
        last_boot     = $os.LastBootUpTime.ToString('o')
    }
}

# ------------------------------------------------------------------- Defender
$defender = Invoke-Check 'Microsoft Defender' {
    $mp = Get-MpComputerStatus
    $sigAge = $null
    if ($mp.AntivirusSignatureLastUpdated) {
        $sigAge = [int]((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays
    }
    $details = @{
        antivirus_enabled            = [bool]$mp.AntivirusEnabled
        real_time_protection_enabled = [bool]$mp.RealTimeProtectionEnabled
        cloud_protection_enabled     = [bool]($mp.MAPSReporting -ne 0)
        signature_age_days           = $sigAge
        quick_scan_age_days          = $mp.QuickScanAge
        full_scan_age_days           = $mp.FullScanAge
    }
    if (-not $mp.AntivirusEnabled -or -not $mp.RealTimeProtectionEnabled) {
        New-Control 'fail' 'Microsoft Defender antivirus or real-time protection is disabled.' $details
    }
    elseif (($null -ne $sigAge -and $sigAge -gt 3) -or $mp.MAPSReporting -eq 0) {
        New-Control 'warn' "Defender is on but signatures are $sigAge day(s) old or cloud protection is off." $details
    }
    else {
        New-Control 'pass' "Defender real-time and cloud protection on; signatures $sigAge day(s) old." $details
    }
}

# ------------------------------------------------------------------- Firewall
$firewall = Invoke-Check 'Windows Firewall' {
    $profiles = @{}
    foreach ($p in Get-NetFirewallProfile) { $profiles[$p.Name] = [bool]$p.Enabled }
    $disabled = @($profiles.GetEnumerator() | Where-Object { -not $_.Value } | ForEach-Object Key)
    if ($disabled.Count -gt 0) {
        New-Control 'fail' "Firewall disabled on profile(s): $($disabled -join ', ')." @{ profiles = $profiles }
    }
    else {
        New-Control 'pass' 'Firewall enabled on Domain, Private and Public profiles.' @{ profiles = $profiles }
    }
}

# ------------------------------------------------------------------ BitLocker
$bitlocker = Invoke-Check 'BitLocker' {
    $volumes = @(Get-BitLockerVolume | ForEach-Object {
        @{
            mount_point           = $_.MountPoint
            protection_status     = [string]$_.ProtectionStatus
            encryption_percentage = [int]$_.EncryptionPercentage
            encryption_method     = [string]$_.EncryptionMethod
        }
    })
    $osVolume = $volumes | Where-Object { $_.mount_point -eq $env:SystemDrive } | Select-Object -First 1
    if (-not $osVolume) { throw "System drive $env:SystemDrive not returned by Get-BitLockerVolume." }
    if ($osVolume.protection_status -eq 'On' -and $osVolume.encryption_percentage -eq 100) {
        New-Control 'pass' "BitLocker protection on for $($osVolume.mount_point) ($($osVolume.encryption_method), 100% encrypted)." @{ volumes = $volumes }
    }
    elseif ($osVolume.encryption_percentage -gt 0) {
        New-Control 'warn' "BitLocker on $($osVolume.mount_point) is $($osVolume.encryption_percentage)% encrypted / protection $($osVolume.protection_status)." @{ volumes = $volumes }
    }
    else {
        New-Control 'fail' "BitLocker protection off for $($osVolume.mount_point) (drive not encrypted)." @{ volumes = $volumes }
    }
}

# --------------------------------------------------------------- Windows Update
$windowsUpdate = Invoke-Check 'Windows Update' {
    # Read-only search via the Windows Update Agent COM API. This can take a
    # minute on some machines; it installs nothing.
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $pending = @($result.Updates)
    $critical = @($pending | Where-Object { $_.MsrcSeverity -eq 'Critical' }).Count

    $lastInstall = Get-HotFix -ErrorAction SilentlyContinue |
        Sort-Object InstalledOn -Descending | Select-Object -First 1
    $daysSince = $null
    if ($lastInstall -and $lastInstall.InstalledOn) {
        $daysSince = [int]((Get-Date) - $lastInstall.InstalledOn).TotalDays
    }
    $details = @{
        pending_updates         = $pending.Count
        pending_critical        = $critical
        days_since_last_install = $daysSince
        pending_titles          = @($pending | ForEach-Object { $_.Title } | Select-Object -First 20)
    }
    if ($critical -gt 0 -or ($null -ne $daysSince -and $daysSince -gt 45)) {
        New-Control 'fail' "$($pending.Count) updates pending including $critical critical; last installed $daysSince day(s) ago." $details
    }
    elseif ($pending.Count -gt 0 -or ($null -ne $daysSince -and $daysSince -gt 30)) {
        New-Control 'warn' "$($pending.Count) updates pending, none flagged critical; last installed $daysSince day(s) ago." $details
    }
    else {
        New-Control 'pass' 'No pending updates found.' $details
    }
}

# ------------------------------------------------------------ Secure Boot / TPM
$secureBootTpm = Invoke-Check 'Secure Boot & TPM' {
    $secureBoot = $null
    try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch { $secureBoot = $null }
    $tpm = Get-Tpm
    $tpmVersion = $null
    try {
        $tpmVersion = (Get-CimInstance -Namespace 'Root\CIMv2\Security\MicrosoftTpm' `
            -ClassName Win32_Tpm).SpecVersion
    } catch { $tpmVersion = $null }
    $details = @{
        secure_boot_enabled = $secureBoot
        tpm_present         = [bool]$tpm.TpmPresent
        tpm_ready           = [bool]$tpm.TpmReady
        tpm_version         = $tpmVersion
    }
    if ($secureBoot -eq $true -and $tpm.TpmPresent -and $tpm.TpmReady) {
        New-Control 'pass' 'Secure Boot enabled; TPM present and ready.' $details
    }
    elseif (-not $tpm.TpmPresent -or $secureBoot -eq $false) {
        New-Control 'fail' "Secure Boot enabled: $secureBoot; TPM present: $($tpm.TpmPresent), ready: $($tpm.TpmReady)." $details
    }
    else {
        New-Control 'warn' 'TPM present but Secure Boot could not be confirmed (try an elevated session).' $details
    }
}

# ------------------------------------------------------------ Local administrators
$localAdmins = Invoke-Check 'Local administrator auditing' {
    $members = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop |
        ForEach-Object { $_.Name })
    $details = @{ administrator_count = $members.Count; administrators = $members }
    if ($members.Count -le 2) {
        New-Control 'pass' "$($members.Count) account(s) in local Administrators." $details
    }
    elseif ($members.Count -le 3) {
        New-Control 'warn' "$($members.Count) accounts in local Administrators (expected 1-2)." $details
    }
    else {
        New-Control 'fail' "$($members.Count) accounts in local Administrators (expected 1-2)." $details
    }
}

# --------------------------------------------------------------- Password policy
$passwordPolicy = Invoke-Check 'Password policy' {
    # `net accounts` is a built-in CMD tool; parse its read-only output.
    $raw = net accounts
    function Get-NetAccountsValue([string]$Label) {
        $line = $raw | Where-Object { $_ -match [regex]::Escape($Label) } | Select-Object -First 1
        if ($line -match ':\s*(.+)$') { return $Matches[1].Trim() }
        return $null
    }
    $minLengthText = Get-NetAccountsValue 'Minimum password length'
    $maxAgeText = Get-NetAccountsValue 'Maximum password age'
    $lockoutText = Get-NetAccountsValue 'Lockout threshold'
    $minLength = 0; [void][int]::TryParse(($minLengthText -replace '\D', ''), [ref]$minLength)
    $lockout = 0;   [void][int]::TryParse(($lockoutText -replace '\D', ''), [ref]$lockout)
    $maxAge = 0;    [void][int]::TryParse(($maxAgeText -replace '\D', ''), [ref]$maxAge)
    $details = @{
        minimum_length    = $minLength
        maximum_age_days  = $maxAge   # 0 in net accounts output means "never expires" in some locales
        lockout_threshold = $lockout  # 0 means no lockout
        raw_net_accounts  = @($raw | Where-Object { $_ -match ':' })
    }
    if ($minLength -ge 12 -and $lockout -ge 1 -and $lockout -le 10) {
        New-Control 'pass' "Minimum length $minLength, lockout after $lockout attempts." $details
    }
    elseif ($minLength -ge 8) {
        New-Control 'warn' "Minimum length $minLength; lockout threshold $lockout (0 = no lockout)." $details
    }
    else {
        New-Control 'fail' "Weak password policy: minimum length $minLength, lockout threshold $lockout." $details
    }
}

# --------------------------------------------------------------- Network ports
$networkPorts = Invoke-Check 'Network port analysis' {
    $listening = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
    $ports = @($listening.LocalPort | Sort-Object -Unique)
    $highRisk = @(23, 135, 139, 445, 3389, 5900)
    # 135/445 are normal on Windows; flag only the genuinely risky exposures.
    $flagged = @($ports | Where-Object { $_ -in @(23, 3389, 5900) })
    $details = @{
        listening_tcp_count  = $ports.Count
        listening_ports      = $ports
        high_risk_ports_open = $flagged
        processes            = @($listening | ForEach-Object {
            $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            @{ port = $_.LocalPort; address = $_.LocalAddress; process = $proc.ProcessName }
        } | Sort-Object port -Unique)
    }
    if ($flagged.Count -gt 0) {
        New-Control 'warn' "$($ports.Count) listening TCP ports including high-risk port(s): $($flagged -join ', ')." $details
    }
    else {
        New-Control 'pass' "$($ports.Count) listening TCP ports; no high-risk ports exposed." $details
    }
}

# --------------------------------------------------------------- Failed logins
$failedLogins = Invoke-Check 'Failed login monitoring' {
    $since = (Get-Date).AddDays(-$FailedLoginDays)
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'; Id = 4625; StartTime = $since
    } -ErrorAction Stop)
    $sources = @($events | ForEach-Object {
        # Event 4625 property 19 is the source network address (when present).
        if ($_.Properties.Count -gt 19) { $_.Properties[19].Value }
    } | Where-Object { $_ -and $_ -ne '-' } | Group-Object |
        Sort-Object Count -Descending | Select-Object -First 5 |
        ForEach-Object { @{ source = $_.Name; count = $_.Count } })
    $details = @{
        window_days        = $FailedLoginDays
        failed_logon_count = $events.Count
        top_sources        = $sources
    }
    if ($events.Count -ge 50) {
        New-Control 'fail' "$($events.Count) failed logons in the last $FailedLoginDays days — investigate." $details
    }
    elseif ($events.Count -ge 10) {
        New-Control 'warn' "$($events.Count) failed logons in the last $FailedLoginDays days." $details
    }
    else {
        New-Control 'pass' "$($events.Count) failed logon(s) in the last $FailedLoginDays days." $details
    }
}

# -------------------------------------------------------------------- assemble
$audit = [ordered]@{
    schema_version = '1.0'
    audit_id       = [guid]::NewGuid().ToString()
    collected_at   = (Get-Date).ToString('o')
    hostname       = $Hostname
    is_sample      = $false
    collector      = [ordered]@{
        name     = 'Collect-WinSecAudit.ps1'
        version  = $CollectorVersion
        elevated = [bool](Test-Elevated)
    }
    system   = $systemInfo.details
    controls = [ordered]@{
        system_info     = $systemInfo
        defender        = $defender
        firewall        = $firewall
        bitlocker       = $bitlocker
        windows_update  = $windowsUpdate
        secure_boot_tpm = $secureBootTpm
        local_admins    = $localAdmins
        password_policy = $passwordPolicy
        network_ports   = $networkPorts
        failed_logins   = $failedLogins
    }
}

$json = $audit | ConvertTo-Json -Depth 10
$parent = Split-Path -Parent $OutputPath
if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
Set-Content -Path $OutputPath -Value $json -Encoding UTF8

Write-Host "WinSecAudit complete (read-only). Audit written to: $OutputPath"
foreach ($entry in $audit.controls.GetEnumerator()) {
    Write-Host ("  {0,-7} {1}" -f $entry.Value.status, $entry.Value.summary)
}
