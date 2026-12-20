
# ==========================================
# WinSecAudit - Windows Firewall Auditor
# Module Version: 1.0.0
# ==========================================

$ErrorActionPreference = "Stop"

Write-Host "[*] Auditing Windows Firewall..." -ForegroundColor Cyan

function New-Finding {
    param(
        [string]$Id,
        [string]$Profile,
        [string]$Check,
        $Actual,
        $Expected,
        [string]$Severity,
        [string]$Recommendation
    )

    $status = if (
        $null -eq $Actual -or
        [string]$Actual -eq "NotConfigured"
    ) {
        "UNKNOWN"
    }
    elseif ($Actual -eq $Expected) {
        "PASS"
    }
    else {
        "FAIL"
    }

    [PSCustomObject]@{
        Id             = $Id
        Profile        = $Profile
        Check          = $Check
        Actual         = $Actual
        Expected       = $Expected
        Status         = $status
        Severity       = $Severity
        Recommendation = $Recommendation
    }
}

$findings = @()
$profileDetails = @()
$profiles = @()
$connections = @()
$collectionErrors = @()

# Collect effective firewall profiles
try {
    $profiles = @(
        Get-NetFirewallProfile -PolicyStore ActiveStore
    )
}
catch {
    $collectionErrors += $_.Exception.Message
    Write-Warning "Unable to collect firewall profiles."
}

# Collect current network connections
try {
    $connections = @(
        Get-NetConnectionProfile |
        Select-Object Name, InterfaceAlias, NetworkCategory
    )
}
catch {
    $collectionErrors += $_.Exception.Message
    Write-Warning "Unable to collect network profiles."
}

# Assess all expected firewall profiles
foreach ($profileName in @("Domain", "Private", "Public")) {

    $profile = $profiles |
        Where-Object Name -eq $profileName |
        Select-Object -First 1

    $severity = if ($profileName -eq "Public") {
        "Critical"
    }
    else {
        "High"
    }

   
    $profileDetails += [PSCustomObject]@{
        Name            = $profileName
        Enabled         = $profile.Enabled
        DefaultInbound  = $profile.DefaultInboundAction
        DefaultOutbound = $profile.DefaultOutboundAction
        LogBlocked      = $profile.LogBlocked
        LogAllowed      = $profile.LogAllowed
        LogFileName     = $profile.LogFileName
        LogMaxSizeKB    = $profile.LogMaxSizeKilobytes
    }


    # Check firewall state
    $findings += New-Finding `
        -Id "FW-$profileName-001" `
        -Profile $profileName `
        -Check "Firewall Enabled" `
        -Actual $profile.Enabled `
        -Expected $true `
        -Severity $severity `
        -Recommendation "Review and enable the firewall profile."

    # Check default inbound policy
    $findings += New-Finding `
        -Id "FW-$profileName-002" `
        -Profile $profileName `
        -Check "Default Inbound Action" `
        -Actual $profile.DefaultInboundAction `
        -Expected "Block" `
        -Severity "High" `
        -Recommendation "Review the effective inbound firewall policy."

    # Record outbound policy without treating
    # restrictive outbound policies as failures.
    $outbound = if ($profile) {
        [string]$profile.DefaultOutboundAction
    }
    else {
        $null
    }

    $outboundStatus = if (
        -not $outbound -or
        $outbound -eq "NotConfigured"
    ) {
        "UNKNOWN"
    }
    elseif ($outbound -in @("Allow", "Block")) {
        "PASS"
    }
    else {
        "WARNING"
    }

    $findings += [PSCustomObject]@{
        Id             = "FW-$profileName-003"
        Profile        = $profileName
        Check          = "Default Outbound Action"
        Actual         = $outbound
        Expected       = "Documented Allow or Block policy"
        Status         = $outboundStatus
        Severity       = "Informational"
        Recommendation = "Validate outbound policy against organizational requirements."
    }

    # Check blocked packet logging
    $findings += New-Finding `
        -Id "FW-$profileName-004" `
        -Profile $profileName `
        -Check "Blocked Packet Logging" `
        -Actual $profile.LogBlocked `
        -Expected $true `
        -Severity "Medium" `
        -Recommendation "Review enabling logging for dropped packets."
}

# Generate summary
$summary = [PSCustomObject]@{
    Total   = $findings.Count
    Passed  = @($findings | Where-Object Status -eq "PASS").Count
    Failed  = @($findings | Where-Object Status -eq "FAIL").Count
    Warning = @($findings | Where-Object Status -eq "WARNING").Count
    Unknown = @($findings | Where-Object Status -eq "UNKNOWN").Count
}

# Build structured report
$report = [PSCustomObject]@{
    Module           = "Windows Firewall"
    ModuleVersion    = "1.0.0"
    AuditTimestamp   = (Get-Date).ToString("o")
    Hostname         = $env:COMPUTERNAME
    CollectionErrors = $collectionErrors
    Summary          = $summary
    Profiles         = $profileDetails
    Connections      = $connections
    Findings         = $findings
}

# Export JSON
$projectRoot = Split-Path -Parent $PSScriptRoot
$reportDir = Join-Path $projectRoot "reports"

New-Item -Path $reportDir -ItemType Directory -Force |
    Out-Null

$reportPath = Join-Path $reportDir "firewall_audit.json"

$report |
    ConvertTo-Json -Depth 10 |
    Set-Content -Path $reportPath -Encoding UTF8

# Display results
$findings |
    Format-Table Profile, Check, Status, Severity -AutoSize

Write-Host "[+] Report saved: $reportPath" -ForegroundColor Green
