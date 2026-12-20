
# ==========================================
# WinSecAudit - Microsoft Defender Auditor
# Module Version: 1.0.0
# ==========================================

$ErrorActionPreference = "Stop"
$signatureMaxAgeHours = 48

Write-Host "[*] Auditing Microsoft Defender..." -ForegroundColor Cyan

# Reusable security assessment function
function New-Finding {
    param(
        [string]$Id,
        [string]$Check,
        $Actual,
        $Expected,
        [string]$Severity,
        [string]$Recommendation
    )

    $status = if ($null -eq $Actual) {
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
        Check          = $Check
        Actual         = $Actual
        Expected       = $Expected
        Status         = $status
        Severity       = $Severity
        Recommendation = $Recommendation
    }
}

$findings = @()
$signatureAge = $null
$runningMode = $null
$collectionError = $null
$defender = $null

try {
    # Collect Defender information
    $defender = Get-MpComputerStatus

    $runningMode = $defender.AMRunningMode

    if ($defender.AntivirusSignatureLastUpdated) {
        $signatureAge = [math]::Round(
            ((Get-Date) -
            $defender.AntivirusSignatureLastUpdated).TotalHours,
            2
        )
    }
}
catch {
    $collectionError = $_.Exception.Message
    Write-Warning "Unable to collect Defender status."
}

# Check whether Defender is in active mode
$modeStatus = if (-not $runningMode) {
    "UNKNOWN"
}
elseif ($runningMode -eq "Normal") {
    "PASS"
}
else {
    "WARNING"
}

$findings += [PSCustomObject]@{
    Id             = "DEF-001"
    Check          = "Defender Running Mode"
    Actual         = $runningMode
    Expected       = "Normal"
    Status         = $modeStatus
    Severity       = "High"
    Recommendation = "Verify the active antivirus provider."
}

# Define Defender security checks
$rules = @(
    @{
        Id = "DEF-002"
        Check = "Antivirus Protection"
        Property = "AntivirusEnabled"
        Severity = "Critical"
        Recommendation = "Verify that an approved antivirus is active."
    },
    @{
        Id = "DEF-003"
        Check = "Real-Time Protection"
        Property = "RealTimeProtectionEnabled"
        Severity = "Critical"
        Recommendation = "Review and enable real-time protection if appropriate."
    },
    @{
        Id = "DEF-004"
        Check = "Behavior Monitoring"
        Property = "BehaviorMonitorEnabled"
        Severity = "High"
        Recommendation = "Review Defender behavior monitoring settings."
    },
    @{
        Id = "DEF-005"
        Check = "Download Protection"
        Property = "IoavProtectionEnabled"
        Severity = "High"
        Recommendation = "Review scanning of downloaded files and attachments."
    },
    @{
        Id = "DEF-006"
        Check = "Network Inspection"
        Property = "NISEnabled"
        Severity = "Medium"
        Recommendation = "Review network inspection protection."
    },
    @{
        Id = "DEF-007"
        Check = "Tamper Protection"
        Property = "IsTamperProtected"
        Severity = "High"
        Recommendation = "Review tamper protection configuration."
    }
)

# Evaluate each security rule
foreach ($rule in $rules) {

    $actual = if ($null -ne $defender) {
        $defender.($rule.Property)
    }
    else {
        $null
    }

    $finding = New-Finding `
        -Id $rule.Id `
        -Check $rule.Check `
        -Actual $actual `
        -Expected $true `
        -Severity $rule.Severity `
        -Recommendation $rule.Recommendation

    # Avoid false failures when Defender is passive
    # or another antivirus provider may be active.
    if ($runningMode -ne "Normal") {
        $finding.Status = "UNKNOWN"
    }

    $findings += $finding
}

# Evaluate signature freshness
$signatureStatus = if (
    $null -eq $signatureAge -or
    $signatureAge -lt 0 -or
    $runningMode -ne "Normal"
) {
    "UNKNOWN"
}
elseif ($signatureAge -le $signatureMaxAgeHours) {
    "PASS"
}
else {
    "FAIL"
}

$findings += [PSCustomObject]@{
    Id             = "DEF-008"
    Check          = "Antivirus Signature Freshness"
    Actual         = $signatureAge
    Expected       = "Within $signatureMaxAgeHours hours"
    Status         = $signatureStatus
    Severity       = "High"
    Recommendation = "Review Defender security intelligence updates."
}

# Generate assessment summary
$summary = [PSCustomObject]@{
    Total   = $findings.Count
    Passed  = @($findings | Where-Object Status -eq "PASS").Count
    Failed  = @($findings | Where-Object Status -eq "FAIL").Count
    Warning = @($findings | Where-Object Status -eq "WARNING").Count
    Unknown = @($findings | Where-Object Status -eq "UNKNOWN").Count
}

# Build JSON report
$report = [PSCustomObject]@{
    Module          = "Microsoft Defender"
    ModuleVersion   = "1.0.0"
    AuditTimestamp  = (Get-Date).ToString("o")
    Hostname        = $env:COMPUTERNAME
    CollectionError = $collectionError
    Summary         = $summary
    Findings        = $findings
}

# Export report
$projectRoot = Split-Path -Parent $PSScriptRoot
$reportDir = Join-Path $projectRoot "reports"

New-Item -Path $reportDir -ItemType Directory -Force |
    Out-Null

$reportPath = Join-Path $reportDir "defender_audit.json"

$report |
    ConvertTo-Json -Depth 10 |
    Set-Content -Path $reportPath -Encoding UTF8

# Display results
$findings |
    Format-Table Id, Check, Status, Severity -AutoSize

Write-Host "[+] Report saved: $reportPath" -ForegroundColor Green
