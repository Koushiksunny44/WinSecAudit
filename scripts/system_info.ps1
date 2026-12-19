
# ==========================================
# WinSecAudit - System Information Collector
# Module Version: 1.0.0
# ==========================================

$ErrorActionPreference = "Stop"

Write-Host "[*] Collecting system information..." -ForegroundColor Cyan

try {
    # 1. Collect Windows system information
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cpu = Get-CimInstance -ClassName Win32_Processor

    # 2. Calculate memory usage
    $totalRAM = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $freeRAM = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    $usedRAM = [math]::Round(
        ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2
    )

    # 3. Calculate system uptime
    $uptime = (Get-Date) - $os.LastBootUpTime

    # 4. Collect storage information
    $disks = @(
        Get-CimInstance Win32_LogicalDisk -Filter "DriveType = 3" |
        ForEach-Object {
            [PSCustomObject]@{
                Drive       = $_.DeviceID
                FileSystem  = $_.FileSystem
                TotalGB     = [math]::Round($_.Size / 1GB, 2)
                FreeGB      = [math]::Round($_.FreeSpace / 1GB, 2)
                UsedPercent = if ($_.Size -gt 0) {
                    [math]::Round(
                        (1 - $_.FreeSpace / $_.Size) * 100, 2
                    )
                } else { $null }
            }
        }
    )

    # 5. Collect active IP-enabled network adapters
    $network = @(
        Get-CimInstance Win32_NetworkAdapterConfiguration |
        Where-Object { $_.IPEnabled -eq $true } |
        ForEach-Object {
            [PSCustomObject]@{
                Adapter    = $_.Description
                MACAddress = $_.MACAddress
                IPv4       = @(
                    $_.IPAddress | Where-Object {
                        $_ -match '^\d{1,3}(\.\d{1,3}){3}$'
                    }
                )
                DHCPEnabled = $_.DHCPEnabled
            }
        }
    )

    # 6. Build structured system information
    $systemInfo = [PSCustomObject]@{
        AuditTimestamp = (Get-Date).ToString("o")
        ModuleVersion  = "1.0.0"

        Device = @{
            Hostname     = $env:COMPUTERNAME
            Manufacturer = $computer.Manufacturer
            Model        = $computer.Model
            SystemType   = $computer.SystemType
        }

        OperatingSystem = @{
            Name         = $os.Caption
            Version      = $os.Version
            BuildNumber  = $os.BuildNumber
            Architecture = $os.OSArchitecture
        }

        Processor = @{
            Name              = @($cpu | ForEach-Object { $_.Name })
            Cores             = ($cpu | Measure-Object NumberOfCores -Sum).Sum
            LogicalProcessors = ($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum
        }

        Memory = @{
            TotalGB = $totalRAM
            FreeGB  = $freeRAM
            UsedGB  = $usedRAM
        }

        User = @{
            Username = $env:USERNAME
            Domain   = $computer.Domain
        }

        Availability = @{
            LastBootTime = $os.LastBootUpTime.ToString("o")
            UptimeHours  = [math]::Round($uptime.TotalHours, 2)
        }

        Storage = $disks
        Network = $network
    }

    # 7. Create the report directory
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $reportDir = Join-Path $projectRoot "reports"

    New-Item -Path $reportDir -ItemType Directory -Force |
        Out-Null

    # 8. Export results to JSON
    $reportPath = Join-Path $reportDir "system_info.json"

    $systemInfo |
        ConvertTo-Json -Depth 10 |
        Set-Content -Path $reportPath -Encoding UTF8

    # 9. Display execution summary
    Write-Host "[+] System information collected successfully." -ForegroundColor Green
    Write-Host "[+] Hostname: $env:COMPUTERNAME"
    Write-Host "[+] Operating System: $($os.Caption)"
    Write-Host "[+] Total RAM: $totalRAM GB"
    Write-Host "[+] Uptime: $([math]::Round($uptime.TotalHours, 2)) hours"
    Write-Host "[+] Report saved to: $reportPath" -ForegroundColor Green

}
catch {
    Write-Host "[-] Audit failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
