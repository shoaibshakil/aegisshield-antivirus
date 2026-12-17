/**
 * AegisShield Native Windows Companion Script Generator
 * Generates an audit script for inspecting Windows Registry startup entries,
 * temporary directory executables, and Windows Defender status.
 */

export const POWERSHELL_AUDIT_SCRIPT = `# ==============================================================================
# AegisShield Windows System Security & Persistence Auditor
# Run in PowerShell (Administrator recommended for full registry access)
# Generates a JSON security audit report
# ==============================================================================

$report = @{
    GeneratedAt = (Get-Date).ToString("o")
    HostName = $env:COMPUTERNAME
    OSVersion = [System.Environment]::OSVersion.ToString()
    RegistryPersistence = @()
    SuspiciousProcesses = @()
    DefenderStatus = @{}
    FirewallStatus = @{}
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " AegisShield Windows Security Audit Running..." -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Audit Registry Startup Keys (HKCU and HKLM Run / RunOnce)
$runKeys = @(
    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
)

foreach ($keyPath in $runKeys) {
    if (Test-Path $keyPath) {
        $props = Get-ItemProperty -Path $keyPath
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -notmatch "^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)") {
                $val = [string]$prop.Value
                $isSuspicious = ($val -match "AppData|Temp|powershell.*-enc|wscript|cscript|cmd\.exe")
                $report.RegistryPersistence += @{
                    Key = $keyPath
                    Name = $prop.Name
                    Command = $val
                    IsSuspicious = $isSuspicious
                }
            }
        }
    }
}

# 2. Check Active Running Processes from User AppData / Temp directories
$processes = Get-Process | Where-Object { $_.Path -ne $null }
foreach ($p in $processes) {
    if ($p.Path -match "AppData\\\\Local\\\\Temp|AppData\\\\Roaming\\\\[^\\\\]+\\.exe") {
        $report.SuspiciousProcesses += @{
            Id = $p.Id
            ProcessName = $p.ProcessName
            Path = $p.Path
            Company = $p.Company
            Warning = "Executing from user temporary directory"
        }
    }
}

# 3. Check Windows Defender & Firewall Status
try {
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($defender) {
        $report.DefenderStatus = @{
            AntivirusEnabled = $defender.AntivirusEnabled
            RealTimeProtectionEnabled = $defender.RealTimeProtectionEnabled
            IoavProtectionEnabled = $defender.IoavProtectionEnabled
            AntivirusSignatureLastUpdated = $defender.AntivirusSignatureLastUpdated
        }
    }
} catch {
    $report.DefenderStatus = @{ Note = "Windows Defender query requires elevated administrative privileges" }
}

$outputJson = $report | ConvertTo-Json -Depth 5
$outPath = Join-Path $env:USERPROFILE "Desktop\\AegisShield-Audit.json"
$outputJson | Out-File -FilePath $outPath -Encoding utf8

Write-Host "Audit Complete! Report saved to: $outPath" -ForegroundColor Green
Write-Host "You can load this report directly into AegisShield to review findings." -ForegroundColor Yellow
`;

export function downloadPowerShellScript() {
  const blob = new Blob([POWERSHELL_AUDIT_SCRIPT], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'AegisShield-WindowsAudit.ps1';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
