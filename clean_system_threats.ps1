# 🛡️ CyberShield — Active System threat Clean-up Utility
# This script scans individual running processes, flags rogue AI assistant executors/scrapers, and kills them instantly.
# Exempts all critical Windows OS operations for absolute stability.

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "     🛡️ CyberShield — System Guard Clean-up Daemon v1.2" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Checking active memory space for rogue AI agents, scrapers and monitors..." -ForegroundColor Yellow

# 1. Define whitelisted processes to prevent system crashes
$WhitelistedProcesses = @(
    "idle", "system", "registry", "smss", "csrss", "wininit", "services", "lsass", 
    "svchost", "explorer", "taskmgr", "winlogon", "spoolsv", "sihost", "fontdrvhost",
    "dwm", "ctfmon", "conhost", "cmd", "powershell", "code", "chrome", "firefox", "msedge"
)

# 2. Define blacklisted/suspicious AI assistant and mining executors
$BlacklistedPatterns = @(
    "ollama", "cursor-daemon", "interpreter", "keylogger", "xmrig", 
    "mining", "spyware", "stealth-agent", "adware", "malware"
)

# Get all running processes
$Processes = Get-Process -ErrorAction SilentlyContinue
$KilledCount = 0

foreach ($Proc in $Processes) {
    $ProcName = $Proc.ProcessName.ToLower()
    $ProcId = $Proc.Id
    
    # Skip whitelisted processes
    if ($WhitelistedProcesses -contains $ProcName) {
        continue
    }
    
    # Check for suspicious process patterns
    $IsThreat = $false
    foreach ($Pattern in $BlacklistedPatterns) {
        if ($ProcName -like "*$Pattern*") {
            $IsThreat = $true
            break
        }
    }
    
    # Deep scan: Check if Python is executing a background AI scraper
    if ($ProcName -eq "python" -or $ProcName -eq "node") {
        # Check command lines of Python/Node scripts to verify if they are running agent loops
        $CmdLine = (Get-CimInstance Win32_Process -Filter "ProcessId = $ProcId" -ErrorAction SilentlyContinue).CommandLine
        if ($CmdLine -and ($CmdLine -like "*agent*" -or $CmdLine -like "*scraper*" -or $CmdLine -like "*exploit*" -or $CmdLine -like "*hack*")) {
            # Ensure we do not accidentally kill our own running Flask app!
            if ($CmdLine -like "*app.py*") {
                continue
            }
            $IsThreat = $true
            Write-Host "🚨 SUSPICIOUS BACKGROUND SCRIPT DETECTED: PID $ProcId -> $CmdLine" -ForegroundColor Red
        }
    }
    
    # Kill the threat immediately if flagged
    if ($IsThreat) {
        Write-Host "🎯 Terminating threat: '$ProcName' (PID: $ProcId)..." -ForegroundColor Yellow
        try {
            Stop-Process -Id $ProcId -Force -ErrorAction Stop
            Write-Host "✅ Successfully terminated process '$ProcName'." -ForegroundColor Green
            $KilledCount++
        } catch {
            Write-Host "❌ Failed to terminate process. Access denied or process closed." -ForegroundColor DarkRed
        }
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
if ($KilledCount -eq 0) {
    Write-Host "🏆 Clean-up finished. No active threats or rogue AI scrapers found." -ForegroundColor Green
} else {
    Write-Host "🔒 Clean-up finished. Successfully neutralized $KilledCount threat(s)." -ForegroundColor Yellow
}
Write-Host "============================================================" -ForegroundColor Cyan
