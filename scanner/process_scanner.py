"""
Process Scanner Module
Detects all running processes including hidden ones that may not appear in Task Manager.
Uses multiple enumeration methods (psutil, WMI, Win32 API) and cross-references them.
"""

import psutil
import time
import os
import ctypes
import logging

logger = logging.getLogger(__name__)

# Known AI agent process names and patterns
AI_AGENT_SIGNATURES = {
    # Claude / Anthropic
    "claude": {"name": "Claude Desktop", "vendor": "Anthropic", "risk": "medium"},
    "claude.exe": {"name": "Claude Desktop", "vendor": "Anthropic", "risk": "medium"},
    "anthropic": {"name": "Anthropic Service", "vendor": "Anthropic", "risk": "medium"},
    
    # OpenAI / ChatGPT
    "chatgpt": {"name": "ChatGPT Desktop", "vendor": "OpenAI", "risk": "medium"},
    "chatgpt.exe": {"name": "ChatGPT Desktop", "vendor": "OpenAI", "risk": "medium"},
    "openai": {"name": "OpenAI Service", "vendor": "OpenAI", "risk": "medium"},
    
    # Microsoft Copilot
    "copilot": {"name": "Microsoft Copilot", "vendor": "Microsoft", "risk": "low"},
    "microsoft.copilot": {"name": "Microsoft Copilot", "vendor": "Microsoft", "risk": "low"},
    "ai.exe": {"name": "AI Assistant", "vendor": "Unknown", "risk": "high"},
    
    # GitHub Copilot
    "copilot-agent": {"name": "GitHub Copilot Agent", "vendor": "GitHub", "risk": "low"},
    
    # Google Gemini
    "gemini": {"name": "Google Gemini", "vendor": "Google", "risk": "medium"},
    
    # Cursor AI
    "cursor": {"name": "Cursor AI Editor", "vendor": "Cursor", "risk": "medium"},
    "cursor.exe": {"name": "Cursor AI Editor", "vendor": "Cursor", "risk": "medium"},
    
    # Windsurf / Codeium
    "windsurf": {"name": "Windsurf AI", "vendor": "Codeium", "risk": "medium"},
    "windsurf.exe": {"name": "Windsurf AI", "vendor": "Codeium", "risk": "medium"},
    "codeium": {"name": "Codeium", "vendor": "Codeium", "risk": "medium"},
    
    # General AI/ML processes
    "ollama": {"name": "Ollama (Local LLM)", "vendor": "Ollama", "risk": "low"},
    "ollama.exe": {"name": "Ollama (Local LLM)", "vendor": "Ollama", "risk": "low"},
    "lmstudio": {"name": "LM Studio", "vendor": "LM Studio", "risk": "low"},
    
    # Automation / RPA bots
    "autohotkey": {"name": "AutoHotkey Script", "vendor": "AutoHotkey", "risk": "high"},
    "ahk": {"name": "AutoHotkey Script", "vendor": "AutoHotkey", "risk": "high"},
    "selenium": {"name": "Selenium WebDriver", "vendor": "Selenium", "risk": "high"},
    "puppeteer": {"name": "Puppeteer Browser", "vendor": "Google", "risk": "high"},
}

# Suspicious process patterns
SUSPICIOUS_PATTERNS = [
    "keylog", "spy", "monitor", "capture", "record", "inject",
    "hook", "sniff", "backdoor", "trojan", "rat", "miner",
    "cryptonight", "xmrig", "cgminer", "bfgminer",
    "stealer", "grabber", "dump", "exfil",
]

# Known legitimate system processes
SYSTEM_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
    "dwm.exe", "explorer.exe", "taskhostw.exe", "runtimebroker.exe",
    "searchhost.exe", "startmenuexperiencehost.exe", "textinputhost.exe",
    "shellexperiencehost.exe", "applicationframehost.exe", "systemsettings.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe",
    "ctfmon.exe", "conhost.exe", "dllhost.exe", "sihost.exe",
    "fontdrvhost.exe", "lsaiso.exe", "msdtc.exe", "spoolsv.exe",
    "wlanext.exe", "dashost.exe", "wmiprvse.exe",
    "searchindexer.exe", "searchprotocolhost.exe",
    "audiodg.exe", "igfxem.exe", "igfxhk.exe",
}


def get_all_processes_psutil():
    """Get all processes using psutil library."""
    processes = {}
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent',
                                      'memory_percent', 'status', 'create_time',
                                      'exe', 'cmdline', 'ppid']):
        try:
            info = proc.info
            pid = info['pid']
            processes[pid] = {
                "pid": pid,
                "name": info.get('name', 'Unknown'),
                "username": info.get('username', 'N/A'),
                "cpu_percent": info.get('cpu_percent', 0) or 0,
                "memory_percent": round(info.get('memory_percent', 0) or 0, 2),
                "status": info.get('status', 'unknown'),
                "create_time": info.get('create_time', 0),
                "exe_path": info.get('exe', 'N/A') or 'N/A',
                "cmdline": ' '.join(info.get('cmdline') or []),
                "ppid": info.get('ppid', 0),
                "source": "psutil",
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def get_all_processes_wmi():
    """Get all processes using WMI (Windows Management Instrumentation)."""
    processes = {}
    try:
        import wmi
        c = wmi.WMI()
        for proc in c.Win32_Process():
            pid = proc.ProcessId
            processes[pid] = {
                "pid": pid,
                "name": proc.Name or "Unknown",
                "username": "N/A",
                "cpu_percent": 0,
                "memory_percent": 0,
                "status": "running",
                "create_time": 0,
                "exe_path": proc.ExecutablePath or "N/A",
                "cmdline": proc.CommandLine or "",
                "ppid": proc.ParentProcessId or 0,
                "source": "wmi",
            }
            # Try to get owner
            try:
                owner = proc.GetOwner()
                if owner[0] == 0:
                    processes[pid]["username"] = f"{owner[1]}\\{owner[2]}" if owner[1] else owner[2]
            except Exception:
                pass
    except ImportError:
        logger.warning("WMI module not available. Install with: pip install wmi")
    except Exception as e:
        logger.error(f"WMI enumeration failed: {e}")
    return processes


def get_all_processes_win32():
    """Get all processes using Win32 API (ctypes) for deeper enumeration."""
    processes = {}
    try:
        import ctypes
        from ctypes import wintypes

        # Constants
        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_char * 260),
            ]

        kernel32 = ctypes.windll.kernel32
        snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)

        if snapshot == INVALID_HANDLE_VALUE:
            return processes

        pe32 = PROCESSENTRY32()
        pe32.dwSize = ctypes.sizeof(PROCESSENTRY32)

        if kernel32.Process32First(snapshot, ctypes.byref(pe32)):
            while True:
                pid = pe32.th32ProcessID
                name = pe32.szExeFile.decode('utf-8', errors='ignore')
                processes[pid] = {
                    "pid": pid,
                    "name": name,
                    "username": "N/A",
                    "cpu_percent": 0,
                    "memory_percent": 0,
                    "status": "running",
                    "create_time": 0,
                    "exe_path": "N/A",
                    "cmdline": "",
                    "ppid": pe32.th32ParentProcessID,
                    "source": "win32api",
                    "thread_count": pe32.cntThreads,
                }
                if not kernel32.Process32Next(snapshot, ctypes.byref(pe32)):
                    break

        kernel32.CloseHandle(snapshot)
    except Exception as e:
        logger.error(f"Win32 API enumeration failed: {e}")
    return processes


def detect_hidden_processes(psutil_procs, wmi_procs, win32_procs):
    """
    Cross-reference process lists from different sources.
    Processes found in one method but not in psutil are potentially hidden.
    """
    hidden = []
    psutil_pids = set(psutil_procs.keys())
    all_pids = set()
    all_pids.update(wmi_procs.keys())
    all_pids.update(win32_procs.keys())

    for pid in all_pids:
        if pid not in psutil_pids and pid > 4:  # Skip System and Idle
            proc_info = wmi_procs.get(pid) or win32_procs.get(pid)
            if proc_info:
                proc_info["hidden"] = True
                proc_info["detection_method"] = "cross-reference"
                proc_info["risk_level"] = "critical"
                proc_info["risk_reason"] = "Process not visible in standard enumeration"
                hidden.append(proc_info)

    return hidden


def classify_process(proc_info):
    """Classify a process and assign risk levels."""
    name = (proc_info.get("name", "") or "").lower()
    exe_path = (proc_info.get("exe_path", "") or "").lower()
    cmdline = (proc_info.get("cmdline", "") or "").lower()
    
    result = {
        **proc_info,
        "category": "system",
        "risk_level": "safe",
        "risk_score": 0,
        "risk_reasons": [],
        "is_ai_agent": False,
        "ai_info": None,
        "hidden": proc_info.get("hidden", False),
    }

    # Check if it's a known AI agent
    for sig_key, sig_info in AI_AGENT_SIGNATURES.items():
        if sig_key in name or sig_key in exe_path or sig_key in cmdline:
            result["is_ai_agent"] = True
            result["ai_info"] = sig_info
            result["category"] = "ai_agent"
            result["risk_level"] = sig_info["risk"]
            result["risk_score"] += 40
            result["risk_reasons"].append(f"Identified as AI agent: {sig_info['name']} by {sig_info['vendor']}")
            break

    # Check for suspicious patterns
    for pattern in SUSPICIOUS_PATTERNS:
        if pattern in name or pattern in exe_path or pattern in cmdline:
            result["category"] = "suspicious"
            result["risk_level"] = "critical"
            result["risk_score"] += 80
            result["risk_reasons"].append(f"Matches suspicious pattern: '{pattern}'")

    # Check if it's a known system process
    if name in SYSTEM_PROCESSES:
        result["category"] = "system"
        if result["risk_score"] == 0:
            result["risk_level"] = "safe"

    # Additional risk factors
    if proc_info.get("cpu_percent", 0) > 50:
        result["risk_score"] += 20
        result["risk_reasons"].append(f"High CPU usage: {proc_info['cpu_percent']}%")

    if proc_info.get("memory_percent", 0) > 10:
        result["risk_score"] += 10
        result["risk_reasons"].append(f"High memory usage: {proc_info['memory_percent']}%")

    if exe_path == "n/a" or exe_path == "" or exe_path is None:
        result["risk_score"] += 15
        result["risk_reasons"].append("No executable path (potential injection)")

    if proc_info.get("hidden", False):
        result["risk_score"] += 90
        result["risk_reasons"].append("HIDDEN: Not visible in standard process listing")
        result["risk_level"] = "critical"

    # Normalize risk level based on score
    if result["risk_score"] >= 70:
        result["risk_level"] = "critical"
    elif result["risk_score"] >= 40:
        result["risk_level"] = "high"
    elif result["risk_score"] >= 20:
        result["risk_level"] = "medium"
    elif result["risk_score"] > 0 and result["risk_level"] == "safe":
        result["risk_level"] = "low"

    # Set category if not already set
    if result["category"] == "system" and name not in SYSTEM_PROCESSES and not result["is_ai_agent"]:
        result["category"] = "application"

    return result


def full_scan():
    """Perform a comprehensive system scan using all available methods."""
    scan_start = time.time()

    # Collect processes from all sources
    psutil_procs = get_all_processes_psutil()
    wmi_procs = get_all_processes_wmi()
    win32_procs = get_all_processes_win32()

    # Detect hidden processes
    hidden_procs = detect_hidden_processes(psutil_procs, wmi_procs, win32_procs)

    # Merge all processes (psutil as primary, supplement with others)
    all_processes = {}
    for pid, proc in psutil_procs.items():
        all_processes[pid] = proc

    # Add any WMI-only or Win32-only processes
    for pid, proc in wmi_procs.items():
        if pid not in all_processes:
            all_processes[pid] = proc

    for pid, proc in win32_procs.items():
        if pid not in all_processes:
            all_processes[pid] = proc

    # Mark hidden processes
    for hp in hidden_procs:
        pid = hp["pid"]
        if pid in all_processes:
            all_processes[pid]["hidden"] = True

    # Classify all processes
    classified = []
    ai_agents_found = []
    suspicious_found = []
    hidden_found = []

    for pid, proc in all_processes.items():
        classified_proc = classify_process(proc)
        classified.append(classified_proc)

        if classified_proc["is_ai_agent"]:
            ai_agents_found.append(classified_proc)
        if classified_proc["category"] == "suspicious":
            suspicious_found.append(classified_proc)
        if classified_proc.get("hidden", False):
            hidden_found.append(classified_proc)

    # Sort by risk score descending
    classified.sort(key=lambda x: x["risk_score"], reverse=True)

    scan_duration = round(time.time() - scan_start, 2)

    return {
        "scan_time": scan_duration,
        "total_processes": len(classified),
        "processes": classified,
        "ai_agents": ai_agents_found,
        "suspicious": suspicious_found,
        "hidden": hidden_found,
        "sources": {
            "psutil": len(psutil_procs),
            "wmi": len(wmi_procs),
            "win32": len(win32_procs),
        },
        "summary": {
            "total": len(classified),
            "ai_agents_count": len(ai_agents_found),
            "suspicious_count": len(suspicious_found),
            "hidden_count": len(hidden_found),
            "safe_count": sum(1 for p in classified if p["risk_level"] == "safe"),
            "low_risk_count": sum(1 for p in classified if p["risk_level"] == "low"),
            "medium_risk_count": sum(1 for p in classified if p["risk_level"] == "medium"),
            "high_risk_count": sum(1 for p in classified if p["risk_level"] == "high"),
            "critical_count": sum(1 for p in classified if p["risk_level"] == "critical"),
        }
    }


def kill_process(pid):
    """
    Safely terminate a process by PID.
    First tries soft terminate, then escalates to force-kill if it persists.
    """
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        
        # Prevent auto-killing ourselves or vital system processes
        if pid == os.getpid():
            return False, "Cannot terminate the security scanner process itself"
        if pid <= 4:
            return False, "Cannot terminate critical system system/idle processes"
        if name.lower() in ["explorer.exe", "svchost.exe", "lsass.exe", "services.exe"]:
            return False, f"Cannot terminate essential Windows system process: {name}"

        proc.terminate()
        # Wait up to 1 second for graceful shutdown
        gone, alive = psutil.wait_procs([proc], timeout=1.0)
        if alive:
            proc.kill() # Force kill if still alive
            
        return True, f"Successfully terminated process '{name}' (PID {pid})"
    except psutil.NoSuchProcess:
        return False, f"Process with PID {pid} is no longer running"
    except psutil.AccessDenied:
        return False, f"Access Denied: Run as Administrator to terminate PID {pid}"
    except Exception as e:
        return False, f"Failed to terminate process: {str(e)}"
