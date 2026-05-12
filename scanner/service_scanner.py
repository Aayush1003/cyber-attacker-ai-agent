"""
Service Scanner Module
Detects Windows services, startup programs, and scheduled tasks.
"""

import psutil
import logging
import time
import subprocess
import json

logger = logging.getLogger(__name__)


def scan_services():
    """Scan Windows services for suspicious entries."""
    scan_start = time.time()
    services = []

    try:
        import wmi
        c = wmi.WMI()
        for svc in c.Win32_Service():
            svc_info = {
                "name": svc.Name,
                "display_name": svc.DisplayName,
                "state": svc.State,
                "start_mode": svc.StartMode,
                "path": svc.PathName or "N/A",
                "pid": svc.ProcessId or 0,
                "description": svc.Description or "",
                "risk_level": "safe",
            }
            path_lower = (svc.PathName or "").lower()
            name_lower = svc.Name.lower()

            ai_keywords = ["claude", "anthropic", "openai", "copilot", "gemini",
                          "ollama", "cursor", "windsurf", "codeium"]
            for kw in ai_keywords:
                if kw in name_lower or kw in path_lower:
                    svc_info["risk_level"] = "medium"
                    svc_info["category"] = "ai_agent"
                    break

            services.append(svc_info)
    except ImportError:
        logger.warning("WMI not available for service scanning")
    except Exception as e:
        logger.error(f"Service scan failed: {e}")

    return {
        "scan_time": round(time.time() - scan_start, 2),
        "total_services": len(services),
        "services": services,
        "running": sum(1 for s in services if s["state"] == "Running"),
        "stopped": sum(1 for s in services if s["state"] == "Stopped"),
    }


def scan_startup_programs():
    """Scan startup programs from registry and startup folders."""
    scan_start = time.time()
    programs = []

    try:
        import winreg
        startup_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]

        for hive, key_path in startup_keys:
            try:
                key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        programs.append({
                            "name": name,
                            "command": value,
                            "source": key_path,
                            "hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM",
                            "risk_level": "safe",
                        })
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except Exception:
                continue
    except ImportError:
        logger.warning("winreg not available")

    return {
        "scan_time": round(time.time() - scan_start, 2),
        "total_programs": len(programs),
        "programs": programs,
    }


def get_system_info():
    """Get system information summary."""
    boot_time = psutil.boot_time()
    cpu_freq = psutil.cpu_freq()
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    return {
        "cpu_count": psutil.cpu_count(),
        "cpu_percent": psutil.cpu_percent(interval=0.5),
        "cpu_freq": round(cpu_freq.current, 0) if cpu_freq else 0,
        "memory_total_gb": round(mem.total / (1024**3), 2),
        "memory_used_gb": round(mem.used / (1024**3), 2),
        "memory_percent": mem.percent,
        "disk_total_gb": round(disk.total / (1024**3), 2),
        "disk_used_gb": round(disk.used / (1024**3), 2),
        "disk_percent": disk.percent,
        "boot_time": boot_time,
        "users": [u.name for u in psutil.users()],
    }
