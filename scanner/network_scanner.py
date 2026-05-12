"""
Network Scanner Module
Monitors all active network connections and identifies suspicious ones.
"""

import psutil
import socket
import logging
import time

logger = logging.getLogger(__name__)

SUSPICIOUS_PORTS = {
    4444: "Metasploit", 5555: "Backdoor", 6666: "IRC botnet",
    6667: "IRC botnet", 31337: "Back Orifice", 12345: "NetBus",
    27374: "SubSeven", 9050: "Tor SOCKS", 9051: "Tor control",
    1337: "Hacker port",
}

AI_SERVICE_DOMAINS = {
    "anthropic": "Anthropic (Claude)", "openai": "OpenAI (ChatGPT)",
    "claude.ai": "Claude Web", "copilot": "Microsoft Copilot",
    "gemini": "Google Gemini", "huggingface": "Hugging Face",
    "groq": "Groq AI", "mistral": "Mistral AI", "cohere": "Cohere AI",
    "perplexity": "Perplexity AI", "together.ai": "Together AI",
}


def get_process_name(pid):
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Unknown"


def resolve_address(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def scan_connections():
    scan_start = time.time()
    connections = []
    ai_connections = []
    suspicious_connections = []

    for conn in psutil.net_connections(kind='all'):
        try:
            conn_info = {
                "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                "local_port": conn.laddr.port if conn.laddr else 0,
                "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                "remote_ip": conn.raddr.ip if conn.raddr else "N/A",
                "remote_port": conn.raddr.port if conn.raddr else 0,
                "status": conn.status,
                "pid": conn.pid or 0,
                "process_name": get_process_name(conn.pid) if conn.pid else "System",
                "risk_level": "safe",
                "risk_reasons": [],
                "is_ai_connection": False,
                "ai_service": None,
                "hostname": None,
            }

            if conn.raddr:
                rport = conn.raddr.port
                if rport in SUSPICIOUS_PORTS:
                    conn_info["risk_level"] = "critical"
                    conn_info["risk_reasons"].append(f"Suspicious port {rport}: {SUSPICIOUS_PORTS[rport]}")
                    suspicious_connections.append(conn_info)

                hostname = resolve_address(conn.raddr.ip)
                if hostname:
                    conn_info["hostname"] = hostname
                    for pattern, svc in AI_SERVICE_DOMAINS.items():
                        if pattern in hostname.lower():
                            conn_info["is_ai_connection"] = True
                            conn_info["ai_service"] = svc
                            conn_info["risk_level"] = "medium"
                            conn_info["risk_reasons"].append(f"AI service: {svc}")
                            ai_connections.append(conn_info)
                            break

            connections.append(conn_info)
        except Exception:
            continue

    scan_duration = round(time.time() - scan_start, 2)
    risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "safe": 4}
    connections.sort(key=lambda x: risk_order.get(x["risk_level"], 5))

    return {
        "scan_time": scan_duration,
        "total_connections": len(connections),
        "connections": connections,
        "ai_connections": ai_connections,
        "suspicious_connections": suspicious_connections,
        "summary": {
            "total": len(connections),
            "established": sum(1 for c in connections if c["status"] == "ESTABLISHED"),
            "listening": sum(1 for c in connections if c["status"] == "LISTEN"),
            "ai_connections_count": len(ai_connections),
            "suspicious_count": len(suspicious_connections),
        }
    }
