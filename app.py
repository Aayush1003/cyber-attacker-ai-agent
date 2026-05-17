"""
CyberShield - AI & Hidden Process Detector
Main Flask application serving the security dashboard.
"""

from flask import Flask, jsonify, send_from_directory, request
import logging
import os
import threading
import time
from datetime import datetime

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder='static', static_url_path='')

# Advanced In-Memory Security Shield States
ip_requests = {}
rate_limit_lock = threading.Lock()

@app.before_request
def security_shield_middleware():
    """Advanced Security Guard Middleware.
    Blocks AI bots (like Claude Mythos, GPTBot), defends against CSRF attacks,
    validates headers, and enforces active rate-limiting.
    """
    # 1. AI Crawlers & Scrapers User-Agent Block
    ua = request.headers.get('User-Agent', '').strip()
    
    # Block list containing known AI scrapers, head-less bots, and attack models
    blocked_agents = [
        "claudebot", "mythos", "gptbot", "chatgpt", "chatgpt-user", "googlebot",
        "python-requests", "curl", "wget", "headless", "puppeteer", "selenium",
        "playwright", "crawler", "scraper", "spider", "shodan", "censys", "nmap"
    ]
    
    ua_lower = ua.lower()
    if not ua:
        logger.warning(f"[SECURITY ALERT] Blocked request from {request.remote_addr} - Missing User-Agent header")
        return jsonify({"status": "blocked", "message": "Access Denied: Missing User-Agent header is suspicious."}), 403
        
    for blocked in blocked_agents:
        if blocked in ua_lower:
            logger.warning(f"[SECURITY ALERT] Blocked malicious agent from {request.remote_addr} - Detected User-Agent signature: '{ua}'")
            return jsonify({
                "status": "blocked", 
                "message": "Access Denied: AI Scrapers, Botnets, and unauthorized crawlers (Claude Mythos, GPTBot, Scrapers) are strictly blocked by CyberShield."
            }), 403

    # 2. Strict Cross-Origin & CSRF Shield for modifying actions
    if request.method in ['POST', 'DELETE', 'PUT']:
        origin = request.headers.get('Origin', '')
        referer = request.headers.get('Referer', '')
        host = request.headers.get('Host', '')
        
        # Verify Origin or Referer matches our own Host to block CSRF exploits
        if origin:
            # Strip http:// or https:// to compare host
            origin_host = origin.replace('http://', '').replace('https://', '')
            if origin_host != host and not host.startswith(origin_host):
                logger.warning(f"[SECURITY ALERT] Blocked CSRF/Cross-Origin vector from {request.remote_addr} - Origin: '{origin}', Host: '{host}'")
                return jsonify({"status": "blocked", "message": "Access Denied: Cross-Origin request disallowed for administrative actions."}), 403
        elif referer:
            referer_host = referer.replace('http://', '').replace('https://', '').split('/')[0]
            if referer_host != host and not host.startswith(referer_host):
                logger.warning(f"[SECURITY ALERT] Blocked CSRF Referer mismatch from {request.remote_addr} - Referer: '{referer}', Host: '{host}'")
                return jsonify({"status": "blocked", "message": "Access Denied: Referer verification failed."}), 403
        else:
            # Request has no Origin nor Referer, block state-changing calls from unknown environments
            logger.warning(f"[SECURITY ALERT] Blocked request lacking Origin/Referer header on state-changing method from {request.remote_addr}")
            return jsonify({"status": "blocked", "message": "Access Denied: State-changing requests must supply valid Origin headers."}), 403

    # 3. Dynamic IP-based Rate Limiter (Defeats automated brute-forcers)
    client_ip = request.remote_addr
    now = time.time()
    
    with rate_limit_lock:
        if client_ip not in ip_requests:
            ip_requests[client_ip] = []
        
        # Keep only requests within the last 60 seconds
        ip_requests[client_ip] = [t for t in ip_requests[client_ip] if now - t < 60]
        
        # Limit to 60 requests per minute
        if len(ip_requests[client_ip]) >= 60:
            logger.warning(f"[SECURITY ALERT] Rate-limit exceeded for IP {client_ip}")
            return jsonify({"status": "blocked", "message": "Access Denied: Rate limit exceeded (Max 60 req/min). Please slow down."}), 429
            
        ip_requests[client_ip].append(now)


@app.route('/robots.txt')
def serve_robots():
    """Hardened robots.txt directive to lock out AI indexers."""
    return "User-agent: *\nDisallow: /\n", 200, {'Content-Type': 'text/plain'}


# Global Shield Watchdog State (Thread-Safe)
shield_active = False
shield_blocklist = {"unauthorized-agent.exe", "keylogger.exe", "xmrig.exe", "miner.exe", "ai-attacker.exe", "virus.exe"}
shield_events = []
shield_lock = threading.Lock()


def start_watchdog():
    """Starts the background thread that auto-kills blocked processes."""
    def watchdog_loop():
        global shield_active, shield_blocklist, shield_events
        logger.info("[SHIELD] Active Watchdog background thread started.")
        while True:
            try:
                if shield_active:
                    with shield_lock:
                        current_blocklist = list(shield_blocklist)
                    
                    import psutil
                    from scanner.process_scanner import kill_process
                    
                    for proc in psutil.process_iter(['pid', 'name']):
                        try:
                            pid = proc.info['pid']
                            name = proc.info['name']
                            if not name:
                                continue
                            
                            # Case-insensitive blocklist check
                            matched = False
                            for blocked in current_blocklist:
                                if blocked.lower() == name.lower() or (blocked.lower() in name.lower() and blocked.lower().endswith('.exe')):
                                    matched = True
                                    break
                            
                            if matched:
                                # Shield Auto-Kill!
                                success, msg = kill_process(pid)
                                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                event = {
                                    "timestamp": timestamp,
                                    "pid": pid,
                                    "name": name,
                                    "status": "Blocked & Killed" if success else "Block Triggered (Failed to Kill)",
                                    "message": msg
                                }
                                with shield_lock:
                                    shield_events.insert(0, event)
                                    if len(shield_events) > 100:
                                        shield_events.pop()
                                logger.warning(f"[SHIELD] Active Watchdog auto-killed matching process: {name} (PID {pid}) - {msg}")
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
                time.sleep(3.0)
            except Exception as e:
                logger.error(f"[SHIELD] Watchdog loop error: {e}")
                time.sleep(5.0)

    t = threading.Thread(target=watchdog_loop, daemon=True)
    t.start()


@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/api/scan/processes')
def scan_processes():
    """Full process scan endpoint."""
    try:
        from scanner.process_scanner import full_scan
        result = full_scan()
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        logger.error(f"Process scan failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/process/kill', methods=['POST'])
def kill_process_endpoint():
    """Terminates a process by PID."""
    try:
        data = request.json or {}
        pid = data.get('pid')
        if not pid:
            return jsonify({"status": "error", "message": "PID is required"}), 400
        
        from scanner.process_scanner import kill_process
        success, message = kill_process(pid)
        if success:
            return jsonify({"status": "success", "message": message})
        else:
            return jsonify({"status": "error", "message": message}), 400
    except Exception as e:
        logger.error(f"Process kill failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/shield/status', methods=['GET', 'POST'])
def shield_status():
    """Get or toggle the active protection watchdog status."""
    global shield_active
    if request.method == 'POST':
        data = request.json or {}
        active = data.get('active')
        if active is not None:
            shield_active = bool(active)
            logger.info(f"[SHIELD] Active protection status changed to: {shield_active}")
    return jsonify({
        "status": "success",
        "active": shield_active,
        "blocklist_count": len(shield_blocklist)
    })


@app.route('/api/shield/blocklist', methods=['GET', 'POST', 'DELETE'])
def shield_blocklist_endpoint():
    """Manage the process shield blocklist."""
    global shield_blocklist
    data = request.json or {}
    
    if request.method == 'POST':
        name = data.get('name')
        if name:
            name_clean = str(name).strip()
            if name_clean:
                with shield_lock:
                    shield_blocklist.add(name_clean)
                logger.info(f"[SHIELD] Added '{name_clean}' to blocklist")
                return jsonify({"status": "success", "message": f"Added '{name_clean}' to blocklist", "blocklist": list(shield_blocklist)})
        return jsonify({"status": "error", "message": "Valid process name is required"}), 400
        
    elif request.method == 'DELETE':
        name = data.get('name')
        if name:
            name_clean = str(name).strip()
            with shield_lock:
                if name_clean in shield_blocklist:
                    shield_blocklist.remove(name_clean)
                    logger.info(f"[SHIELD] Removed '{name_clean}' from blocklist")
                    return jsonify({"status": "success", "message": f"Removed '{name_clean}' from blocklist", "blocklist": list(shield_blocklist)})
            return jsonify({"status": "error", "message": f"'{name_clean}' not found in blocklist"}), 404
        return jsonify({"status": "error", "message": "Process name is required"}), 400
        
    else: # GET
        with shield_lock:
            current_list = list(shield_blocklist)
        return jsonify({"status": "success", "blocklist": current_list})


@app.route('/api/shield/events', methods=['GET', 'POST'])
def shield_events_endpoint():
    """Fetch or clear watchdog auto-kill events."""
    global shield_events
    if request.method == 'POST':
        with shield_lock:
            shield_events.clear()
        return jsonify({"status": "success", "message": "Shield event log cleared"})
    
    with shield_lock:
        events_copy = list(shield_events)
    return jsonify({"status": "success", "events": events_copy})


@app.route('/api/scan/network')
def scan_network():
    """Network connection scan endpoint."""
    try:
        from scanner.network_scanner import scan_connections
        result = scan_connections()
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        logger.error(f"Network scan failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/scan/services')
def scan_services():
    """Windows services scan endpoint."""
    try:
        from scanner.service_scanner import scan_services as svc_scan
        result = svc_scan()
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        logger.error(f"Service scan failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/scan/startup')
def scan_startup():
    """Startup programs scan endpoint."""
    try:
        from scanner.service_scanner import scan_startup_programs
        result = scan_startup_programs()
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        logger.error(f"Startup scan failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/system/info')
def system_info():
    """System information endpoint."""
    try:
        from scanner.service_scanner import get_system_info
        result = get_system_info()
        return jsonify({"status": "success", "data": result})
    except Exception as e:
        logger.error(f"System info failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/scan/full')
def full_scan_all():
    """Run all scans at once."""
    try:
        from scanner.process_scanner import full_scan
        from scanner.network_scanner import scan_connections
        from scanner.service_scanner import scan_services as svc_scan, scan_startup_programs, get_system_info

        return jsonify({
            "status": "success",
            "data": {
                "processes": full_scan(),
                "network": scan_connections(),
                "services": svc_scan(),
                "startup": scan_startup_programs(),
                "system": get_system_info(),
            }
        })
    except Exception as e:
        logger.error(f"Full scan failed: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/vuln/scan', methods=['POST'])
def scan_vulnerabilities():
    """Vulnerability and Bug Bounty Scanner.
    Statically analyzes local files for secrets/exploits, or audits remote URL headers.
    """
    import os
    import re
    import urllib.request
    
    data = request.json or {}
    target_path = data.get('target_path', '').strip()
    target_url = data.get('target_url', '').strip()
    
    findings = []
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": 0
    }
    
    # 1. Local Directory Scanner (Static Application Security Testing - SAST)
    if target_path:
        if not os.path.exists(target_path):
            return jsonify({"status": "error", "message": f"Target path '{target_path}' does not exist."}), 400
        
        # Define SAST scanning patterns
        rules = [
            {
                "id": "SEC-SECRET",
                "name": "Hardcoded Secret / API Token",
                "severity": "critical",
                "pattern": r'(?i)(aws_access_key|aws_secret|slack_token|api_key|private_key|client_secret|db_password|db_pass|access_token)\s*[:=]\s*[\'"][a-zA-Z0-9_\-\.\+/~]{16,}[\'"]',
                "description": "Exposed credentials or security keys detected in source code. This makes the system susceptible to complete unauthorized hijack.",
                "remediation": "Move secrets to an environment configuration file (.env) or use a secure secrets manager (AWS Secrets Manager, HashiCorp Vault)."
            },
            {
                "id": "SEC-SQLI",
                "name": "Potential SQL Injection Vector",
                "severity": "high",
                "pattern": r'(?i)(\.execute\(\s*[\'"][^\'"]*%\s*[\'"]\s*\+.*|\.execute\(\s*[\'"][^\'"]*\+\s*\w+.*|\.execute\(\s*f[\'"][^\'"]*\{\w+\}.*|select\s+.+\s+from\s+.+\s+where\s+.+\s*\+\s*\w+|execute\s*\(\s*[\'"].*\+\s*\w+)',
                "description": "Constructing SQL queries by concatenating user inputs allows attackers to execute arbitrary database queries (SQLi).",
                "remediation": "Always use parameterized queries or Prepared Statements (e.g., execute('SELECT * FROM users WHERE id = %s', (user_id,)))."
            },
            {
                "id": "SEC-CMD-INJ",
                "name": "Command Injection / Insecure Subprocess Execution",
                "severity": "critical",
                "pattern": r'(?i)(subprocess\.(run|Popen|call|check_output)\(.*shell\s*=\s*True|os\.system\(|eval\(|exec\()',
                "description": "Executing terminal shells with unsanitized parameters allows attackers to run malicious remote system commands.",
                "remediation": "Avoid 'shell=True' inside subprocess calls and pass lists instead of raw strings. Avoid dynamic eval/exec entirely."
            },
            {
                "id": "SEC-XSS",
                "name": "Potential Cross-Site Scripting (XSS)",
                "severity": "medium",
                "pattern": r'(?i)(dangerouslySetInnerHTML|innerHTML\s*=)',
                "description": "Direct insertion of untrusted user input into innerHTML triggers cross-site scripting vulnerabilities, letting hackers execute client-side scripts.",
                "remediation": "Sanitize all user-provided HTML, or use safe react bindings (like standard JSX {} binding) instead of raw injection."
            },
            {
                "id": "SEC-BROAD-CORS",
                "name": "Overly Permissive CORS Policy",
                "severity": "medium",
                "pattern": r'(?i)(CORS\s*\(\s*.*resources\s*=.*|Access-Control-Allow-Origin\s*:\s*\*|Access-Control-Allow-Origin\s*[:=]\s*[\'"]\*[\'"])',
                "description": "Allowing wildcard origins (*) for Cross-Origin Resource Sharing permits external malicious websites to query sensitive APIs locally.",
                "remediation": "Explicitly list authorized domains in CORS headers or restrict API access behind authentication tokens."
            }
        ]
        
        # Traverse target directory
        scanned_files_count = 0
        max_scan_files = 150 # Guard against infinite loops or huge folders
        
        for root, dirs, files in os.walk(target_path):
            # Ignore binary/vendor folders for performance
            dirs[:] = [d for d in dirs if d not in ('.git', 'node_modules', 'venv', '__pycache__', 'dist', 'build', 'static')]
            
            for file in files:
                if scanned_files_count >= max_scan_files:
                    break
                
                # Scan only code files
                if not file.endswith(('.py', '.js', '.jsx', '.html', '.json', '.env', '.ts', '.tsx')):
                    continue
                
                file_path = os.path.join(root, file)
                scanned_files_count += 1
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        
                    for line_idx, line in enumerate(lines):
                        for rule in rules:
                            if re.search(rule["pattern"], line):
                                findings.append({
                                    "type": "sast",
                                    "file": os.path.relpath(file_path, target_path),
                                    "line": line_idx + 1,
                                    "content": line.strip()[:100],
                                    "vuln_id": rule["id"],
                                    "name": rule["name"],
                                    "severity": rule["severity"],
                                    "description": rule["description"],
                                    "remediation": rule["remediation"]
                                })
                                summary[rule["severity"]] += 1
                                summary["total"] += 1
                except Exception as file_err:
                    logger.error(f"Failed to scan file {file_path}: {file_err}")
                    
    # 2. Remote URL Security Auditor (Dynamic Security Header Checker)
    elif target_url:
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'http://' + target_url
            
        try:
            req = urllib.request.Request(
                target_url, 
                headers={'User-Agent': 'Mozilla/5.0 (CyberShield Vulnerability Scanner 2.0)'}
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                headers = response.info()
            
            # Analyze headers
            # A. Content-Security-Policy (CSP)
            csp = headers.get('Content-Security-Policy')
            if not csp:
                findings.append({
                    "type": "url",
                    "name": "Missing Content-Security-Policy (CSP) Header",
                    "severity": "high",
                    "description": "Content-Security-Policy is absent. This leaves the site exposed to Cross-Site Scripting (XSS) and clickjacking bypass.",
                    "remediation": "Add a Content-Security-Policy header. E.g., Content-Security-Policy: default-src 'self';"
                })
                summary["high"] += 1
                summary["total"] += 1
                
            # B. Strict-Transport-Security (HSTS)
            hsts = headers.get('Strict-Transport-Security')
            if not hsts and target_url.startswith('https'):
                findings.append({
                    "type": "url",
                    "name": "Missing Strict-Transport-Security (HSTS) Header",
                    "severity": "medium",
                    "description": "HTTP Strict Transport Security is not enabled. Attackers can execute Man-in-the-Middle (MITM) downgrade attacks.",
                    "remediation": "Inject Strict-Transport-Security: max-age=31536000; includeSubDomains header on SSL responses."
                })
                summary["medium"] += 1
                summary["total"] += 1
                
            # C. X-Frame-Options (Clickjacking)
            xfo = headers.get('X-Frame-Options')
            if not xfo:
                findings.append({
                    "type": "url",
                    "name": "Missing X-Frame-Options Header",
                    "severity": "medium",
                    "description": "Without X-Frame-Options, external pages can embed this website inside an iframe, enabling clickjacking exploits.",
                    "remediation": "Provide an X-Frame-Options header with value 'DENY' or 'SAMEORIGIN'."
                })
                summary["medium"] += 1
                summary["total"] += 1
                
            # D. X-Content-Type-Options (Mime Sniffing)
            xcto = headers.get('X-Content-Type-Options')
            if not xcto:
                findings.append({
                    "type": "url",
                    "name": "Missing X-Content-Type-Options Header",
                    "severity": "low",
                    "description": "Missing 'nosniff' directive allows browsers to mime-sniff files as scripts, potentially executing uploaded text/HTML as active scripts.",
                    "remediation": "Serve header 'X-Content-Type-Options: nosniff' on all response responses."
                })
                summary["low"] += 1
                summary["total"] += 1
                
            # E. Excessive CORS Wildcard
            cors = headers.get('Access-Control-Allow-Origin')
            if cors == '*':
                findings.append({
                    "type": "url",
                    "name": "Wildcard Access-Control-Allow-Origin (*)",
                    "severity": "high",
                    "description": "An open Access-Control-Allow-Origin wildcard exposes all application API contents to client-side read requests from unauthorized sites.",
                    "remediation": "Restrict Access-Control-Allow-Origin to trusted subdomains or validate the Origin request header before returning the response."
                })
                summary["high"] += 1
                summary["total"] += 1
                
        except Exception as url_err:
            logger.error(f"URL security probe failed: {url_err}")
            return jsonify({"status": "error", "message": f"Could not audit target URL: {str(url_err)}"}), 500
            
    else:
        return jsonify({"status": "error", "message": "Either 'target_path' or 'target_url' must be supplied."}), 400
        
    return jsonify({
        "status": "success",
        "summary": summary,
        "findings": findings
    })


@app.route('/api/port/kill', methods=['POST'])
def kill_port_process():
    """Administrative Port-Killer.
    Locates any local process binding to a specific TCP port and kills it instantly.
    """
    import psutil
    data = request.json or {}
    try:
        port_num = int(data.get('port'))
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "Please specify a valid numeric port number."}), 400

    killed_count = 0
    terminated_pids = []
    
    # Iterate through all active network connections to locate the matching port
    for conn in psutil.net_connections(kind='inet'):
        if conn.laddr and conn.laddr.port == port_num:
            pid = conn.pid
            if not pid:
                continue
            
            # Avoid self-termination of the active CyberShield flask app
            if pid == os.getpid():
                continue
                
            try:
                proc = psutil.Process(pid)
                proc_name = proc.name()
                proc.terminate()
                proc.wait(timeout=2)
                terminated_pids.append(f"{proc_name} (PID: {pid})")
                killed_count += 1
            except Exception as err:
                # If terminate fails, force kill
                try:
                    proc.kill()
                    terminated_pids.append(f"{proc_name} (PID: {pid} - Force Killed)")
                    killed_count += 1
                except Exception as force_err:
                    logger.error(f"Failed to kill port process: {force_err}")

    if killed_count > 0:
        return jsonify({
            "status": "success",
            "message": f"Successfully cleared port {port_num}. Terminated: {', '.join(terminated_pids)}"
        })
    else:
        return jsonify({
            "status": "success",
            "message": f"Port {port_num} is already free. No active background processes found."
        })


@app.route('/api/server/shutdown', methods=['POST'])
def shutdown_server():
    """Administrative Console Shutdown.
    Safely terminates the Flask application process.
    """
    logger.warning("[SHIELD] Received administrative shutdown command from dashboard.")
    
    # Trigger self-exit command in a short delayed thread so we can return the response successfully
    def trigger_halt():
        time.sleep(1)
        logger.info("[SHIELD] Shutdown complete. Closing process.")
        os._exit(0)
        
    threading.Thread(target=trigger_halt).start()
    return jsonify({
        "status": "success",
        "message": "CyberShield Server successfully shut down. Terminal session terminated."
    })





if __name__ == '__main__':
    import os
    
    # If running on cloud (e.g. Render/Koyeb), bind to 0.0.0.0 and dynamic port.
    # Otherwise, strictly lock to local loopback (127.0.0.1) on port 5000 for PC safety.
    is_cloud = os.environ.get('PORT') is not None
    host = '0.0.0.0' if is_cloud else '127.0.0.1'
    port = int(os.environ.get('PORT', 5000))
    debug_mode = False if is_cloud else True
    
    print("\n" + "="*60)
    print("  [SHIELD] CyberShield - AI & Hidden Process Detector")
    print("="*60)
    print(f"  Dashboard: http://{host}:{port}")
    print(f"  API Docs:  http://{host}:{port}/api/scan/full")
    print("="*60 + "\n")
    
    # Start the proactive watchdog thread
    start_watchdog()
    
    app.run(host=host, port=port, debug=debug_mode)
