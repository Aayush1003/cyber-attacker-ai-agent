"""
CyberShield - AI & Hidden Process Detector
Main Flask application serving the security dashboard.
"""

from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
import logging
import os

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder='static', static_url_path='')
CORS(app)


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


if __name__ == '__main__':
    print("\n" + "="*60)
    print("  [SHIELD] CyberShield - AI & Hidden Process Detector")
    print("="*60)
    print("  Dashboard: http://localhost:5000")
    print("  API Docs:  http://localhost:5000/api/scan/full")
    print("="*60 + "\n")
    app.run(host='0.0.0.0', port=5000, debug=True)
