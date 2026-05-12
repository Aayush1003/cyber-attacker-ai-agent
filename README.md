# 🛡️ CyberShield — AI & Hidden Process Detector

A real-time cybersecurity monitoring application that detects **hidden processes**, **stealth AI agents**, and **suspicious background applications** that may not appear in Windows Task Manager.

## Features

- **Deep Process Scanner** — Enumerates ALL running processes including hidden/stealth ones
- **Hidden Process Detection** — Compares system-level process lists to find processes hiding from Task Manager
- **AI Agent Detection** — Identifies known AI agent processes (Claude, ChatGPT Desktop, Copilot, etc.)
- **Network Monitor** — Tracks all active network connections and flags suspicious ones
- **Service Scanner** — Detects background Windows services that may be running covertly
- **Startup Monitor** — Shows programs that auto-start with your PC
- **Threat Scoring** — AI-powered risk assessment for each detected process
- **Real-time Dashboard** — Beautiful, modern web interface with live updates

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Start the application
python app.py
```

Then open **http://localhost:5000** in your browser.

## Tech Stack

| Component | Technology |
|-----------|------------|
| Backend | Python, Flask, psutil, WMI |
| Frontend | HTML5, CSS3, JavaScript |
| Scanning | Win32 API, WMI, psutil |

## How It Works

1. **Process Enumeration** — Uses multiple methods (psutil, WMI, Win32 API) to enumerate ALL processes
2. **Cross-referencing** — Compares results across methods to find discrepancies (hidden processes)
3. **Signature Matching** — Matches process names against a database of known AI agents and suspicious software
4. **Network Analysis** — Monitors outbound connections for suspicious endpoints
5. **Risk Scoring** — Assigns threat scores based on behavior patterns

## ⚠️ Disclaimer

This tool is for **educational and defensive cybersecurity purposes only**. Always use security tools responsibly and in compliance with applicable laws.

## License

MIT License
