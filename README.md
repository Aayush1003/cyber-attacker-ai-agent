# 🛡️ CyberShield — AI & Hidden Process Detector

A real-time cybersecurity monitoring application that detects **hidden processes**, **stealth AI agents**, and **suspicious background applications** that may not appear in Windows Task Manager.

## Features

- **Deep Process Scanner** — Enumerates running processes
- **Hidden Process Detection** — Compares system-level process lists to find discrepancies
- **AI Agent Detection** — Identifies configured AI agent processes
- **Network Monitor** — Tracks active network connections
- **Service Scanner** — Detects background Windows services
- **Startup Monitor** — Shows programs that auto-start with your PC
- **Threat Scoring** — Risk assessment for detected processes
- **Real-time Dashboard** — Web interface with live updates

## Quick Start

```bash
pip install -r requirements.txt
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

1. Enumerates processes and compares available sources.
2. Matches configured process names and analyzes network connections.
3. Presents findings and risk assessments in the dashboard.

## ⚠️ Security and deployment warning

Run this application only on a trusted local machine. The current Flask app has administrative endpoints for terminating processes, changing protection settings, and shutting down the server, and those endpoints do not implement authentication. When `PORT` is set, the current startup code binds to `0.0.0.0`; **do not deploy it to a public or shared network**. A user-agent filter or hidden URL is not authentication. Restrict access to loopback or a properly authenticated, reviewed private environment before using it anywhere else. See [SECURITY.md](SECURITY.md).

## Related defensive project

For bounded, local static source-code review, see [bugs-bounty](https://github.com/Aayush1003/bugs-bounty). It is a separate tool and does not control CyberShield.

## Disclaimer

For educational and defensive cybersecurity purposes only. Use only on systems you own or are authorized to monitor. Process-name matches and automated risk scores can be wrong; review evidence before taking action.

## License

MIT License
