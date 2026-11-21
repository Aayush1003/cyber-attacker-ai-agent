# AI agent detection and response guide

This guide explains what CyberShield currently detects, how to interpret the results, and how to investigate a flagged process without disrupting legitimate software.

## What “AI agent detection” means here

CyberShield does **not** inspect an AI model's thoughts, determine whether a program is autonomous, or prove that a process is malicious. The process scanner uses a list of name and text signatures for known AI products and automation tools. It searches each process's name, executable path, and command line for those strings. A match is a lead for human review, not a verdict.

The signature list includes names associated with desktop AI products, local model runners, and automation tools. These programs can be legitimate and expected on a developer's computer. Conversely, an unfamiliar or malicious program can use a name that is not on the list and go undetected.

The scanner also compares process IDs reported by psutil with IDs reported by WMI and the Win32 process API. A process reported by one source but missing from psutil is marked as a possible hidden process. This discrepancy can also result from permissions, timing (a process started or exited between scans), or an unavailable/incomplete source; it is not proof of stealth or malware. WMI and Win32 enumeration are Windows-specific, and visibility varies with operating-system version and privileges.

## Understand the risk fields

- **AI agent match:** A configured signature was found in the process name, executable path, or command line. It does not mean the agent is unsafe.
- **Risk score and level:** Heuristic indicators are added together, including signature matches, resource use, missing executable paths, suspicious text patterns, and cross-source discrepancies. The values are prioritization hints, not calibrated probabilities. In the current classifier, a signature adds 40 points, which normalizes to at least **high** risk even when the signature's metadata says `low` or `medium`.
- **Suspicious pattern:** A broad substring such as `monitor`, `inject`, or `miner` matched. Ordinary software can contain these words.
- **Possible hidden process:** The process appeared in WMI or Win32 enumeration but not in psutil for that scan. Recheck with trusted system tools and consider scan permissions and timing.

A clean scan does not establish that a computer is free of threats. A scan is a point-in-time view, and these heuristics do not validate executable signatures, file hashes, behavior, or intent.

## Safe investigation workflow

1. **Do not terminate a process solely because it is labeled AI, suspicious, or high risk.** First consider whether the software is expected and whether the alert has a concrete supporting indicator.
2. **Record the finding locally:** process name, PID, scan time, executable path, parent PID, user, status, risk reasons, and relevant network connections. Treat command lines and paths as potentially sensitive; redact credentials and personal information before sharing them.
3. **Verify the process identity:** confirm the process is still running, then inspect its file location, publisher/signature, installation source, parent process, and command line using trusted Windows tools. PIDs can be reused after a process exits, so confirm the current process before taking action.
4. **Correlate independent evidence:** check whether the application is expected, whether its network activity and startup/service entries fit its purpose, and whether your endpoint protection reports anything. Do not treat a name match or high resource usage alone as proof of compromise.
5. **If compromise is reasonably suspected,** follow your organization's incident-response process. Preserve useful evidence, contain the host using approved procedures, and ask an administrator or security professional to review it. Avoid deleting files or killing critical/system processes as an initial response.
6. **If the process is legitimate,** document the false positive and adjust the local blocklist only if needed. Reassess any allow/block decision after software updates because names and behavior can change.

## Important: automatic actions can disrupt software

CyberShield's optional watchdog checks a user-managed process-name blocklist and attempts to terminate matching processes while protection is enabled. Matching is name-based and can affect legitimate software. The scanner's manual process-termination endpoint and the PowerShell cleanup script can also stop processes; the PowerShell script terminates processes based on broad name/command-line patterns. Review the target and obtain authorization before using any termination feature. Prefer observation and manual investigation over automatic killing.

## Deployment and privacy limitations

The Flask application includes administrative endpoints for process termination, blocklist changes, port-process termination, and server shutdown. These endpoints do not currently require authentication. The default local launch binds to loopback, but setting `PORT` causes the app to bind to `0.0.0.0`; do not expose that deployment to an untrusted network. The browser-facing checks in the app are not a substitute for authentication or network access controls.

Process scans may return usernames, executable paths, command lines, and system details. Keep scan results local, restrict access to the dashboard, and redact sensitive fields before sharing logs or screenshots.

## Related documentation

- [README](README.md) — installation and project summary.
- [Security policy](SECURITY.md) — deployment limitations and vulnerability reporting.
