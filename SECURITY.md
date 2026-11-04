# Security policy

## Important deployment limitation

The current `app.py` exposes administrative operations (including process termination, blocklist changes, port-process termination, and server shutdown) without authentication. When the `PORT` environment variable is present, it binds to `0.0.0.0`. Do not expose this application to the public internet or an untrusted network. A user-agent filter is not access control. Use only on a trusted local machine until authentication, authorization, CSRF protection, and deployment hardening have been implemented and reviewed.

The application can terminate processes based on configured names. Review findings and actions carefully; false positives can disrupt legitimate software. Do not enable automatic actions on systems without authorization and appropriate safeguards.

## Reporting a vulnerability

Do not put credentials, personal information, or exploit details in public issues. Use GitHub's private vulnerability reporting for this repository if enabled; otherwise contact the maintainer privately through GitHub and request a coordinated disclosure channel. Include the affected version, impact, and a minimal safe reproduction. Allow time for investigation before disclosure.

This software is provided for defensive and educational use. Only monitor systems you own or are explicitly authorized to assess.
