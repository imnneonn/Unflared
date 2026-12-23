# Security policy

## Authorized use

Unflared is a **defensive** reconnaissance tool. Only run it against domains
and infrastructure you own or have explicit written permission to test.
The authors accept no liability for misuse.

## Reporting a vulnerability

If you find a security issue in Unflared itself (e.g. the dashboard binding
beyond localhost, injection via scanned content, credential leakage), please
open a **private security advisory** on the GitHub repository rather than a
public issue.

## Handling of secrets

- API keys are read from environment variables or CLI flags only.
- Keys are never written to disk, logs, history, or reports.
- The dashboard binds to `127.0.0.1` by default; dashboard key fields are
  kept in page memory only and sent over the local WebSocket per scan.
- Scan state (history, triage, schedules) stays in the local data directory.
