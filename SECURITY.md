# Security policy

## Reporting a vulnerability

Please report security issues only through **GitHub private vulnerability
reporting** for this repository. Do **not** open a public issue.

We acknowledge reports within 7 days. There is no monetary bounty; reporters
receive public credit (handle or name, as they prefer).

## Scope

- Seed / passphrase handling, key custody (KeyVault), biometric flows.
- Event-log integrity (signing chain, redaction, reset).
- Network layer (Tor, Electrum servers, TLS validation, censorship handling).
- Device-integrity gate and any bypasses.
- Anything that could lead to loss or theft of funds.

## Out of scope

- Attacks that require physical access to an unlocked device.
- Issues in third-party dependencies with no exploit path in this app.
