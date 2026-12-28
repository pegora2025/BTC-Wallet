# Peg BTC Wallet

Open-source, non-custodial Bitcoin wallet for Android and iOS. Keys never leave the device. Network traffic goes through an embedded Tor client to public Electrum servers. Native Bitcoin on the Bitcoin network — not a pegged or wrapped token.

**Status: Beta. Not yet independently audited. Use only small amounts.**

- Android `applicationId`: `labs.pegora.btc_wallet`
- iOS bundle identifier: `labs.pegora.btc-wallet`
- License: Apache-2.0
- Launcher label: Peg BTC

## Architecture and policy

Authoritative specification: `v9-architecture.md` (to be mirrored in `docs/ARCHITECTURE.md`). All tunable defaults live in `lib/core/policy/app_policy.dart` — change defaults only there.

## Dependency allowlist

Approved packages (CI `tool/ci_check_dependencies.ps1` enforces this):

| Package | Why |
| --- | --- |
| `flutter`, `cupertino_icons` | Flutter stack baseline |
| `pigeon` (dev) | Typed platform bridge per architecture section 4/6 — generated code is checked in; no runtime dependency |
| `sqflite` | Only approved SQLite binding (section 4 candidate with fewest transitive deps), pinned by lockfile; registry.db and event_log.db (section 12) |
| `crypto` | Dart-team SHA-256 for the event-log digests (section 13); hashing must happen in Dart because LogSigner signs the digest itself (no hand-written crypto in this project, section 7.5) |
| `bdk_dart` 1.1.0 | Bitcoin core (official BitcoinDevKit bindings; wraps bdk-ffi 3.2.0 / bdk_wallet 1.x, the current non-deprecated line — replaces `bdk_flutter` 0.31.3 / risk V-01=F-02 resolved) built via Dart Native Assets |

Native (Gradle):

| Dependency | Why |
| --- | --- |
| `androidx.biometric:biometric:1.1.0` | BiometricPrompt with CryptoObject for per-use key auth (7.1, D31) |
| `info.guardianproject:tor-android:0.4.9.5` | Embedded Tor daemon binary (libtor.so); no service, no notifications, no extra permissions (10.1, D09). Bridge transports (obfs4/Snowflake/meek) run through IPtProxy — added when P4 ships devices-verified bridges |
| `info.guardianproject:jtorctl:0.4.5.7` | Tor control-port client for bootstrap status (10.1) |
| `org.bouncycastle:bcprov-jdk18on:1.78.1` | Ed25519 signature verification for signed server-list/update manifests (10.5); not available in Android runtime below API 33 |

Any addition needs written justification here plus owner approval.

## Building

See `docs/BUILDING.md` for exact Windows steps (Flutter pinned, flavors `dev` / `testnet` / `mainnet`).
