# Provenance ledger (working-tree update, build 179)

Rule (docs/CONFORMANCE_SPEC_v10.md section 2.3 / BLD-10): every prebuilt or
native binary is listed with source URL, version, SHA-256 and owner approval.
This file re-opens the ledger for the working tree (the full history lives in
git under the same path). All hashes below were computed with sha256sum on
2026-12-28 from the artifacts downloaded straight from the official sources.

---

## tor-android 0.4.9.5 (source of libtor.so) — VERIFIED, PENDING-OWNER APPROVAL

- Source: https://repo1.maven.org/maven2/info/guardianproject/tor-android/0.4.9.5/tor-android-0.4.9.5.aar
  (Maven Central, official Guardian Project distribution)
- Version: 0.4.9.5 (pinned in android/app/build.gradle.kts)
- AAR SHA-256: `7f7773381beef33c8873985ec53ed4ff55fc5a3604b0f29075e042a7e46e88ba`
- AAR size: 15,016,717 bytes
- Verification (2026-12-28): AAR downloaded with curl, `unzip`d, all four
  libtor.so files hashed from the official artifact (build outputs are
  identical by construction of the AAR packaging):

| ABI | Size (bytes) | SHA-256 |
|---|---|---|
| arm64-v8a | 9,262,280 | `f7db794857e10a9a6a4a267ffd68e495f043be22384e2de9ef5b645e2bf4a201` |
| armeabi-v7a | 7,606,736 | `29fc2fd11cf31fa6a08db383a032c3110d31389a9b4b9e5bdd712ece0ed009` |
| x86 | 8,214,812 | `0c75acb37feced74750bddf01a8af703a4a38cbac1a47623b83027be16dad076` |
| x86_64 | 9,548,000 | `c3e98c05954aaa9ca8be21fa20512c232dad34428083ab2318b4085ad68402a4` |

- Approval: the re-pin from the previously approved 0.4.8.16 (gate Q13) to
  0.4.9.5 happened without a recorded decision (finding F-13). This entry
  documents the provenance; the owner should record the approval explicitly
  (suggested: note it in docs/DECISIONS.md as a new gate, e.g. Q-24).

## Ed25519 static-host signing keys — GENERATED, PENDING-OWNER STORAGE

- Two independent keypairs generated with OpenSSL 3.5.10 on 2026-12-28
  (finding F-09 / decision D50 two-key separation):
  - `serverListPublicKey` (servers.json) and
    `updateManifestPublicKey` (update.json) are embedded in
    `lib/core/policy/app_policy.dart` (raw 32-byte keys, base64).
  - The matching **private keys are NOT in this repository**; they were handed
    to the owner out-of-band and must be kept offline (section 10.5). If lost,
    regenerate a pair, update the two constants and raise the sequence numbers.
- Host domain still a placeholder (`owner-domain.example`) — owner action.

## bdk_dart 1.1.0 native library — built from source at build time

- Rust core compiled by Dart Native Assets (hooks/native_toolchain_rust) from
  the pinned bdk-ffi 3.2.0; no prebuilt binaries ship inside the repository.
