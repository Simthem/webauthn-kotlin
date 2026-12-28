## [2.2.4](https://github.com/Simthem/webauthn-kotlin/compare/v2.2.3...v2.2.4) (2026-12-28)

### Security

- The security floors now cover Android lint, which resolves its own classpath
  and still used old Bouncy Castle, Guava, ASM, commons-compress and httpclient
  versions, and FastInfoset (CVE-2026-148633). Lint only runs on the build host.
- The Netty floor moves to 4.1.142.Final (from 4.1.139) and fixes 13
  vulnerabilities including an improper certificate validation
  (CVE-2026-147404, CVE-2026-147405, CVE-2026-147407,
  CVE-2026-147409, CVE-2026-147416, CVE-2026-147418 to CVE-2026-147420,
  CVE-2026-147423, CVE-2026-147424, CVE-2026-147426, CVE-2026-147427 and
  CVE-2026-147431). Netty only runs in the device test runner of
  the build host and is not in the APK.

### Bug fixes

- Biometric unlock no longer turns itself off. A single refusal by the Android
  Keystore, or new vault keys after a device revocation, erased the setting: the
  passphrase was asked for and the option had to be found again in the settings.
  The choice is now kept. A refused key is tried again, and when it is really
  lost the app offers to turn biometric unlock back on once the passphrase has
  opened the vault. An added fingerprint still invalidates the key.
- A fingerprint accepted for a vault whose keys have changed now says so instead
  of leaving the unlock screen without a word.

## [2.2.3](https://github.com/Simthem/webauthn-kotlin/compare/v2.2.2...v2.2.3) (2026-12-17)

### Security

- The device test runner of AGP 9 no longer brings jaxb-runtime (CVE-2026-12603)
  or FastInfoset (CVE-2026-148633), which it never uses, and httpclient moves to
  4.5.14 (CVE-2020-13956). None of them is in the APK.
- The protobuf floor only raises 3.x requests. It also lowered the 4.28.3 of the
  device test runner, so `connectedAndroidTest` could not start under AGP 9.

## [2.2.2](https://github.com/Simthem/webauthn-kotlin/compare/v2.2.1...v2.2.2) (2026-12-17)

### Security

- The Guava floor moves to 33.8.0-jre (from 33.7.2) for CVE-2026-118042. Guava
  only runs on the build host and is not in the APK.

### Build

- Android Gradle Plugin 9.1.1 (from 8.12.1) on Gradle 9.3.1. Its R8 9.1.31 reads
  the Kotlin 2.4 metadata, which the previous R8 reported as a parsing error on
  every shrunk build.
- R8 now runs in full mode, the only one the plugin still supports without a
  deprecation. Keep rules protect the Room database and the input mergers that
  WorkManager creates by reflection. The beta APK goes from 7.9 MB to 6.7 MB.
- android-junit5 2.0.2 and ktlint-gradle 14.2.0, which support this plugin. The
  Kotlin Android plugin is no longer applied, the Android plugin includes it.

## [2.2.1](https://github.com/Simthem/webauthn-kotlin/compare/v2.2.0...v2.2.1) (2026-12-04)

### Build

- The flag tests of the CTAP2 client and the Linux provider are parenthesised
  (`(flags and mask) != 0`), as CodeQL asks, with the same precedence as before.
- The Snyk Code CI job writes an empty report when the scan finds nothing, so
  the artifact upload no longer fails, and still exits with the scan status.
- The dependency security floors move to `settings.gradle` and now also cover
  the build classpath of every project. The Android Gradle Plugin brought Netty
  4.1.110.Final, Guava 33.3.1, Bouncy Castle 1.79, commons-compress 1.21,
  jose4j 0.9.5 and jdom2 2.0.6, which now resolve to Netty 4.1.138.Final, Guava
  33.7.2, Bouncy Castle 1.86, commons-compress 1.28.0, jose4j 0.9.7 and jdom2
  2.0.6.1.
- Kotlin 2.4.21 (from 2.2.10), which fixes the build cache deserialization of
  GHSA-r937-wjx7-w2jp. The `webauthn` module drops Room and KSP, which no source
  used, and compiles as Kotlin 2.2 instead of 2.0, whose support is deprecated.
  The build has no compiler warning left.

## [2.2.0](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.9...v2.2.0) (2026-11-27)

### Features

- OpenSSH security keys. PQ Vault answers `ssh-keygen -t ed25519-sk` and
  `-t ecdsa-sk` enrolments and SSH logins made from a computer over the hybrid
  transport, including `-O resident`, `-O verify-required` and custom
  applications. The private key stays in the vault.
- Every SSH signature requires a fresh fingerprint or screen-lock verification,
  whatever the computer asks for. A phone without a secure screen lock refuses
  SSH requests, and silent requests (`"up": false`) never produce a signature.
- The approval screen shows the SSH application, the key type and the same
  `SHA256:` fingerprint `ssh` prints in the terminal.
- SSH keys in the vault list offer **Copy public key** (the `authorized_keys`
  line) and **Export key file** (the `id_*_sk` file `ssh-keygen` writes, which
  holds no private key).
- Ed25519 credentials (COSE -8), used by `ed25519-sk`, and the CTAP
  `credProtect` extension, required for resident and `verify-required` keys.
  ES256 remains the choice whenever a client offers it.
- An optional OpenSSH security key provider for Linux (`desktop/`). It lets
  stock `ssh` and `ssh-keygen` (OpenSSH 9.1 or later) use the keys on the phone
  over the hybrid transport: QR code on the terminal, Bluetooth proximity
  through BlueZ, encrypted tunnel. It builds and installs without the Android
  SDK and without root, and refuses any answer that lacks user verification.
- The computer's side of the hybrid transport (QR encoder, advert reader, Noise
  initiator, CTAP2 client) lives in the `vault` module next to the phone's side,
  which now uses the same advert and tunnel code.
- `ssh-keygen -K` with the provider: the phone lists its resident SSH keys,
  public parts only, after the user approves and verifies. PQ Vault's own CTAP
  command `0x41` carries it.
- The provider installs its own trimmed Java runtime, so the computer needs no
  Java, and shows the QR code in a window when there is no terminal, from
  `ssh-agent` or a graphical Git tool.
- **Copy public key** gives the `authorized_keys` line with `verify-required`,
  so the server also refuses a signature made without verification, including
  one made by an older release on another device.

- Real device revocation, under *Settings > Enrolled devices*. With the
  passphrase, it replaces the vault master key and the vault signing key, wraps
  the new master key for the passphrase and the remaining devices only, and
  signs the new signing key with the old one so the other devices accept it on
  their next sync. The revoked device stays out of every later merge, and every
  credential it could read is marked **Exposed, replace it**.
- The vault header lists the features a reader must understand (`ssh-credentials`,
  `device-revocation`). Such a file is format version 2, which earlier releases
  refuse instead of rewriting it without the newer rules.
- The SSH approval screen names the operation, read from the data being signed
  and checked against its hash: an SSH login and its user, the server host key
  of a host-bound request, or a signature and its namespace (`git`). The
  command the computer reports is shown apart, marked as not verified.

### Security

- Digital Asset Links fail closed. A TLS failure, a redirect, an error status or
  a malformed statement file refuses the app. An unreachable site lets an
  existing passkey through only if the same association was verified online in
  the last seven days, and never for a new one.
- The Linux provider library has its own deadline (180 seconds, monotonic
  clock, `poll`) around the helper, then stops it with `SIGTERM` and `SIGKILL`,
  so a stuck helper cannot hang `ssh`.
- SSH keys and website passkeys are kept apart: the Credential Manager provider
  refuses `ssh:` applications explicitly, and a website passkey never answers an
  SSH request.

### Build

- Raise the test-only `io.mockk` to 1.14.12, whose Android agent is 16 KB
  page aligned. Fix the remaining Lint warnings of the `rptest` harness.
- Stop tracking `vault/bin/`, the stale copy of the sources an IDE compiles
  into. It was already ignored.
- CI runs the provider's unit tests and library build, and the OpenSSH
  interoperability test on GitHub.
- Security scanners: the OpenSSH key file label lives in one constant marked
  for gitleaks, and the findings it raised in history are recorded as reviewed
  (the exported file holds no private key). SAST no longer reads the Android SDK
  and Gradle caches, the provider library has no macro Semgrep cannot parse and no longer
  reads the helper's path from the environment, and
  an unlock branch of the credential provider is written so Semgrep analyses the
  file. Snyk Code skips the interop test harness.

### Release notes

- Update every device that opens the vault before creating SSH keys or revoking
  a device. Earlier releases cannot sign with Ed25519 and do not require
  verification for SSH keys. They now refuse such a vault as an unsupported
  format rather than rewriting it.
- Biometric unlock has to be turned on again after a revocation, on every
  device: the old wrap holds the retired vault key.

## [2.1.9](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.8...v2.1.9) (2026-11-22)

### Security

- The application refuses cleartext traffic
  (`android:usesCleartextTraffic="false"`), so no library or later setting
  can open an unencrypted connection.
- CI checkouts no longer keep the GitHub token in the repository
  configuration (`persist-credentials: false`), so later steps and
  third-party actions cannot reuse it.

## [2.1.8](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.7-1...v2.1.8) (2026-11-17)

### Security

- Raise the test-only dependency `org.json:json` to 20260814
  (SNYK-JAVA-ORGJSON-22389193). Earlier releases parse an unquoted numeric
  value of any length in `JSONObject.stringToValue()` and
  `XML.stringToValue()`, so a crafted payload can hold the parser for a long
  time. The library only replaces the Android stub during JVM unit tests and
  is not packaged in the APK.

## [2.1.7-1](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.7...v2.1.7-1) (2026-10-28)

### Security

- Configure GitLab Secret Detection to scan the complete fetched history on
  every pipeline. Provide an explicit ruleset that retains all bundled GitLab
  detection rules without adding exclusions.
- Raise the test-only transitive dependencies `org.ow2.asm` to 9.11.1
  (CVE-2026-110257, CVE-2026-110258, CVE-2026-110260, CVE-2026-110261 and
  CVE-2026-110263) and `org.objenesis:objenesis` to 3.6 (CVE-2026-116486).
  Neither library is packaged in the APK.

## [2.1.7](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.6...v2.1.7) (2026-10-23)

### Security

- Serialize WebAuthn assertion-counter updates against the saved vault so
  concurrent requests cannot reuse a counter. Keep the existing behavior for
  authenticators that report a zero counter.
- Check the caller before listing passkeys or signing. Accept externally
  supplied `clientDataHash` only from trusted browsers, otherwise build the
  Android origin locally. Treat a missing Digital Asset Links declaration as
  a denial instead of a temporary network failure.
- Bound CTAP and FIDO QR CBOR lengths and nesting before decoding. Reject an
  external FIDO link that would replace an active hybrid request or a code
  waiting for vault unlock. Give pending intents distinct identities.
- Mark secret inputs so the keyboard does not offer suggestions. Do not expose
  automatic device revocation, since it does not rotate the vault master key
  or signing key.

### Fixed

- Preserve recipients during vault synchronization and handle conflicts,
  interrupted uploads and uncertain WebDAV responses without silently
  replacing the local state or duplicating a write.
- Recover access to existing passkeys after loss of local settings or the
  Android Keystore key, while requiring WebDAV settings to be entered again.
  Keep the vault format and passkey material unchanged.
- Add JVM and Android regression tests for counters, caller checks, CBOR,
  credential listing, local settings and synchronization.

### Release notes

- Increment `versionCode` before publishing. Validate Credential Manager,
  Digital Asset Links and WebDAV on real devices and services. The loss-of-
  device procedure remains to create a new vault, replace affected passkeys
  and revoke the old WebDAV application password.

## [2.1.6](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.5...v2.1.6) (2026-10-14)

### Fixed

- Smooth out scrolling of the passkey list. Custom icons are loaded through Compose's
  vector cache instead of parsing their XML again for every row entering the screen, the
  refresh after resuming the app no longer runs Keystore decryptions and browser
  certificate digests on the main thread, unchanged rows are skipped when the list is
  rebuilt, and a baseline profile has the app's own code compiled ahead of time.
- Write the vault atomically on every save. Adding, using or deleting a passkey, enrolling
  a device and restoring or syncing used to overwrite the file in place, so a process
  killed mid-write could corrupt the only local copy.
- Refuse a vault that has outgrown the format instead of writing a file that would never
  open again. Creating a passkey, importing, merging and syncing now report a full vault,
  over QR with the CTAP status for a full key store, and leave the file and the passkeys
  in memory untouched. The vault version only moves once a file is actually written.
- Accept for import any file the format accepts, up to the same 64 MB as a synced vault,
  rather than refusing those above 32 MB.

### Changed

- Say "Synced" after a sync instead of quoting the vault version number, which grows with
  every save on every device. The rollback warnings still show both versions.
- Add a security policy and point the issue chooser to private vulnerability reporting.
- Add a `beta` build type for testers: the release code, not debuggable, signed with the
  same debug key as earlier betas so it installs over them and keeps every vault. It does
  about a third of the main-thread work of a debug build while the passkey list scrolls.

### Security

- Ask for a fresh fingerprint or screen-lock check before the system passkey provider
  signs or creates a passkey, as the QR flow already did. An unlocked vault no longer
  counts as a verified user, except within 30 seconds of the unlock itself. Without a
  secure lock the signature reports that no verification took place, and sites that
  require one are refused.
- Refuse to sign when the request reaching the provider names another site than the
  passkey picked, when the challenge is missing, or when the user id is not 1 to 64
  bytes. Malformed request JSON now fails the request instead of crashing the activity.
- Apply the HTTPS rule of the settings screen to the server address of a pairing QR code.
- Cap a vault download at the largest size a vault file can have.
- Pin the Snyk CLI and OSV-Scanner binaries of the GitLab pipeline by version and SHA-256
  instead of running whatever "latest" serves.

### Changed

- Build on JDK 21, requested by the build itself for the Gradle daemon and the compilers,
  whatever `JAVA_HOME` names. The APK keeps Java 11 bytecode. CI runs on JDK 21.
- Assign Gradle properties with `=` throughout and replace the `kotlinOptions` and
  `packagingOptions` blocks, removing every deprecation Gradle 10 would turn into an error.
- Read every plugin and SDK version from `gradle.properties`, aligned on the versions
  actually in use, and drop the declarations no build script read.
- Stop tracking `vault/bin/`, a copy of the vault sources left by the VS Code Java
  extension.

## [2.1.5](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.4...v2.1.5) (2026-10-13)

### Fixed

- Express `getAllAccounts` as an expression body to satisfy ktlint without
  changing database dispatch or storage-error handling.

### Security

- Upgrade Logback classic and core from 1.6.3 to 1.6.5 for CVE-2026-104721,
  including ktlint's worker classpath. Keep both modules aligned and scope the
  resolution rule to those artifacts rather than every package in the group.

## [2.1.4](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.3...v2.1.4) (2026-10-05)

### Fixed

- Separate account names from the QR passkey sign-in action so site-provided labels
  cannot look like a request to add a new key. Show the site domain, an explicit
  sign-in button and confirmation that sign-in uses an existing passkey.
- Request fresh local biometric or screen-lock verification for QR sign-in and
  registration whenever available, including sites that do not require it.
- Explain real QR registration requests and warn when a passkey for the same
  account already exists in the vault. Keep approval controls scrollable.
- Offer the site's passkeys right after "Unlock PQ Vault" in the system sheet. The
  unlock action now returns them itself, since Android does not query the provider
  again, instead of leaving the sheet on "No sign-in info".
- Reload the passkey list when the app comes back to the foreground, so a passkey
  created from a browser or another app shows without locking the vault first.

## [2.1.3](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.2...v2.1.3) (2026-10-05)

### Security

- Replace BouncyCastle 1.85 with 1.86 to address security vulnerabilities and
    improve cryptographic support : patch `SNYK-JAVA-ORGBOUNCYCASTLE-20419435`,
    `SNYK-JAVA-ORGBOUNCYCASTLE-20419451`

## [2.1.2](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.1...v2.1.2) (2026-09-29)

### Added

- Add a switch for disabling the diagnostic journal from Settings. Disabling
  logging deletes the existing local journal, and all diagnostic controls now
  live in a dedicated section at the bottom of the screen.

### Fixed

- Restore QR-initiated OpenAI passkey registration by advertising the caBLE EID
  on both the standard FIDO FFF9 service and Chromium's compatibility FDE2
  service, matching the two discovery paths supported by Chromium.
- Report a Bluetooth advert as active only after Android confirms it through
  the advertisement-success callback, making caBLE failures diagnosable without
  exposing vault, credential or relying-party data.

## [2.1.1](https://github.com/Simthem/webauthn-kotlin/compare/v2.1.0...v2.1.1) (2026-09-29)

### Added

- Add a bounded, privacy-filtered diagnostic journal to Settings, with in-app viewing,
  file export and clearing. The caBLE flow records tunnel, Bluetooth, Noise handshake and
  CTAP milestones without credential identifiers, relying-party data or vault secrets.

### Fixed

- Stop enabling OkHttp's 20-second WebSocket ping watchdog on caBLE hybrid tunnels.
  The rendezvous relay can remain silent while the desktop discovers the BLE advert and
  does not guarantee a WebSocket pong, so the watchdog disconnected otherwise healthy
  OpenAI and other cross-device passkey requests before the protocol's own timeout.

## [2.1.0](https://github.com/Simthem/webauthn-kotlin/compare/v2.0.3...v2.1.0) (2026-09-29)

### Added

- Import a user-selected `.pqvault` file directly from Android. A fresh installation
  adopts the validated vault and enrolls the device; an open vault safely merges live
  passkeys without importing foreign device access or deletion records.

### Fixed

- Generate Android privileged-browser allowlists with the required
  `cert_fingerprint_sha256` field, migrate lists written by 2.0.3 at the trust boundary,
  use the current signing certificate after key rotation, and support multi-signer
  browser packages. This restores passkey creation from browsers, including OpenAI.
- Return a valid `clientDataJSON` placeholder for privileged browser requests and include
  the WebAuthn Level 3 parsed attestation fields expected by current browser integrations.

## [2.0.3](https://github.com/Simthem/webauthn-kotlin/compare/v2.0.2...v2.0.3) (2026-09-20)

### Fixed

- Restored Android GitHub Actions checks by pinning `android-actions/setup-android`
  to a release that no longer requests the removed `tools` package and by installing
  the Android 35 and 36 platforms explicitly.
- Restored Snyk execution by using the `snyk` command installed by the setup action.
- Made the Android system back button and predictive back gesture close a PQ Vault
  overlay first, then return from Settings to the vault.

## [2.0.2](https://github.com/Simthem/webauthn-kotlin/compare/v2.0.1...v2.0.2) (2026-09-19)

### Changed

- Prepared the PQ Vault Android application release 2.0.2 (`versionCode` 2).

### Security

- Raised the project-wide transitive tooling floors to Netty 4.1.138.Final and
  Logback 1.6.3. The Logback update fixes CVE-2026-9828, CVE-2026-10532 and
  CVE-2026-19880; the Netty upstream release did not yet have assigned CVE
  identifiers. These versions apply consistently to build and test
  configurations alongside the existing Protobuf, Kotlin and Guava floors.

## [2.0.1](https://github.com/Simthem/webauthn-kotlin/compare/v2.0.0...v2.0.1) (2026-09-08)

### Security

- `kotlin-stdlib` is held at 2.2.10 across every Gradle configuration. The compiler plugins
  on this build already resolved it, but the Android Gradle Plugin's Unified Test Platform
  pulled 1.8.21 and the KSP processor classpath 1.9.0, releases whose `createTempDir` and
  `createTempFile` still leave their contents readable by any other local user
  (CVE-2020-29582). The floor matches on the `kotlin-stdlib` name prefix, so
  `kotlin-stdlib-common` and the empty `-jdk7` and `-jdk8` shims move with it; matching the
  group alone would also drag `kotlin-compiler-embeddable` and the Gradle plugin off their
  own version lines.
- `guava` is held at 32.1.3-jre, for the same class of defect. `room-compiler` 2.6.1
  brought 31.1-jre onto that same KSP processor classpath, where the temporary file and
  directory helpers create their entries in the shared system temp directory with
  permissions that expose them to other local users (CVE-2023-2976). Only the artifact
  named `guava` is forced: `listenablefuture` and `failureaccess` share the group but are
  versioned independently. The floor is the last 32.x release rather than a 33.x one,
  because it clears the advisory at the smallest API distance from the version
  `room-compiler` was built against.
- Neither library reaches the APK, which is why both floors belong in the same project-wide
  block as Netty, Protobuf and Logback rather than in any module's dependency list. They do
  run in CI, and that is exactly the local-user exposure the two advisories describe.

## [2.0.0](https://github.com/Simthem/webauthn-kotlin/compare/v1.1.3...v2.0.0) (2026-09-04)

The repository becomes **PQ Vault**, an Android passkey manager whose vault is synced to a
WebDAV server you own. The upstream library is kept intact in the `:webauthn` module but
is no longer what the project builds.

**Breaking.** Upstream stores every passkey as a non-exportable `AndroidKeyStore` key, so
nothing can be backed up or moved to another phone. PQ Vault holds software keys inside an
encrypted file instead. The two models are incompatible: credentials created with
`:webauthn` cannot be imported, and there is no migration path. The reasoning is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Added

**Vault core (`:vault`, pure Kotlin, no Android dependency)**

- `.pqvault` file format: cleartext header authenticated as AAD, XChaCha20-Poly1305
  content, detached signature.
- Argon2id key derivation (64 MiB, 3 passes) from the user passphrase.
- Hybrid X25519 with ML-KEM-768 key wrapping, so the vault key can be handed to a second
  device without a long-lived classical secret on the server.
- Hybrid Ed25519 with ML-DSA-65 file signature.
- Software WebAuthn authenticator: COSE keys, `authenticatorData`, and an algorithm
  negotiation that offers ML-DSA and falls back to ES256.
- WebDAV sync engine with replay and rollback protection, plus a merge that keeps the
  additions of two devices that both worked offline instead of overwriting one of them.
- caBLE hybrid transport: FIDO QR parsing, Noise handshake, CTAP2 codec.

**Android application (`:app`)**

- `CredentialProviderService`, so passkeys are offered in the browser and in other apps,
  not only inside PQ Vault (Android 14 and later).
- Caller verification against Digital Asset Links, with a trusted-browser list.
- FIDO QR scanner and encrypted BLE proximity advertising, acting as a nearby
  authenticator with no dependency on Google Play services.
- Second-device pairing by QR code, enrolling that device as a vault recipient.
- OkHttp WebDAV client and a periodic `WorkManager` sync, with notifications raised when
  the server returns a stale or tampered vault.
- Biometric unlock and automatic locking after idle time.
- Compose interface, in English and French, following the system language.

**Development harness (`:rptest`)**

- A minimal relying party that requests a passkey, for exercising the provider end to end.

**Build and CI**

- `./gradlew verify` and `./gradlew testAll`, matching exactly what CI runs, so the two
  cannot drift.
- GitHub Actions and GitLab pipelines running the same checks: Gradle wrapper checksum,
  the 91 unit tests, Android Lint over both modules with SARIF output, CodeQL, Snyk,
  OSV-Scanner, Gitleaks, Trivy and dependency review.
- A release signing check asserting the APK comes out unsigned when no keystore is
  configured, so it can never quietly inherit the debug key.
- Dependabot, grouped by dependency family.

**Documentation**

- README rewritten for the application: build, install, Nextcloud setup, security model,
  troubleshooting and known limitations.
- `docs/ARCHITECTURE.md`: file format, threat model, merge logic, and why post-quantum
  belongs in some layers and not others.
- `docs/UPSTREAM-LIBRARY.md`: the original library README, preserved.

### Changed

- Project identity is now the fork's own: `rootProject.name` is `pqvault` and the Gradle
  group is `com.pqvault`, in place of `webauthn-kotlin` and `com.linecorp`.
- `CONTRIBUTING.md` rewritten for this repository. It pointed at the upstream issue
  tracker and asked contributors to sign LY Corporation's ICLA, for work that does not go
  to LY Corporation.
- Gradle wrapper pinned by SHA-256, with `validateDistributionUrl` enabled and a network
  timeout set.
- `.gitignore` extended to cover per-module `build/` directories, `.kotlin/`, APK and AAB
  outputs, and signing material. Only the root `build/` was ignored before, which left
  several thousand build artifacts visible to `git add`.
- Android Lint publishes only its errors to the code-scanning view. Warnings stay in the
  full report, uploaded as an artifact. Listing "a newer version of camera-view is
  available" beside a hardcoded secret, at the same weight, makes the list unreadable
  rather than anyone safer.
- CI covers every module rather than two. The unit test job adds `:webauthn`, Android
  Lint adds `:webauthn` and `:rptest`, and the CodeQL build compiles all four. The passkey
  authenticator and the relying-party harness were shipping without a single check running
  over them, which is the opposite of where the attention belongs.
- Android Lint emits SARIF from `:webauthn` and `:rptest` as well, and the GitHub job
  merges the three reports before filtering them down to errors. The GitLab artefact list
  already named those two files, which were never produced.
- GitLab jobs re-export the HTTP proxy at job runtime. A project or group variable
  outranks the pipeline's own `variables:` block, so a stale value there silently replaced
  the working tunnel and every job that reached the network failed on it.
- `getAllAccounts` returned every credential four times. It looped over both
  authentication methods and both attestation formats, and each of those four
  authenticators reads the single database it was handed. `deleteAllAccounts` had the same
  shape and, worse, removed the database rows while leaving the Keystore keys behind. It
  now deletes the key alongside each credential and takes the same lock as every other
  mutating operation.
- Sources are kept to plain ASCII. The directory tree in the README, the ellipses in the
  interface strings and the quotation marks in the French translation are written with
  ordinary characters. Android Lint's `TypographyEllipsis`, which asks for the opposite,
  is disabled with that reason recorded next to it.
- `SecureRandom` is held once per class in `Fido2Util` and in the `rptest` harness rather
  than constructed inside the method that draws from it, which reseeded from the system
  entropy pool on every call for no benefit.
- A reviewed Gitleaks finding is recorded in `.gitleaksignore`. Its `generic-api-key` rule
  fired on the algorithm name `XChaCha20-Poly1305` in the release notes, on entropy alone.

### Removed

- Maven Central publishing, in full: the `gradle-nexus.publish-plugin` and its
  `nexusPublishing` block, the `maven-publish` and `signing` setup in `:webauthn`, the
  sources and javadoc jar tasks, and `.github/workflows/publish.yml`. The project ships an
  application, not a library. The workflow also fired on every push to `main` and tried to
  publish upstream's unchanged code under `com.linecorp`, which is not this project's
  namespace.
- The `pom.*` properties in `gradle.properties`. No `.gradle` file read them: `:webauthn`
  hardcoded its own coordinates, so they had been stale metadata for some time.
- The `versionMajor`, `versionMinor`, `versionPatch` and `snapshotBuild` properties, which
  existed only to name the published artifact. The version now lives in
  `app/build.gradle`, next to `versionCode`.

### Security

- BouncyCastle moved from 1.81 to 1.85.2. It is the one flagged dependency that actually
  ships: everything else Snyk reported came from configurations that never reach the APK.
- Netty 4.1.137, Protobuf 3.25.5 and Logback 1.5.37 are enforced across every Gradle
  configuration, including AGP's test harness and ktlint, so build tooling is not left on
  vulnerable transitive releases merely because it is absent from the APK.
- ML-KEM and ML-DSA use BouncyCastle's current low-level APIs instead of their deprecated
  `pqc.crypto` predecessors. Hybrid public/private keys and signatures now reject wrong
  lengths before copying or parsing attacker-controlled data.
- Those length checks first accepted only the 32-byte ML-DSA seed and the 64-byte ML-KEM
  seed, which are what the current APIs write. A vault created earlier carries the
  expanded private key instead, 4032 and 2400 bytes, so every such vault stopped opening
  with `bad ML-DSA seed size 4032` and every device enrolled earlier lost access. Both
  encodings are accepted now. They are told apart by length, BouncyCastle rebuilds the
  same key from either, and a test pins that the two produce byte-identical signatures and
  the same public key. The seed is hashed to derive the expanded key and cannot be
  recovered from it, so a vault written the old way keeps that encoding until its signing
  key is deliberately rotated.
- The BLE advert's block encryption no longer goes through
  `Cipher.getInstance("AES/ECB/NoPadding")`. It asks BouncyCastle for the raw block
  cipher, which is what the CTAP hybrid transport actually specifies. ECB is a rule for
  chaining several blocks and there has only ever been one, so the transformation string
  described the operation inaccurately. A test pins the output against the NIST SP
  800-38A AES-256 vector, so the rewrite is provably byte-identical.
- Snyk resolves only the runtime classpaths. Left to itself it walks every Gradle
  configuration, including the Android Gradle Plugin's internal test-platform ones, and
  reports the gRPC, netty, protobuf and logback stack they carry. None of it is on a
  compile or runtime classpath, and it accounted for around 160 advisories about code
  this project never executes.
- User verification before a hybrid signature is now bound to the Android Keystore.
  `HybridUserVerification` used to release a WebAuthn assertion on the strength of
  `BiometricPrompt`'s success callback, which a rooted device can invoke without anyone
  touching the sensor. It now carries a `CryptoObject` over a key created with
  `setUserAuthenticationRequired` and a zero-second validity window, and answers
  `Verified` only after that key has actually encrypted something. This is the guarantee
  `BiometricVaultLock` already relied on, applied to the second place that needed it.
- Every third-party GitHub Action is pinned to a full commit SHA rather than a moving
  tag, `snyk/actions/setup` included, which was tracking a branch. A tag can be repointed
  by whoever owns the action, and it runs on the runner with the workflow's token.
- Backup is disabled in the `rptest` harness, which was inheriting the platform default
  of allowing it.
- Release builds are signed only when a keystore is configured through `pqvaultStoreFile`
  or `PQVAULT_STORE_FILE`. Without it the APK is left unsigned and the build says so: for
  a credential provider the signing certificate is the app's identity.
- Passkey signatures stay ES256. The algorithm is chosen by each site through
  `pubKeyCredParams`, and no relying party can verify ML-DSA today. Post-quantum is
  applied where it changes the outcome, meaning the key material that sits on a server for
  years.
- The Snyk job calls the `snyk-linux` binary directly instead of the `snyk` shell wrapper
  the setup action installs. That wrapper runs `eval snyk-linux $@`, so
  `--configuration-matching='^(releaseRuntimeClasspath|runtimeClasspath)$'` reached bash as
  a subshell and a pipe rather than as a single argument. The step died on a syntax error,
  no SARIF was written, and 177 dependency alerts stayed open on the Security tab against
  versions this repository had already raised.
- The version floor now also covers `protobuf-java-util`, `protobuf-javalite` and
  `protobuf-kotlin`, and skips `netty-tcnative`, which shares the `io.netty` group but is
  versioned on its own 2.x line and would simply fail to resolve at 4.1.
- Settings are written through `AtomicFile`, read and written under one process-wide lock,
  and bounded in size. `load().copy(...)` followed by `save(...)` from two `SecureSettings`
  instances could interleave, and the loser silently restored an old pinned signing key or
  rollback watermark. Every read-modify-write call site goes through `update {}` instead.
- `Authenticator.cleanup` deleted the wrong Keystore alias. Keys are created under the
  credential id, while cleanup asked for its base64url re-encoding, so the private key
  outlived the credential that named it.
- COSE EC2 public keys encode their coordinates as fixed 32-byte big-endian values.
  `BigInteger.toByteArray()` prepends a zero byte when the high bit is set and drops
  leading zeroes otherwise, so a coordinate could reach a relying party 31 or 33 bytes
  long, which is not what the COSE key format allows.
- Argon2id ceilings drop to 128 MiB, 10 passes and 8 lanes, from 1 GiB, 32 and 64. Those
  parameters arrive inside the vault header, and the old ceiling still let a hostile file
  ask an Android process for a gigabyte. Salt and output lengths are bounded as well.
- The vault framing rejects trailing bytes after the signature, and its bounds check
  subtracts instead of adding, so a length read out of the file cannot overflow into a
  value that passes the check.
- `AuthenticationActivity` is no longer exported. The library starts it from its own
  process, so until now any other application could launch the device-credential prompt.
- The biometric callbacks check `continuation.isActive` before resuming. The framework may
  call back more than once, and resuming a continuation that has already completed throws.
- `:webauthn` moves to `minSdk 30` and its pre-30 device-credential path is deleted, along
  with `KeyguardManagerWrapper`, its transparent activity and the manifest entry for it.
  That path answered with a plain boolean and the signature was produced *after* it, never
  bound to the authentication by a `CryptoObject`, which is the same weakness already
  fixed in `HybridUserVerification`. Everything from API 30 up already went through
  `BiometricPrompt` with `BIOMETRIC_STRONG or DEVICE_CREDENTIAL` and a real `CryptoObject`.
  The key generator loses its fallback to `setUserAuthenticationValidityDurationSeconds`
  at the same time, so a key can no longer stay usable for a few seconds after one unlock:
  every use needs its own authentication. The module is not published and the application
  is `minSdk 30`, so nothing could reach the deleted path.

## 1.1.3 (2025-09-16)

### Changed
- Remove Gson dependency and migrate to kotlinx.serialization for JSON handling
- Update biometric library version from alpha to stable (1.2.0-alpha05 → 1.1.0)

## 1.1.2 (2025-09-09)

### Changed
- Fix build issue from v1.1.1
 
## 1.1.1 (2025-09-08)

### Changed
- Remove unnecessary permissions (USE_FINGERPRINT) from the manifest file.
