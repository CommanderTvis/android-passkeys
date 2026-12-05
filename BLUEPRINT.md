---
id: dual-kind-device-bound-passkeys
type: goal-and-requirements
status: draft
title: Device-bound Android passkeys, classic and post-quantum
tags: [product, scope, android, webauthn, post-quantum]
---
# Device-bound Android passkeys, classic and post-quantum

## Goal

Build an Android credential provider that creates passkeys whose private keys are generated in and never leave Android Keystore secure hardware, so every credential is device-bound (BE=0, BS=0) and cannot be synced. The provider issues two kinds of passkey: classic (ECDSA, EdDSA and RSA) and post-quantum (ML-DSA), and it accepts every algorithm a WebAuthn Level 3 site can request that Keystore can hold in hardware. Every credential is exactly one kind, and the kind is visible to the user in the provider UI and to the relying party in the registration it receives.

There is no backend. The relying-party side is played by client-side verifiers, a companion Android app and a static web page, which create challenges, keep registrations locally, and verify every response on the device that receives it. The only hosted thing is a set of static files that gives the rpId an HTTPS origin.

It is for two audiences. Relying-party developers who need non-syncable passkeys get a provider and verifiers that show how to require BE=0 and how to tell the two kinds apart, with verification code they can lift into their own server. Engineers evaluating post-quantum WebAuthn get a working end-to-end path, phone to verifier, on real hardware.

Android 17 is the only Android target: both apps set their minimum SDK to it, because ML-DSA in Keystore starts there and one floor keeps one code path per kind.

The whole system is built with Claude Code in one repository. This document is the contract it builds against.

## What gets built

Four deliverables, three of them in one Kotlin codebase.

| Deliverable | Runs on | Role |
|---|---|---|
| `provider-app` | Android 17+ | CredentialProviderService, Keystore key generation, signing UI |
| `webauthn-core` | Kotlin/JVM library, used by both apps | Authenticator data, COSE key encoding and decoding, flag handling, kind classification, verification |
| `verifier-app` | Android 17+ | Native relying party: challenges, registration and assertion verification, BE=0 policy, per-kind account view, all in-process |
| `web-verifier` | Static files in any browser | Browser relying party for Chrome on Android and hybrid from a desktop; same checks as `verifier-app`, run in the page |

`webauthn-core` is shared on purpose: the bytes the provider writes and the bytes `verifier-app` parses come from one encoder/decoder pair. `web-verifier` is a second implementation, kept honest by running the same JSON test vectors that `webauthn-core` emits.

> [!IMPORTANT]
> A client-side verifier proves that the provider's output is correct and that the kinds are told apart correctly. It is not an authentication system: the challenge and the verdict live on the same device as the user, so nothing is protected from that device. A real relying party runs the same checks on its own server, and `webauthn-core`'s verifier is written to be lifted into one.

### Shape of the system

```mermaid
flowchart LR
  subgraph Phone["Android device"]
    Browser["Chrome"]
    Hybrid["Hybrid authenticator<br/>(QR + BLE, system)"]
    subgraph Verifier["verifier-app"]
      VCore["webauthn-core verifier"]
      VDB[("Room: accounts + credentials")]
    end
    CM["Credential Manager<br/>(system)"]
    subgraph Provider["provider-app"]
      Svc["CredentialProviderService"]
      UI["Selection + BiometricPrompt UI"]
      Store[("Room: credential metadata")]
      Core1["webauthn-core encoder"]
    end
    KS[["Android Keystore<br/>StrongBox where present<br/>TEE otherwise"]]
  end
  Desktop["Desktop browser"]
  subgraph Static["Static HTTPS origin (rpId)"]
    Page["web-verifier page<br/>(verifies in the browser, IndexedDB)"]
    AL["/.well-known/assetlinks.json"]
  end
  Verifier --> CM
  Browser -- loads --> Page
  Desktop -- loads --> Page
  Browser --> CM
  Desktop -- "QR + BLE proximity, tunnelled CTAP2" --> Hybrid
  Hybrid --> CM
  CM --> Svc
  Svc --> UI
  UI --> KS
  Svc --> Store
  Svc --> Core1
  Svc -- "checks native caller" --> AL
```

### The two kinds

The provider offers every COSE algorithm a WebAuthn Level 3 site can list in `pubKeyCredParams` that Android 17 Keystore can generate and sign with in secure hardware. Each one belongs to exactly one kind.

| COSE alg | Name | Kind | COSE `kty` | Public key | Signature | Offered |
|---|---|---|---|---|---|---|
| -7 / -9 | ES256 / ESP256 (P-256) | Classic | EC2 (2) | 65 B | about 72 B | Yes |
| -35 / -51 | ES384 / ESP384 (P-384) | Classic | EC2 (2) | 97 B | about 104 B | No: StrongBox does not implement P-384 |
| -36 / -52 | ES512 / ESP512 (P-521) | Classic | EC2 (2) | 133 B | about 139 B | No: StrongBox does not implement P-521 |
| -8 / -19 | EdDSA / Ed25519 | Classic | OKP (1) | 32 B | 64 B | No: StrongBox does not implement Ed25519 |
| -257 | RS256 (RSASSA-PKCS1-v1_5, 2048-bit) | Classic | RSA (3) | 256 B modulus | 256 B | Yes |
| -37 | PS256 (RSASSA-PSS, 2048-bit) | Classic | RSA (3) | 256 B modulus | 256 B | Yes |
| -48 | ML-DSA-44 | Post-quantum | AKP (7) | 1312 B | 2420 B | No: Android 17 Keystore does not expose it, and software keys are ruled out |
| -49 | ML-DSA-65 | Post-quantum | AKP (7) | 1952 B | 3309 B | Yes, in the TEE (StrongBox when a chip implements it) |
| -50 | ML-DSA-87 | Post-quantum | AKP (7) | 2592 B | 4627 B | Yes, in the TEE (StrongBox when a chip implements it) |

The provider never offers a classical algorithm StrongBox cannot hold, or a post-quantum one neither StrongBox nor the TEE can hold: P-384, P-521, Ed25519, Ed448 (-53), secp256k1 (-47) and ML-DSA-44 stay unsupported, as do deprecated ones such as RS1. The set is the same on every phone, with or without StrongBox, so a site sees the same behaviour everywhere. StrongBox implements a small set (P-256 ECDSA and RSA 2048 are the guaranteed ones), so a site that lists only an unsupported algorithm gets NotSupportedError. A new classical algorithm joins the provider when StrongBox can hold its keys, a new post-quantum one when the TEE can, and its kind is fixed in the table above when it joins.

| Property | Classic | Post-quantum |
|---|---|---|
| COSE `kty` | EC2, OKP or RSA | AKP |
| Availability on Android 17 | Every device | Devices whose TEE or StrongBox implements ML-DSA |
| Keystore location | StrongBox on phones that have it, TEE on phones that do not | StrongBox if the chip accepts ML-DSA, TEE otherwise |
| Provider UI label | "Classic · <alg name>" with a key icon, for example "Classic · ES384" | "Post-quantum · <alg name>" with a distinct shield icon, for example "Post-quantum · ML-DSA-87" |
| AAGUID | Classic AAGUID | Post-quantum AAGUID |

A verifier classifies a credential by its COSE key alone: kty EC2, OKP or RSA with a classical alg from the table is classic, kty AKP with an ML-DSA alg is post-quantum, and anything else is rejected. The AAGUID and the credential-ID prefix are cross-checks; a mismatch between them and the COSE key fails the registration.

### Choosing the algorithm

The provider walks `pubKeyCredParams` in the order the site listed it and takes the first algorithm it offers on this device. It does not reorder to prefer post-quantum or classic: the site's order is the site's policy. If no listed algorithm is offered, the provider returns no CreateEntry and the ceremony fails with NotSupportedError.

### Credential ID layout

A credential ID is 33 bytes: one kind byte (`0x01` classic, `0x02` post-quantum) followed by 32 random bytes. The provider uses the random part as the Keystore alias suffix. The prefix lets the provider route an assertion to the right signer without a database read, and lets a verifier cross-check its COSE-derived classification.

### Registration

```mermaid
sequenceDiagram
  participant V as verifier-app or web-verifier
  participant CM as Credential Manager
  participant P as provider-app
  participant KS as Keystore
  V->>V: make challenge, pick user handle for this kind, list same-kind excludeCredentials
  V->>CM: createCredential (pubKeyCredParams, attestation direct)
  CM->>P: BeginCreatePublicKeyCredentialRequest
  P->>P: take first listed alg it offers on this device
  P-->>CM: CreateEntry labelled with the kind
  CM->>P: user selects entry (PendingIntent)
  P->>P: verify caller (allowlist for browsers, assetlinks for native apps)
  P->>P: clientDataHash: from browser, or build clientDataJSON for native caller and hash it
  P->>KS: generate key, attestationChallenge = clientDataHash, user auth required
  KS-->>P: public key + attestation chain
  P->>P: authData (UP, UV, AT, BE=0, BS=0), sign authData||clientDataHash after BiometricPrompt
  P-->>V: attestationObject (fmt android-key)
  V->>V: verify chain, challenge, BE=0, classify kind from COSE key, store locally
```

The two clientDataHash paths are the only place the browser and native flows differ. A browser passes `clientDataHash` through CallingAppInfo and its origin is trusted once the browser is on the privileged allowlist. `verifier-app` passes no hash: the provider resolves its signing certificate, checks it against the static `https://<rpId>/.well-known/assetlinks.json` (an `android_app` statement for its package and certificate, with relation `delegate_permission/common.get_login_creds` or `delegate_permission/common.handle_all_urls`; many sites, PayPal among them, declare only the latter, and other passkey providers accept either), writes clientDataJSON with origin `android:apk-key-hash:<hash>`, and hashes it.

If `pubKeyCredParams` lists only ML-DSA and the device cannot generate ML-DSA keys, the provider returns no CreateEntry and the ceremony fails with NotSupportedError. If the list puts ML-DSA first and also lists classical algorithms, the provider creates a credential with the first classical one and its entry reads, for example, "Classic · ES256 (post-quantum unavailable on this device)"; the verifier labels the resulting credential classic because its COSE key says so.

### Hybrid from a desktop browser

The desktop browser loads `web-verifier` from the static origin and shows a QR code; the user scans it with the phone, BLE proves proximity, and CTAP2 messages travel through the platform's tunnel service to the phone's system hybrid authenticator, which hands the request to Credential Manager and so to this provider. The provider sees it as a browser-style caller: the desktop client supplies clientDataHash and the origin. Signing, labelling and the no-downgrade rule are the same as on the phone, and the desktop page verifies the response itself.

If an ML-DSA registration or assertion does not fit in the hybrid message limit, the post-quantum kind is not offered over hybrid: the provider returns no entry for an ML-DSA-only request, and a mixed request falls back to a labelled classic credential. The attestation format is not changed to fit.

### Assertion

The provider answers BeginGetCredentialRequest with one entry per matching credential, each carrying its kind label. After selection it shows BiometricPrompt bound to a Signature CryptoObject for that key, signs authData||clientDataHash, increments the stored sign count, and returns the assertion. The verifier looks up the credential in its local store, verifies with the stored COSE key's algorithm, and records which kind satisfied the login. Both verifiers have a "PQ-only" step-up screen that accepts only a post-quantum assertion.

## Decisions

### Provider architecture

A custom CredentialProviderService is the only route that gives device-bound keys in Android secure hardware while staying interoperable with browsers and other apps through standard WebAuthn.

!control select provider-architecture
= Own CredentialProviderService speaking WebAuthn — works with any WebAuthn RP and with Chrome, so relying-party code stays standard
- App-to-server Keystore signing without WebAuthn — a fraction of the code when one app and one server are the only parties
- Roaming FIDO2 security key policy — no Android code at all, but no post-quantum and an extra device per user

### Where the private key lives

!control select key-storage
= StrongBox where the phone has it, TEE otherwise — installs on every Android 17 phone, keeps classic keys in StrongBox where it exists, and runs ML-DSA in the TEE where StrongBox does not accept it
- StrongBox only — a separate secure element with its own CPU and storage, but no ML-DSA where StrongBox does not implement it, and no install on phones without StrongBox
- StrongBox required for classic, TEE for post-quantum — the strongest classic isolation, at the cost of not installing on phones without StrongBox
- TEE only — one code path and predictable performance, giving up StrongBox on devices that have it

The choice is made per phone, then per algorithm. On a phone that reports `FEATURE_STRONGBOX_KEYSTORE`, every classic key is generated with `setIsStrongBoxBacked(true)` and a StrongBoxUnavailableException is a refusal, never a cue to retry in the TEE; an ML-DSA key is first requested in StrongBox and, when StrongBox refuses it, generated in the TEE. On a phone without StrongBox, every key is generated in the TEE. No key is ever generated in software. The provider UI shows where each key lives, for example "Classic · ES256 · StrongBox" or "Post-quantum · ML-DSA-65 · TEE". Neither app declares StrongBox as a required feature, so both install on any Android 17 phone. The provider disables itself only when the phone has no TEE either: on first start and after each OS update it generates a throwaway P-256 key and reads its KeyInfo security level, and if that level is software or unknown it registers no create or get entries and its settings screen says that the phone has no hardware-backed Keystore. It is otherwise enabled. Verifiers read the attestation extension, accept StrongBox or TEE for either kind, record the level next to the kind, and always reject a software-level key. A verifier policy may demand StrongBox for an account; the provider never fakes it.

### Algorithms the provider offers

!control multi signature-algorithms
[x] ECDSA P-256 (ES256, ESP256) — the WebAuthn default; nearly every site lists ES256 first, and every StrongBox implements it
[x] RSA 2048 (RS256, PS256) — still listed by older enterprise and Windows-era sites, and implemented by StrongBox
[x] ML-DSA-65 and ML-DSA-87 — the post-quantum kind, in StrongBox where a chip accepts it and in the TEE otherwise
[ ] ECDSA P-384, P-521 and EdDSA Ed25519 — add when StrongBox HALs implement them; the TEE does today

### How the same account holds both kinds

WebAuthn keys a discoverable credential by (rpId, user handle), and creating a second one for the same pair replaces the first. A user who registers a classic and then a post-quantum passkey for one account would lose the classic one under a spec-faithful provider.

!control select dual-kind-identity
= RP issues one user handle per kind and maps both to one account — spec-faithful, so the verifiers' flow also works with other compliant providers
- Provider keys its store by (rpId, user handle, kind) — one user handle per account, at the cost of a deliberate deviation from WebAuthn that only this provider honours
- One credential per account; replacing it changes kind — simplest data model, but no side-by-side comparison

Each registration ceremony lists only same-kind credentials in `excludeCredentials`. Listing the other kind would make a compliant provider return InvalidStateError.

### How the kind is made visible

!control multi kind-distinction-channels
[x] COSE key type and alg — the source of truth; a verifier needs nothing else to classify a credential
[x] Provider UI label and icon on every create and get entry — the user sees which kind they are creating or using
[x] Per-kind AAGUID — lets attestation-aware RPs and metadata tooling tell the kinds apart without parsing keys
[x] Credential-ID kind byte — routes signing in the provider without a database read and gives the verifier a cross-check

### Attestation format

!control select attestation-format
= android-key — carries the Keystore attestation chain, so a verifier can check hardware binding, whether the key is in StrongBox or the TEE, and patch level
- none — smallest response and no chain validation, but a verifier cannot tell a hardware key from a software one
- packed self-attestation — widely parsed by RP libraries, but proves only possession of the key

The provider produces android-key whenever the relying party asks for attestation (`"direct"` or `"enterprise"`). Both verifiers request `attestation: "direct"`, and both bundle the Google hardware attestation root certificates rather than fetching them. When a relying party asks for `"none"` or `"indirect"`, or does not say, the provider returns the `none` format (empty `attStmt`, AAGUID kept), as WebAuthn §5.4.7 has a client do. Hybrid is the exception: Play services forwards the desktop's CTAP `makeCredential`, which carries no conveyance preference, so the request has no `attestation` field. For that caller (`com.google.android.gms`, a supplied clientDataHash, no `attestation`) the provider always returns android-key, and the desktop browser applies the relying party's preference, replacing the statement with `none` where it asked for none. Third-party sites such as Discord ask for `"none"` and reject an attestation statement their library cannot validate; Discord, for one, refuses android-key and accepts `none`. The key is still generated with an attestation challenge and signed over behind BiometricPrompt either way, so the UV flag stays true.

### Client surfaces

!control multi client-surfaces
[x] Native Android app through Credential Manager — no browser in the path, so the post-quantum flow can be proven first
[x] Chrome on Android — the main browser target, and the privileged allowlist covers it
[ ] Firefox on Android — add once it routes WebAuthn to third-party providers with the same origin handling
[x] Hybrid (QR, CTAP over BLE) to a desktop browser — lets the phone's device-bound passkey sign in on a laptop without the key leaving the phone

The native surface is `verifier-app`; Chrome on Android and the desktop browser both load `web-verifier`. Hybrid carries multi-KB ML-DSA messages (public key, signature and android-key chain), which is the tightest constraint in the design; the classic kind is expected to fit comfortably.

### Web verifier language

!control select web-verifier-language
= TypeScript bundled with bun, checked against webauthn-core's JSON test vectors — no Node.js toolchain, and the vectors keep the two implementations in agreement
- Kotlin/JS compiled from webauthn-core — one implementation everywhere, but the Kotlin/JS Gradle plugin downloads and runs its own Node.js
- Plain JavaScript with no build step — nothing to install, at the cost of type checking on the byte-level parsing

### ML-DSA verification

!control select ml-dsa-verification
= Bouncy Castle in verifier-app and @noble/post-quantum in web-verifier — maintained ML-DSA on each runtime, with no dependence on the device's crypto providers
- Android platform Signature provider in verifier-app — no extra dependency, if Android 17 exposes ML-DSA verification outside Keystore
- Both libraries plus a cross-verification test vector set — catches an implementation bug in either, at the cost of more vectors to maintain

### Where registrations are kept

With no backend, each verifier keeps its own accounts and credentials. A registration made in `verifier-app` is unknown to `web-verifier` and the other way round.

!control select rp-datastore
= Local to each verifier: Room in verifier-app, IndexedDB in web-verifier — nothing leaves the device, and each surface is testable alone
- Local stores plus JSON export and import — lets one registration be verified on both surfaces, at the cost of an import path to secure

### Where the rpId's origin comes from

Chrome, hybrid and the provider's native-caller check all need a real HTTPS origin for the rpId, with `assetlinks.json` at the root of that origin. Static files are enough; nothing on that origin executes code on a server.

!control select rp-hosting
= GitHub Pages user site, commandertvis.github.io — free static HTTPS whose origin root can serve assetlinks.json, with no domain to buy
- GitHub Pages on a custom domain — an rpId that is not tied to a GitHub account, at the cost of owning a domain
- Cloudflare Pages — same static model, with faster deploys and preview URLs per branch
- No hosted origin, native-only with a pinned caller — zero hosting, but Chrome and hybrid have to be unticked and the provider trusts verifier-app by a built-in certificate pin

The rpId is `commandertvis.github.io`, lowercase, and is set in one place (`gradle.properties` and `web-verifier/src/config.ts` read the same value). `web-verifier` is deployed from this repository (`android-passkeys`) by a GitHub Actions Pages workflow, so it is served at `https://commandertvis.github.io/android-passkeys/`, as the working demo under the project page rendered from `README.md`; its origin is still `https://commandertvis.github.io`, which is all WebAuthn compares against the rpId. Android looks for Digital Asset Links at the domain root, which only the user-site repository serves, so `mise run site` prepares `site/` for it: `.nojekyll` (without it Pages drops `.well-known/`) and `.well-known/assetlinks.json` generated from the key that signs `verifier-app`. Publishing that is copying `site/` into the user-site repository and pushing it, which the person does.

### Android UI toolkit

!control select provider-ui
= Jetpack Compose — current Android default, and the selection, settings and verifier screens are small
- Android Views — only if a Credential Manager UI hook turns out to need it

### Test targets

!control multi test-targets
[x] JVM unit tests for webauthn-core — round-trips authData and COSE for both kinds on every build
[x] Android 17 emulator — has no StrongBox, so it exercises the TEE fallback path on every build (its KeyMint reports TEE but is software, and its attestation does not chain to the Google root, so verifiers reject its keys)

## How it is built and run

### Repository layout

```text
.
├── BLUEPRINT.md
├── AGENTS.md                 # build, test and toolchain rules for Claude Code
├── mise.toml, mise.lock      # JDK, Android SDK, bun, tasks
├── scripts/                  # gradle (wrapper under the mise JDK), site.sh
├── settings.gradle.kts
├── gradle/libs.versions.toml
├── webauthn-core/            # Kotlin/JVM library and tests; emits the shared test vectors
├── fixtures/                 # vectors.json, pixel8/ (real registrations and assertions from a phone)
├── provider-app/             # Android application, minSdk 37 (Android 17)
├── verifier-app/             # native relying party, minSdk 37
├── web-verifier/             # TypeScript, bun; builds to web-verifier/dist
├── .github/workflows/        # pages.yml: project page (README.md plus web-verifier demo) at /android-passkeys/
├── site/                     # generated for the user-site repo: .nojekyll, .well-known/assetlinks.json
└── spikes/                   # throwaway hardware probes, such as strongbox-probe
```

### Toolchain

Every tool is pinned with mise, the same way the tereditor repository does it, so a fresh checkout needs no machine JDK, no Android Studio and no SDKMAN. `mise.toml` pins the JDK (Eclipse Temurin 21 through mise's `http:` backend, one URL and SHA-256 per platform), bun and the Android SDK command-line tools; mise sets `ANDROID_HOME` to that install and puts `sdkmanager` on PATH, and the `android:setup` task installs the platform, build-tools, platform-tools, the emulator and an Android 17 system image into it; the emulator has no StrongBox and covers the TEE fallback path. Unlike tereditor, the Android SDK sits in `mise.toml` rather than a separate `mise.android.toml`: every module except `web-verifier` needs it, so a separate `MISE_ENV` would only prefix every command. `lockfile = true` is set and `mise.lock` is committed.

The apps compile against the Android 37.2 platform because Compose 1.13 requires 37.1 or newer; `minSdk` and `targetSdk` stay at 37, so nothing older than Android 17 installs them.

!control select toolchain-manager
= mise with committed locks, Android SDK included — one pinned, checksummed toolchain per checkout, matching the tereditor repository
- SDKMAN for the JDK and Android Studio's SDK manager — familiar, but versions drift per machine and nothing records them
- Gradle toolchains plus a documented manual SDK install — no extra tool, but the Android SDK and bun stay unpinned

No Node.js: `web-verifier` is built and tested with the mise-pinned `bun`. Any Python helper runs with `uv run` or `uvx`. Gradle runs through the wrapper under the mise JDK. There is no server process to start. `mise run site` regenerates `site/`; the person copies it into the user-site repository and pushes.

```toml
# mise.toml (excerpt)
[settings]
lockfile = true

[tools]
android-sdk = { version = "22.0", os = ["macos", "linux"] }
bun = "1.4.5"
# plus [tools."http:jdk"]: Temurin 21, one URL and SHA-256 per platform
```

Every command Claude Code runs goes through a mise task, so the pinned tools are always the ones used.

```shell
mise run android:setup    # sdkmanager installs platform, build-tools, platform-tools, emulator image
mise run check            # webauthn-core tests (vectors, phone fixtures), both APKs, Android lint
mise run provider:test    # connected: every offered algorithm generated, placed, attested and verified
mise run verifier:test    # connected: shared vectors and phone fixtures verified on ART
mise run web:test         # bun install, tsc, bun test, bun run build in web-verifier
mise run site             # regenerate site/ from the verifier-app signing key and the web build
```

The connected tests run unattended, so their keys are generated without per-use authentication. Choosing the provider in Settings, the Credential Manager sheet, the fingerprint prompt, Chrome and hybrid need a person and are not covered by automated tests.

## Invariants

- Every credential the provider creates has BE=0 and BS=0 in its authenticator data.
- A private key is generated inside StrongBox when the phone has it and StrongBox accepts the algorithm, and inside the TEE otherwise, never in software. On a phone with StrongBox, a classic key is never in the TEE, and on a phone with neither StrongBox nor TEE the provider is disabled; every private key is non-exportable, and requires user authentication for every signature. No code path holds private key material in app memory or storage.
- Every credential is exactly one kind and one COSE algorithm, both fixed at creation. There are no composite or hybrid signatures.
- A verifier derives a credential's kind from its COSE key only. AAGUID and credential-ID prefix must agree with it, and a disagreement rejects the registration.
- The provider never downgrades silently. A request that allows only ML-DSA fails on a device without ML-DSA support, and a mixed request that falls back to a classical algorithm says so in the provider UI.
- The provider follows the order of `pubKeyCredParams` and offers only algorithms whose keys Keystore holds in secure hardware.
- Both verifiers reject any registration with BE=1.
- `excludeCredentials` in a ceremony lists only credentials of the kind being registered.
- The provider verifies the calling app before signing: privileged allowlist for browsers, Digital Asset Links (`get_login_creds` or `handle_all_urls`) for native apps.
- Nothing in the system runs server-side code. The hosted origin serves static files only.

## Out of scope

- Any backend: no server-side verifier, account service, or database. A production RP lifts `webauthn-core`'s verifier into its own server.
- Android 16 and earlier. Neither app installs there.
- Syncing, backup, or export of credentials. A lost device means re-registration.
- Composite or dual-signature schemes that combine a classical algorithm and ML-DSA in one credential, even if a site lists a composite COSE algorithm. They cannot be one hardware key, and they would blur the line between the kinds.
- Android Enterprise policy integration for managed fleets.
- Patching third-party RP libraries to accept AKP keys; the two verifiers here are the only ones built.
