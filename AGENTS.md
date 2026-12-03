# AGENTS.md

Local, device-bound Android passkeys in two kinds, classic and post-quantum (ML-DSA). `BLUEPRINT.md` is the spec and the contract: read it before changing behaviour, and keep it in line with the code in the same change.

## Toolchain

Every tool comes from mise (`mise.toml`, `mise.lock`): Temurin 21, the Android SDK and bun. Do not use a machine JDK, Homebrew, SDKMAN, Node.js or npm. Python helpers, if any, run with `uv run` or `uvx`.

Run Gradle as `mise x -- scripts/gradle <tasks>`; the script points `JAVA_HOME` at the mise JDK. Prefer the tasks:

```shell
mise run android:setup    # once per machine: platform 37.2, build-tools, platform-tools, emulator, system image
mise run check            # webauthn-core tests, both APKs, Android lint — run before reporting any change done
mise run web:test         # web-verifier: tsc, bun test, build
mise run provider:test    # needs a connected Android 17 phone or emulator
mise run verifier:test    # needs a connected Android 17 phone or emulator
mise run site             # regenerate site/
```

## Layout

- `webauthn-core/`: Kotlin/JVM. CBOR, COSE, authenticator data, android-key attestation, the relying-party checks. Its tests write the shared vectors; `mise run check` copies them to `fixtures/vectors.json`.
- `provider-app/`: the CredentialProviderService. Private keys live only in Android Keystore.
- `verifier-app/`: the native relying party, in-process, with a Room store.
- `web-verifier/`: the browser relying party in TypeScript, a second implementation kept honest by the same vectors.
- `fixtures/pixel8/`: real registrations and assertions from a Pixel 8, verified against Google's roots by all three verifiers. Regenerate them only from a real phone.
- `site/`: generated `assetlinks.json` for the `commandertvis.github.io` user-site repository; the user copies it there and pushes it. Never push it yourself. `.github/workflows/pages.yml` deploys the project page, rendered from `README.md` by `scripts/readme-page.ts`, to `/android-passkeys/` and `web-verifier` to `/android-passkeys/verifier/`.
- `.github/workflows/nightly.yml`: at 03:00 UTC, when there are commits since the `nightly` tag, tests, lints and builds the provider's release APK, signs it with the key behind `signing/android-cert.pem` (repository secret `ANDROID_SIGNING_KEY`, base64 PKCS#8 DER), and publishes the moving `nightly` and a dated `nightly-YYYY-MM-DD` prerelease. Never commit a `.pk8`.
- `spikes/`: throwaway probes; `strongbox-probe` builds without Gradle.

## Rules that are easy to break

- A credential's kind comes from its COSE key. The credential-ID prefix and AAGUID are cross-checks that must agree with it.
- Key placement: on a phone with StrongBox, classic keys go to StrongBox with no fallback, and ML-DSA tries StrongBox and then the TEE. Without StrongBox, everything goes to the TEE. A software key is deleted and refused. The provider disables itself only when it finds no hardware Keystore.
- The rpId is set in `gradle.properties` and `web-verifier/src/config.ts`; `mise run site` fails if they differ.
- Kotlin builds with warnings as errors. Change Kotlin and TypeScript verification logic in pairs, and add a vector for every new rejection.
- Connected tests make keys without per-use authentication so they run unattended. The BiometricPrompt and Credential Manager paths are covered by the manual checklist in `BLUEPRINT.md`.
