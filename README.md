# android-passkeys

A passkey provider for Android 17+ that keeps every passkey on the phone: never synced, never backed up (BE=0, BS=0). It issues two kinds, and every entry says which one it is:

- Classic: ES256, ESP256, PS256 or RS256, in StrongBox where the phone has it.
- Post-quantum: ML-DSA-65 or ML-DSA-87, in the TEE (StrongBox on a Pixel 8 does not generate ML-DSA keys).

Private keys live only in Android Keystore, and every signature needs a fingerprint or screen-lock check. It works with third-party apps through Credential Manager; Discord has been tested.

<img src="docs/provider.jpg" width="300" alt="Provider app showing a classic ES256 passkey in StrongBox">

## Build

Every tool is pinned with [mise](https://mise.jdx.dev): the JDK, the Android SDK and bun.

```shell
mise run android:setup
mise x -- scripts/gradle :provider-app:installDebug
```

Then choose Local passkeys under Settings › Passwords, passkeys & accounts.

`mise run check` runs the tests and lint. `BLUEPRINT.md` is the design and `AGENTS.md` the working rules. A test relying party for both kinds is in `verifier-app` (native) and `web-verifier` ([live](https://commandertvis.github.io/android-passkeys/)).
