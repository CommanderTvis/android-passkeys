# android-passkeys

A passkey provider for Android 17+ that keeps every passkey on the phone: never synced, never backed up. It issues two kinds:

- Classic: ES256, ESP256, PS256 or RS256, in StrongBox where the phone has it.
- Post-quantum: ML-DSA-65 or ML-DSA-87, in the TEE (StrongBox on a Pixel 8 does not generate ML-DSA keys). As far as we know, the Pixel 11's Titan M3 will hold ML-DSA keys in StrongBox; the provider tries StrongBox first, so it will use it there.

Private keys live only in Android Keystore, and every signature needs a fingerprint or screen-lock check. It works with third-party apps through Credential Manager; Discord has been tested.

<table>
  <tr>
    <td><img src="docs/provider.jpg" width="260" alt="Provider app showing a classic ES256 passkey in StrongBox"></td>
    <td><img src="docs/settings.png" width="260" alt="Passwords & passkeys settings: 1Password preferred, Local passkeys on, Google off"></td>
  </tr>
  <tr>
    <td align="center">The provider app</td>
    <td align="center">Recommended settings</td>
  </tr>
</table>

## Install

A signed nightly APK is published every night that has new commits: [android-passkeys-nightly.apk](https://github.com/CommanderTvis/android-passkeys/releases/download/nightly/android-passkeys-nightly.apk) ([release](https://github.com/CommanderTvis/android-passkeys/releases/tag/nightly)).

### Recommended settings

Keep your password manager as the preferred service and turn Local passkeys on as an additional service. Passwords stay in the password manager; new passkeys can go to Local passkeys, which the save sheet offers next to it. The second screenshot above shows this setup.

## Build

Every tool is pinned with [mise](https://mise.jdx.dev): the JDK, the Android SDK and bun.

```shell
mise run android:setup
mise x -- scripts/gradle :provider-app:installDebug
```

Then choose Local passkeys under Settings › Passwords, passkeys & accounts.

`mise run check` runs the tests and lint. A test relying party for both kinds is in `verifier-app` (native) and `web-verifier` ([live](https://commandertvis.github.io/android-passkeys/verifier/)).

## License

[Apache-2.0](LICENSE)
