#!/usr/bin/env bash
# Builds the StrongBox probe APK without Gradle, using the mise-pinned JDK and Android SDK.
# Usage: spikes/strongbox-probe/build.sh   (from the repository root)
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../.. && pwd)"

SDK="$(cd "$ROOT" && MISE_ENV=android mise where android-sdk)"
JDK_DIR="$(cd "$ROOT" && mise where http:jdk)"
if [ -d "$JDK_DIR/Contents/Home" ]; then JAVA_HOME="$JDK_DIR/Contents/Home"; else JAVA_HOME="$JDK_DIR"; fi
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"

PLATFORM="$SDK/platforms/android-37.0/android.jar"
BT="$SDK/build-tools/37.0.0"
OUT=build
rm -rf "$OUT" && mkdir -p "$OUT/classes" "$OUT/dex"

"$BT/aapt2" link -o "$OUT/base.apk" --manifest AndroidManifest.xml -I "$PLATFORM" \
  --min-sdk-version 37 --target-sdk-version 37 --version-code 1 --version-name 0.1

javac -source 8 -target 8 -Xlint:-options -bootclasspath "$PLATFORM" -d "$OUT/classes" \
  $(find src -name '*.java')

"$BT/d8" --min-api 37 --lib "$PLATFORM" --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')

cp "$OUT/base.apk" "$OUT/unsigned.apk"
(cd "$OUT/dex" && zip -q -j ../unsigned.apk classes.dex)
"$BT/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS=debug.keystore   # kept outside build/ so every build signs with the same key and installs as an update
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias probe \
  -keyalg RSA -keysize 2048 -validity 365 -dname "CN=strongbox-probe" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT/strongbox-probe.apk" "$OUT/aligned.apk"
echo "$OUT/strongbox-probe.apk"
