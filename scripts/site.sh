#!/usr/bin/env bash
# Regenerates site/: what the GitHub Pages user site (the rpId) must serve at its root, namely .nojekyll and
# .well-known/assetlinks.json. The person copies site/ into that repository and pushes it; nothing here publishes.
# web-verifier itself is deployed from this repository by .github/workflows/pages.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

rp_gradle=$(sed -n 's/^localPasskeys.rpId=//p' gradle.properties)
rp_web=$(sed -n 's/^export const RP_ID = "\(.*\)";$/\1/p' web-verifier/src/config.ts)
if [[ -z "$rp_gradle" || "$rp_gradle" != "$rp_web" ]]; then
  echo "rpId mismatch: gradle.properties has '$rp_gradle', web-verifier/src/config.ts has '$rp_web'" >&2
  exit 1
fi

scripts/gradle :verifier-app:assembleDebug -q
apk=verifier-app/build/outputs/apk/debug/verifier-app-debug.apk
apksigner=$(ls -d "$ANDROID_HOME"/build-tools/*/apksigner | sort -V | tail -1)
fingerprint=$("$apksigner" verify --print-certs "$apk" | awk -F': ' '/certificate SHA-256 digest/ { print $NF; exit }' | sed 's/../&:/g; s/:$//' | tr a-f A-F)
[[ -n "$fingerprint" ]] || { echo "could not read the verifier-app signing certificate" >&2; exit 1; }

rm -rf site
mkdir -p site/.well-known
touch site/.nojekyll
cat > site/.well-known/assetlinks.json <<EOF
[
  {
    "relation": ["delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"],
    "target": {
      "namespace": "android_app",
      "package_name": "dev.localpasskeys.verifier",
      "sha256_cert_fingerprints": ["$fingerprint"]
    }
  }
]
EOF
echo "site/ ready for https://$rp_gradle (verifier-app signed by $fingerprint)"
