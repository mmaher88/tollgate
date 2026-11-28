#!/usr/bin/env bash
# Uploads an App Store-signed .ipa (export-ipa.sh ... app-store) to App Store Connect.
# Apple processes the build for a few minutes before it appears in TestFlight. Runs on the
# macOS CI runner only.
set -euo pipefail

: "${ASC_UPLOAD_KEY_ID:?}" "${ASC_UPLOAD_ISSUER_ID:?}" "${ASC_UPLOAD_KEY_P8_BASE64:?}" "${RUNNER_TEMP:?}"

IPA="${1:?usage: upload-testflight.sh path/to/Tollgate.ipa}"
[ -f "$IPA" ] || { echo "error: $IPA not found" >&2; exit 1; }

# altool is given the key's ID and reads AuthKey_<ID>.p8 from this directory.
export API_PRIVATE_KEYS_DIR="$RUNNER_TEMP/asc-keys"
trap 'rm -rf "$API_PRIVATE_KEYS_DIR"' EXIT
mkdir -p "$API_PRIVATE_KEYS_DIR"
chmod 700 "$API_PRIVATE_KEYS_DIR"
echo "$ASC_UPLOAD_KEY_P8_BASE64" | base64 --decode > "$API_PRIVATE_KEYS_DIR/AuthKey_$ASC_UPLOAD_KEY_ID.p8"

xcrun altool --upload-app --type ios --file "$IPA" \
    --apiKey "$ASC_UPLOAD_KEY_ID" --apiIssuer "$ASC_UPLOAD_ISSUER_ID"
