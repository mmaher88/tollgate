#!/usr/bin/env bash
# Exports a signed .ipa from the archive. Expects tooling/config.env exported and TEAM_ID set.
#
#   export-ipa.sh [archive] [export dir] [development|app-store]
#
# development (the default) signs for the registered devices, to install over USB.
# app-store signs the same archive again with the distribution certificate and the App
# Store profiles, for upload-testflight.sh.
set -euo pipefail

: "${TEAM_ID:?}" "${TOLLGATE_BUNDLE_ID:?}" "${TOLLGATE_TUNNEL_BUNDLE_ID:?}" "${RUNNER_TEMP:?}"

ARCHIVE="${1:-build/Tollgate.xcarchive}"
EXPORT_DIR="${2:-build/export}"
KIND="${3:-development}"
PLIST="$RUNNER_TEMP/ExportOptions-$KIND.plist"

case "$KIND" in
    development)
        METHOD=debugging
        CERTIFICATE="Apple Development"
        APP_PROFILE="${TOLLGATE_APP_PROFILE:?}"
        TUNNEL_PROFILE="${TOLLGATE_TUNNEL_PROFILE:?}"
        OPTION="<key>thinning</key>
    <string>&lt;none&gt;</string>"
        ;;
    app-store)
        METHOD=app-store-connect
        CERTIFICATE="Apple Distribution"
        APP_PROFILE="${TOLLGATE_APP_STORE_PROFILE:?}"
        TUNNEL_PROFILE="${TOLLGATE_TUNNEL_STORE_PROFILE:?}"
        # Keep the build number CI stamped, which the app shows under Diagnostics.
        OPTION="<key>manageAppVersionAndBuildNumber</key>
    <false/>"
        ;;
    *)
        echo "usage: $0 [archive] [export dir] [development|app-store]" >&2
        exit 2
        ;;
esac

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>${METHOD}</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>teamID</key>
    <string>${TEAM_ID}</string>
    <key>signingCertificate</key>
    <string>${CERTIFICATE}</string>
    <key>provisioningProfiles</key>
    <dict>
        <key>${TOLLGATE_BUNDLE_ID}</key>
        <string>${APP_PROFILE}</string>
        <key>${TOLLGATE_TUNNEL_BUNDLE_ID}</key>
        <string>${TUNNEL_PROFILE}</string>
    </dict>
    ${OPTION}
</dict>
</plist>
EOF

xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportPath "$EXPORT_DIR" -exportOptionsPlist "$PLIST"
ls -la "$EXPORT_DIR"
