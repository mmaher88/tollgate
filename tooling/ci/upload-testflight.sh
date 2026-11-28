#!/usr/bin/env bash
# Signs the archive for App Store distribution and uploads it to TestFlight. Apple processes
# a build for a few minutes before it appears there. Runs on the macOS CI runner only.
#
#   upload-testflight.sh [archive]
#
# Environment:
#   TEAM_ID          10-character Apple developer Team ID
#   ASC_KEY_ID       App Store Connect API key ID
#   ASC_ISSUER_ID    App Store Connect API issuer ID
#   ASC_PRIVATE_KEY  the key's AuthKey_<id>.p8 file (the forms asc-private-key.sh accepts)
#
# Signing is automatic: with the API key Xcode creates (or reuses) a distribution certificate
# that Apple manages and the App Store profiles of the app and the tunnel. Nothing is
# installed in a keychain. The key needs the Admin role for that. The archive has to be
# signed already (CI signs it for development), because the export takes the entitlements,
# Network Extensions and the App Group, from the archive's signature.
set -euo pipefail
# shellcheck source=SCRIPTDIR/asc-private-key.sh
source "$(dirname "${BASH_SOURCE[0]}")/asc-private-key.sh"

: "${TEAM_ID:?}" "${ASC_KEY_ID:?}" "${ASC_ISSUER_ID:?}" "${ASC_PRIVATE_KEY:?}"

ARCHIVE="${1:-build/Tollgate.xcarchive}"
[ -d "$ARCHIVE" ] || { echo "error: no archive at $ARCHIVE" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

KEY="$WORK/AuthKey_$ASC_KEY_ID.p8"
write_asc_private_key "$KEY" || { echo "error: ASC_PRIVATE_KEY is not a .p8 key" >&2; exit 1; }

# manageAppVersionAndBuildNumber: keep the build number CI stamped, which the app shows under
# Diagnostics. testFlightInternalTestingOnly: the build cannot be released publicly.
cat > "$WORK/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>destination</key>
    <string>upload</string>
    <key>signingStyle</key>
    <string>automatic</string>
    <key>teamID</key>
    <string>${TEAM_ID}</string>
    <key>manageAppVersionAndBuildNumber</key>
    <false/>
    <key>testFlightInternalTestingOnly</key>
    <true/>
    <key>uploadSymbols</key>
    <true/>
</dict>
</plist>
EOF

status=0
xcodebuild -exportArchive \
    -archivePath "$ARCHIVE" \
    -exportOptionsPlist "$WORK/ExportOptions.plist" \
    -exportPath "$WORK/export" \
    -allowProvisioningUpdates \
    -authenticationKeyPath "$KEY" \
    -authenticationKeyID "$ASC_KEY_ID" \
    -authenticationKeyIssuerID "$ASC_ISSUER_ID" || status=$?

if [ "$status" -ne 0 ]; then
    # xcodebuild only names the failure; what Apple answered is in the distribution logs it
    # leaves in the temporary folder. ls, because the newest one is wanted.
    # shellcheck disable=SC2012
    logs="$(ls -dt "${TMPDIR:-/tmp}"/*.xcdistributionlogs 2>/dev/null | head -n 1 || true)"
    if [ -n "$logs" ]; then
        echo "--- why, from Xcode's distribution logs ---" >&2
        grep -h -i -E 'error|fail|cannot|not available|denied|forbidden|permission|invalid|unable' "$logs"/*.log 2>/dev/null |
            grep -v -E '"errors" : \[ \]|\(no error\)|\[OPTIONAL\]' |
            cut -c 1-700 | tail -n 40 >&2 || true
    fi
    exit "$status"
fi
