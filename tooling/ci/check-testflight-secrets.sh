#!/usr/bin/env bash
# Decides whether this run uploads to TestFlight, and writes upload=true or upload=false to
# $GITHUB_OUTPUT. A run uploads when the three App Store Connect API key secrets and the
# signing secrets are set. Run before the build, so that a missing or mistyped secret is
# reported within seconds. Only names are ever printed, never values.
#
# Environment:
#   ASKED                true when the run was started with the TestFlight option; a problem
#                        then fails the run, and otherwise only skips the upload
#   DEV_CERT_P12_BASE64  the development certificate, which signs the archive
#   ASC_KEY_ID, ASC_ISSUER_ID, ASC_PRIVATE_KEY   see upload-testflight.sh
set -euo pipefail

problems=()
for name in DEV_CERT_P12_BASE64 ASC_KEY_ID ASC_ISSUER_ID ASC_PRIVATE_KEY; do
    if [ -z "${!name:-}" ]; then
        problems+=("the repository secret $name is not set")
    fi
done
if [ -n "${ASC_KEY_ID:-}" ] && ! printf '%s' "$ASC_KEY_ID" | grep -Eq '^[A-Z0-9]{8,12}$'; then
    problems+=("ASC_KEY_ID should be the Key ID shown next to the key in App Store Connect, about 10 letters and digits")
fi
if [ -n "${ASC_ISSUER_ID:-}" ] && ! printf '%s' "$ASC_ISSUER_ID" |
        grep -Eiq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'; then
    problems+=("ASC_ISSUER_ID should be the Issuer ID shown above the keys in App Store Connect (a UUID)")
fi
# Accepted as the .p8 file's text or as its base64 encoding.
if [ -n "${ASC_PRIVATE_KEY:-}" ] &&
        ! printf '%s' "$ASC_PRIVATE_KEY" | grep -q 'BEGIN PRIVATE KEY' &&
        ! printf '%s' "$ASC_PRIVATE_KEY" | base64 --decode 2>/dev/null | grep -q 'BEGIN PRIVATE KEY'; then
    problems+=("ASC_PRIVATE_KEY should contain the whole AuthKey_XXXXXXXXXX.p8 file, including the BEGIN and END lines")
fi

if [ "${#problems[@]}" -eq 0 ]; then
    echo "upload=true" >> "$GITHUB_OUTPUT"
    exit 0
fi
echo "upload=false" >> "$GITHUB_OUTPUT"
level=notice
if [ "${ASKED:-false}" = true ]; then level=error; fi
for problem in "${problems[@]}"; do
    echo "::$level::No TestFlight upload: $problem (README, TestFlight)"
done
if [ "$level" = error ]; then exit 1; fi
