#!/usr/bin/env bash
# Decides whether this run uploads to TestFlight, and writes upload=true or upload=false to
# $GITHUB_OUTPUT. A run uploads when the three App Store Connect API key secrets and the
# signing secrets are set. Run before the build, so that a missing or mistyped secret is
# reported within seconds. Only names, and the size of a private key that is not one, are
# ever printed, never values.
#
# Environment:
#   ASKED                true when the run was started with the TestFlight option; a problem
#                        then fails the run, and otherwise only skips the upload
#   DEV_CERT_P12_BASE64  the development certificate, which signs the archive
#   ASC_KEY_ID, ASC_ISSUER_ID, ASC_PRIVATE_KEY   see upload-testflight.sh
set -euo pipefail
# shellcheck source=SCRIPTDIR/asc-private-key.sh
source "$(dirname "${BASH_SOURCE[0]}")/asc-private-key.sh"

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
if [ -n "${ASC_PRIVATE_KEY:-}" ]; then
    scratch="$(mktemp)"
    if ! write_asc_private_key "$scratch"; then
        # Its size says what was pasted instead, without showing any of it.
        problems+=("ASC_PRIVATE_KEY is not a key: it is ${#ASC_PRIVATE_KEY} characters on $(printf '%s\n' "$ASC_PRIVATE_KEY" | wc -l | tr -d ' ') line(s), and should be the whole AuthKey_XXXXXXXXXX.p8 file, about 260 characters on 6 lines from BEGIN PRIVATE KEY to END PRIVATE KEY")
    fi
    rm -f "$scratch"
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
