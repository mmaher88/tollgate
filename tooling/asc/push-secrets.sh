#!/usr/bin/env bash
# Owner-run: copies the signing assets from tooling/asc/out into the GitHub repo secrets.
#
# Once `provision.py testflight` has written a distribution certificate, this also stores
# what CI needs to upload builds to TestFlight, including the App Store Connect API key it
# uploads with. That key is named by ASC_UPLOAD_KEY_ID and ASC_UPLOAD_KEY_PATH, in the
# environment or in ~/.config/tollgate/asc.env, next to ASC_ISSUER_ID.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=SCRIPTDIR/../config.env
source tooling/config.env
OUT=tooling/asc/out
ASC_ENV_FILE="$HOME/.config/tollgate/asc.env"

need() { # need <provision.py command> <file in out/>...
    local command="$1" f
    shift
    for f in "$@"; do
        [ -s "$OUT/$f" ] || { echo "missing $OUT/$f; run provision.py $command first" >&2; exit 1; }
    done
}

setting() { # prints variable $1 from the environment, or else from asc.env (KEY="value" lines)
    local value="${!1:-}"
    if [ -z "$value" ] && [ -f "$ASC_ENV_FILE" ]; then
        value="$(sed -n "s/^$1=//p" "$ASC_ENV_FILE" | tail -n 1)"
        value="${value#\"}"
        value="${value%\"}"
    fi
    printf '%s' "$value"
}

need setup dev-cert.p12 dev-cert.password app.mobileprovision tunnel.mobileprovision team-id

TESTFLIGHT=0
if [ -e "$OUT/dist-cert.p12" ]; then
    TESTFLIGHT=1
    need testflight dist-cert.p12 dist-cert.password app-store.mobileprovision tunnel-store.mobileprovision
    UPLOAD_KEY_ID="$(setting ASC_UPLOAD_KEY_ID)"
    UPLOAD_KEY_PATH="$(setting ASC_UPLOAD_KEY_PATH)"
    UPLOAD_KEY_PATH="${UPLOAD_KEY_PATH/#\~/$HOME}"
    ISSUER_ID="$(setting ASC_ISSUER_ID)"
    if [ -z "$UPLOAD_KEY_ID" ] || [ -z "$UPLOAD_KEY_PATH" ] || [ -z "$ISSUER_ID" ]; then
        echo "set ASC_UPLOAD_KEY_ID and ASC_UPLOAD_KEY_PATH (and ASC_ISSUER_ID) in the environment or in" >&2
        echo "$ASC_ENV_FILE: the App Store Connect API key CI uploads builds with. Uploading needs" >&2
        echo "only the Developer role, so prefer a second Team key over the Admin key used for provisioning." >&2
        exit 1
    fi
    [ -s "$UPLOAD_KEY_PATH" ] || { echo "cannot read ASC_UPLOAD_KEY_PATH ($UPLOAD_KEY_PATH)" >&2; exit 1; }
fi

base64 -w0 "$OUT/dev-cert.p12" | gh secret set DEV_CERT_P12_BASE64 --repo "$TOLLGATE_REPO"
gh secret set DEV_CERT_P12_PASSWORD --repo "$TOLLGATE_REPO" < "$OUT/dev-cert.password"
base64 -w0 "$OUT/app.mobileprovision" | gh secret set APP_PROFILE_BASE64 --repo "$TOLLGATE_REPO"
base64 -w0 "$OUT/tunnel.mobileprovision" | gh secret set TUNNEL_PROFILE_BASE64 --repo "$TOLLGATE_REPO"
gh variable set TEAM_ID --repo "$TOLLGATE_REPO" --body "$(cat "$OUT/team-id")"

if [ "$TESTFLIGHT" = 1 ]; then
    base64 -w0 "$OUT/dist-cert.p12" | gh secret set DIST_CERT_P12_BASE64 --repo "$TOLLGATE_REPO"
    gh secret set DIST_CERT_P12_PASSWORD --repo "$TOLLGATE_REPO" < "$OUT/dist-cert.password"
    base64 -w0 "$OUT/app-store.mobileprovision" | gh secret set APP_STORE_PROFILE_BASE64 --repo "$TOLLGATE_REPO"
    base64 -w0 "$OUT/tunnel-store.mobileprovision" | gh secret set TUNNEL_STORE_PROFILE_BASE64 --repo "$TOLLGATE_REPO"
    printf '%s' "$UPLOAD_KEY_ID" | gh secret set ASC_UPLOAD_KEY_ID --repo "$TOLLGATE_REPO"
    printf '%s' "$ISSUER_ID" | gh secret set ASC_UPLOAD_ISSUER_ID --repo "$TOLLGATE_REPO"
    base64 -w0 "$UPLOAD_KEY_PATH" | gh secret set ASC_UPLOAD_KEY_P8_BASE64 --repo "$TOLLGATE_REPO"
    echo "secrets updated for $TOLLGATE_REPO, TestFlight upload included"
else
    echo "secrets updated for $TOLLGATE_REPO (no distribution certificate in $OUT, so nothing for TestFlight)"
fi
