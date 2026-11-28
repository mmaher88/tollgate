# shellcheck shell=bash
# Sourced by check-testflight-secrets.sh and upload-testflight.sh.
#
# write_asc_private_key <file> writes the App Store Connect API key in $ASC_PRIVATE_KEY as an
# AuthKey .p8 file and returns 1 when the secret is not such a key. The secret is pasted into
# a web form, often on a phone, so it is accepted as the file's text, with or without its
# BEGIN and END lines and whatever became of its line breaks and dashes, and as the base64
# encoding of the file.
write_asc_private_key() {
    local out="$1" text body first
    text="$ASC_PRIVATE_KEY"
    # grep reads to the end rather than -q: quitting early would fail the pipeline.
    if ! printf '%s' "$text" | LC_ALL=C grep 'PRIVATE KEY' > /dev/null &&
            printf '%s' "$text" | LC_ALL=C tr -d '[:space:]' | base64 --decode 2>/dev/null |
                LC_ALL=C grep 'PRIVATE KEY' > /dev/null; then
        text="$(printf '%s' "$text" | LC_ALL=C tr -d '[:space:]' | base64 --decode)"
    fi
    # Only the key itself: base64 text, which has no dashes and no spaces.
    body="$(printf '%s' "$text" | sed -e 's/BEGIN PRIVATE KEY//g' -e 's/END PRIVATE KEY//g' |
        LC_ALL=C tr -cd 'A-Za-z0-9+/=')"
    # It encodes a DER structure, which starts with the byte 30, of well over a hundred bytes.
    [ "${#body}" -ge 150 ] || return 1
    first="$(printf '%s' "$body" | base64 --decode 2>/dev/null | od -An -tx1 -N1 | tr -d ' \n' || true)"
    [ "$first" = 30 ] || return 1
    {
        echo "-----BEGIN PRIVATE KEY-----"
        printf '%s\n' "$body" | fold -w 64
        echo "-----END PRIVATE KEY-----"
    } > "$out"
    chmod 600 "$out"
}
