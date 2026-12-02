#!/usr/bin/env bash
# Checks in a real browser what the proxy adds to pages: starts the proxies and the pages
# of core/crates/mitm/tests/browser.rs and loads them in Chromium through them (see
# browser-check.js): cosmetic filtering, the scriptlets, and videos that are kept from
# starting by themselves. Needs Node.js with Playwright and its Chromium.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root/core"
# Cargo names the test's executable as it builds it.
binary="$(cargo test -p tollgate-mitm --test browser --no-run 2>&1 |
    sed -n 's/.*Executable tests\/browser\.rs (\(.*\))$/\1/p')"
if [ -z "$binary" ]; then
    echo "the fixture did not build; run: cargo test -p tollgate-mitm --test browser --no-run" >&2
    exit 1
fi

out="$(mktemp)"
"$binary" --ignored --nocapture serve_the_fixture >"$out" 2>&1 &
fixture=$!
trap 'kill "$fixture" 2>/dev/null || true' EXIT

line=""
for _ in $(seq 100); do
    line="$(grep -m1 '^proxy=' "$out" || true)"
    [ -n "$line" ] && break
    sleep 0.1
done
if [ -z "$line" ]; then
    cat "$out" >&2
    echo "the fixture did not start" >&2
    exit 1
fi
# The value of one `name=value` on the fixture's line.
field() {
    local rest="${line#*"$1="}"
    printf '%s' "${rest%% *}"
}
node "$root/tooling/scripts/browser-check.js" "$(field proxy)" "$(field page)" \
    "$(field scriptlets)" "$(field videos_proxy)" "$(field videos)"
