#!/usr/bin/env bash
# Checks cosmetic filtering in a real browser: starts the proxy and the pages of
# core/crates/mitm/tests/browser.rs and loads them in Chromium through the proxy
# (see browser-check.js). Needs Node.js with Playwright and its Chromium.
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
proxy="${line#proxy=}"
proxy="${proxy%% *}"
page="${line#* page=}"
page="${page%% *}"
scriptlets="${line##*scriptlets=}"
node "$root/tooling/scripts/browser-check.js" "$proxy" "$page" "$scriptlets"
