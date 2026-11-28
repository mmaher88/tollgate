#!/usr/bin/env bash
# Renders Icon Composer .icon bundles as PNGs, one per appearance, with ictool, the
# command-line tool inside Xcode's Icon Composer. Without a Mac it is the only way to see what
# Liquid Glass makes of an icon's layers. Runs on the macOS CI runner only.
#
#   render-icon.sh <output dir> <path.icon>...
set -euo pipefail

OUT="${1:?usage: render-icon.sh <output dir> <path.icon>...}"
shift
mkdir -p "$OUT"

ICTOOL="$(cd "$(xcode-select -p)/../.." && pwd)/Contents/Applications/Icon Composer.app/Contents/Executables/ictool"
[ -x "$ICTOOL" ] || { echo "error: no ictool at $ICTOOL" >&2; exit 1; }
"$ICTOOL" --version

for icon in "$@"; do
    name="$(basename "$icon" .icon)"
    for rendition in Default Dark ClearLight ClearDark TintedLight TintedDark; do
        png="$OUT/$name-$rendition.png"
        "$ICTOOL" "$icon" --export-image --output-file "$png" --platform iOS --rendition "$rendition" \
            --width 1024 --height 1024 --scale 1
        [ -s "$png" ] || { echo "error: $name was not rendered as $rendition" >&2; exit 1; }
    done
done
ls -la "$OUT"
