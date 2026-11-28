#!/usr/bin/env bash
# Renders Icon Composer .icon bundles as PNGs, one per appearance, with the command-line tool
# inside Xcode's Icon Composer. Without a Mac it is the only way to see what Liquid Glass
# makes of the layers. Runs on the macOS CI runner only.
#
#   render-icon.sh <output dir> <path.icon>...
set -uo pipefail

OUT="${1:?usage: render-icon.sh <output dir> <path.icon>...}"
shift
mkdir -p "$OUT"

XCODE_APP="$(cd "$(xcode-select -p)/../.." && pwd)"
COMPOSER="$XCODE_APP/Contents/Applications/Icon Composer.app"
echo "::group::Icon Composer"
ls "$XCODE_APP/Contents/Applications" || true
ls "$COMPOSER/Contents" "$COMPOSER/Contents/Executables" "$COMPOSER/Contents/Frameworks" "$COMPOSER/Contents/Resources" 2>&1 | head -80
ICTOOL="$COMPOSER/Contents/Executables/ictool"
[ -x "$ICTOOL" ] || ICTOOL="$COMPOSER/Contents/Executables/icontool"
[ -x "$ICTOOL" ] || ICTOOL="$(find "$XCODE_APP" -type f \( -name ictool -o -name icontool \) 2>/dev/null | head -n 1)"
echo "tool: $ICTOOL"
"$ICTOOL" --version 2>&1 | head -20
"$ICTOOL" --help 2>&1 | head -120
"$ICTOOL" 2>&1 | head -60
echo "::endgroup::"

status=0
for icon in "$@"; do
    name="$(basename "$icon" .icon)"
    for rendition in Default Dark TintedLight TintedDark ClearLight ClearDark; do
        png="$OUT/$name-$rendition.png"
        "$ICTOOL" "$icon" --export-image --output-file "$png" --platform iOS --rendition "$rendition" \
            --width 1024 --height 1024 --scale 1 2>&1 | tail -5
        if [ -s "$png" ]; then echo "rendered $png"; else echo "error: could not render $name as $rendition" >&2; status=1; fi
    done
done
ls -la "$OUT"
exit "$status"
