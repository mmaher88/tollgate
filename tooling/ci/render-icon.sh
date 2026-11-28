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

# The manifest's format is not documented. The names the tool knows are in its binaries.
echo "::group::Manifest keys in Icon Composer's binaries"
grep -rl --binary-files=binary -e 'fill-specializations' "$COMPOSER/Contents" "$XCODE_APP/Contents/SharedFrameworks" \
    "$XCODE_APP/Contents/Frameworks" "$XCODE_APP/Contents/PlugIns" 2>/dev/null | head -20 > "$OUT/binaries.txt"
cat "$OUT/binaries.txt"
while IFS= read -r binary; do
    echo "--- $binary"
    strings -a "$binary" > "$OUT/strings.tmp"
    grep -n -E '^[a-z][a-z0-9]*(-[a-z0-9]+)+$' "$OUT/strings.tmp" | head -300
    echo "--- around fill-specializations"
    line="$(grep -n -m 1 -x 'fill-specializations' "$OUT/strings.tmp" | cut -d: -f1)"
    [ -n "$line" ] && sed -n "$((line > 150 ? line - 150 : 1)),$((line + 150))p" "$OUT/strings.tmp"
    echo "--- words that matter"
    grep -n -i -E 'refract|specular|translucen|blur-material|blend|lighting|shadow|appearance|idiom|rendition|tinted|clear' "$OUT/strings.tmp" |
        grep -v -E '[A-Z][a-z]+[A-Z][a-z]+[A-Z]|_\$|@' | cut -c1-140 | head -250
done < "$OUT/binaries.txt"
rm -f "$OUT/strings.tmp"
echo "::endgroup::"

status=0
for icon in "$@"; do
    name="$(basename "$icon" .icon)"
    for rendition in Default Dark TintedLight TintedDark ClearLight ClearDark; do
        png="$OUT/$name-$rendition.png"
        "$ICTOOL" "$icon" --export-preview iOS "$rendition" 1024 1024 1 "$png" 2>&1 | tail -5
        if [ ! -s "$png" ]; then
            "$ICTOOL" "$icon" --export-image --output-file "$png" --platform iOS --rendition "$rendition" \
                --width 1024 --height 1024 --scale 1 2>&1 | tail -5
        fi
        if [ -s "$png" ]; then echo "rendered $png"; else echo "error: could not render $name as $rendition" >&2; status=1; fi
    done
done
ls -la "$OUT"
exit "$status"
