#!/usr/bin/env bash
# Runs the screens walk (ios/Screens) in the iOS Simulator and collects its pictures: on an
# iPhone and an iPad, each in the light and the dark appearance. Needs the Xcode project
# and the Rust core for the simulator (build-core-ios.sh --sim). Runs on the macOS CI runner.
#
#   screens.sh <output dir>
#
# The output directory gets one folder for every device and appearance, with the pictures
# as JPEGs of a size that is quick to download and look at, and the walk's notes.txt.
set -euo pipefail

OUT="${1:?usage: screens.sh <output dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
DERIVED="$ROOT/build/DerivedData-screens"

# Prints "udid<TAB>name" of the first available simulator, newest iOS first, whose name
# matches one of the given regular expressions, tried in order.
pick() {
    xcrun simctl list devices available -j | python3 -c '
import json, re, sys
devices = json.load(sys.stdin)["devices"]
def version(runtime):
    return [int(part) for part in re.findall(r"\d+", runtime.rsplit(".", 1)[-1])]
runtimes = sorted((r for r in devices if "iOS" in r), key=version, reverse=True)
for pattern in sys.argv[1:]:
    for runtime in runtimes:
        for device in devices[runtime]:
            if re.search(pattern, device["name"]):
                print(device["udid"], device["name"], sep="\t")
                sys.exit(0)
sys.exit("no simulator matches " + " or ".join(sys.argv[1:]))
' "$@"
}

xcrun simctl list devices available
IFS=$'\t' read -r PHONE PHONE_NAME < <(pick '^iPhone 1[5-9] Pro Max$' '^iPhone .*Pro Max$' '^iPhone .*Pro$' '^iPhone')
IFS=$'\t' read -r PAD PAD_NAME < <(pick '^iPad Pro 13-inch' '^iPad Pro 11-inch' '^iPad Air 13-inch' '^iPad')
echo "iPhone: $PHONE_NAME ($PHONE)"
echo "iPad:   $PAD_NAME ($PAD)"

# A simulator's first start on a fresh runner takes minutes, an iPad's close to ten. Both
# start now, so that they are up by the time the build is done.
xcrun simctl boot "$PHONE" 2>/dev/null || true
xcrun simctl boot "$PAD" 2>/dev/null || true

# The simulator needs no provisioning profile; the project asks for the ones of a device.
SIGNING=(CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual PROVISIONING_PROFILE_SPECIFIER= DEVELOPMENT_TEAM=)

# Built once, for the iPhone; the iPad runs the same build. A simulator of the runner's own
# architecture only, since the Rust core is built for that one.
set -o pipefail
xcodebuild build-for-testing -project "$ROOT/ios/Tollgate.xcodeproj" -scheme TollgateScreens \
    -configuration Debug -destination "id=$PHONE" -derivedDataPath "$DERIVED" \
    ONLY_ACTIVE_ARCH=YES "${SIGNING[@]}" 2>&1 | tee "$OUT/build.log" \
    | grep -E "error|warning: unre|BUILD|\*\*" || true
if ! grep -q "TEST BUILD SUCCEEDED" "$OUT/build.log"; then
    echo "::error::the build for the simulator failed"
    grep -E "error:" "$OUT/build.log" | sort -u | head -80
    exit 1
fi

XCTESTRUN="$(find "$DERIVED/Build/Products" -maxdepth 1 -name '*.xctestrun' | head -n 1)"
[ -n "$XCTESTRUN" ] || { echo "::error::the build left no .xctestrun file"; exit 1; }

walk() { # walk <udid> <folder> <light|dark>
    local udid="$1" folder="$2" appearance="$3"
    xcrun simctl bootstatus "$udid" -b > /dev/null
    xcrun simctl ui "$udid" appearance "$appearance"
    xcrun simctl status_bar "$udid" override --time "9:41" --batteryState charged --batteryLevel 100 \
        --wifiBars 3 --cellularBars 4 2>/dev/null || true
    mkdir -p "$OUT/raw/$folder"
    # TEST_RUNNER_ variables reach the test without the prefix.
    TEST_RUNNER_SCREENS_DIR="$OUT/raw/$folder" xcodebuild test-without-building \
        -xctestrun "$XCTESTRUN" -destination "id=$udid" \
        -resultBundlePath "$OUT/raw/$folder.xcresult" > "$OUT/test-$folder.log" 2>&1 || true
    grep -E "Test Case|\*\* TEST" "$OUT/test-$folder.log" || true
    mkdir -p "$OUT/$folder"
    shopt -s nullglob
    # Where the walk puts its pictures when the variable above did not reach it.
    local found=("$OUT/raw/$folder"/*.png)
    if [ "${#found[@]}" -eq 0 ] && [ -d "$HOME/tollgate-screens/$folder" ]; then
        cp "$HOME/tollgate-screens/$folder"/* "$OUT/raw/$folder/"
    fi
    for png in "$OUT/raw/$folder"/*.png; do
        sips -s format jpeg -s formatOptions 82 -Z 1600 "$png" \
            --out "$OUT/$folder/$(basename "${png%.png}").jpg" > /dev/null
    done
    [ -f "$OUT/raw/$folder/notes.txt" ] && cp "$OUT/raw/$folder/notes.txt" "$OUT/$folder/notes.txt"
    echo "== $folder: $(ls "$OUT/$folder" | wc -l | tr -d ' ') files"
    cat "$OUT/$folder/notes.txt" 2>/dev/null || echo "(no notes: the walk did not finish)"
}

# The two devices are walked side by side, each in the dark appearance and then the light.
(walk "$PHONE" iphone-dark dark; walk "$PHONE" iphone-light light; xcrun simctl shutdown "$PHONE" || true) &
(walk "$PAD" ipad-dark dark; walk "$PAD" ipad-light light; xcrun simctl shutdown "$PAD" || true) &
wait

rm -rf "$OUT/raw"
count="$(find "$OUT" -name '*.jpg' | wc -l | tr -d ' ')"
echo "$count pictures in $OUT"
[ "$count" -gt 0 ] || { echo "::error::the walk took no pictures"; exit 1; }
