#!/usr/bin/env bash
# Runs the screens walk (ios/Screens) in the iOS Simulator and collects its pictures: on an
# iPhone or an iPad, in the dark and the light appearance. Needs the Xcode project and the
# Rust core for the simulator (build-core-ios.sh --sim). Runs on the macOS CI runner.
#
#   screens.sh <output dir> <iphone|ipad>
#
# The output directory gets one folder for each appearance, with the pictures as JPEGs of a
# size that is quick to download and look at, and the walk's notes.txt.
#
# One device to a run, and its simulator starts only after the build: the runner has 7 GB
# of memory, and a build beside two simulators starting for the first time did not finish
# in twenty minutes.
set -euo pipefail

OUT="${1:?usage: screens.sh <output dir> <iphone|ipad>}"
DEVICE="${2:?usage: screens.sh <output dir> <iphone|ipad>}"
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
case "$DEVICE" in
    iphone) IFS=$'\t' read -r UDID NAME < <(pick '^iPhone 1[5-9] Pro Max$' '^iPhone .*Pro Max$' '^iPhone .*Pro$' '^iPhone') ;;
    ipad) IFS=$'\t' read -r UDID NAME < <(pick '^iPad Pro 13-inch' '^iPad Pro 11-inch' '^iPad Air 13-inch' '^iPad') ;;
    *) echo "usage: screens.sh <output dir> <iphone|ipad>" >&2; exit 2 ;;
esac
echo "$DEVICE: $NAME ($UDID)"

# The simulator needs no provisioning profile; the project asks for the ones of a device.
SIGNING=(CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual PROVISIONING_PROFILE_SPECIFIER= DEVELOPMENT_TEAM=)

# For a simulator of the runner's own architecture only, since the Rust core is built for
# that one.
set -o pipefail
xcodebuild build-for-testing -project "$ROOT/ios/Tollgate.xcodeproj" -scheme TollgateScreens \
    -configuration Debug -destination "id=$UDID" -derivedDataPath "$DERIVED" \
    ONLY_ACTIVE_ARCH=YES "${SIGNING[@]}" 2>&1 | tee "$OUT/build.log" \
    | grep -E "error|warning: unre|BUILD|\*\*" || true
if ! grep -q "TEST BUILD SUCCEEDED" "$OUT/build.log"; then
    echo "::error::the build for the simulator failed"
    grep -E "error:" "$OUT/build.log" | sort -u | head -80
    exit 1
fi

XCTESTRUN="$(find "$DERIVED/Build/Products" -maxdepth 1 -name '*.xctestrun' | head -n 1)"
[ -n "$XCTESTRUN" ] || { echo "::error::the build left no .xctestrun file"; exit 1; }

echo "starting the simulator at $(date -u +%T)"
xcrun simctl boot "$UDID" 2>/dev/null || true
xcrun simctl bootstatus "$UDID" -b > /dev/null
xcrun simctl status_bar "$UDID" override --time "9:41" --batteryState charged --batteryLevel 100 \
    --wifiBars 3 --cellularBars 4 2>/dev/null || true
echo "the simulator is up at $(date -u +%T)"

# The app is started once on its own first: a walk of an app that crashes at launch, or
# that never gets round to drawing, takes a quarter of an hour to say nothing. What the app
# writes to its console is kept, and after twelve seconds a picture of the screen and a
# sample of what its threads are doing. A main thread that is not waiting for events by
# then is stuck, and the sample says where.
APP="$(find "$DERIVED/Build/Products" -maxdepth 2 -name Tollgate.app | head -n 1)"
xcrun simctl install "$UDID" "$APP"
xcrun simctl launch --console-pty "$UDID" "$TOLLGATE_BUNDLE_ID" -demo protected -demoStill YES \
    > "$OUT/launch.log" 2>&1 &
LAUNCH=$!
sleep 12
xcrun simctl io "$UDID" screenshot "$OUT/launch.png" > /dev/null 2>&1 || true
PID="$(sed -n "s/^$TOLLGATE_BUNDLE_ID: \([0-9][0-9]*\).*/\1/p" "$OUT/launch.log" | head -n 1)"
if ! kill -0 "$LAUNCH" 2>/dev/null || [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
    echo "::error::the app did not stay up for twelve seconds; its console follows, and its crash report at the end"
    tail -n 60 "$OUT/launch.log" || true
    STUCK=crashed
else
    sample "$PID" 3 -file "$OUT/sample.txt" > /dev/null 2>&1 || true
    STUCK="$(python3 - "$OUT/sample.txt" <<'EOF'
import re, sys
try:
    text = open(sys.argv[1], errors="replace").read()
except OSError:
    print("unknown"); sys.exit()
# The main thread's part of the call graph: from its heading to the next thread's.
match = re.search(r"^\s*(\d+) Thread_\w+[^\n]*com\.apple\.main-thread[^\n]*\n(.*?)(?=^\s*\d+ Thread_|\Z)", text, re.S | re.M)
if not match:
    print("unknown"); sys.exit()
total = int(match.group(1))
waiting = max([int(n) for n in re.findall(r"(\d+) mach_msg2?_trap", match.group(2))] or [0])
print("no" if total and waiting >= total * 0.7 else "yes")
EOF
)"
    xcrun simctl terminate "$UDID" "$TOLLGATE_BUNDLE_ID" || true
fi
kill "$LAUNCH" 2>/dev/null || true
echo "launched alone: stuck=$STUCK"
if [ "$STUCK" = yes ]; then
    echo "::error::the app's main thread is busy a quarter of a minute after launch; what it is doing:"
    awk '/com.apple.main-thread/ {show=1} show {print} /^ *[0-9]+ Thread_/ && !/main-thread/ {if (show) exit}' \
        "$OUT/sample.txt" | cut -c1-240 | head -n 140
    sips -s format jpeg -s formatOptions 80 -Z 1600 "$OUT/launch.png" --out "$OUT/launch.jpg" > /dev/null 2>&1 || true
    rm -f "$OUT/launch.png"
    exit 1
fi
rm -f "$OUT/launch.png"

walk() { # walk <light|dark>
    local appearance="$1" folder="$DEVICE-$1"
    xcrun simctl ui "$UDID" appearance "$appearance"
    mkdir -p "$OUT/raw/$folder"
    # TEST_RUNNER_ variables reach the test without the prefix.
    TEST_RUNNER_SCREENS_DIR="$OUT/raw/$folder" xcodebuild test-without-building \
        -xctestrun "$XCTESTRUN" -destination "id=$UDID" \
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
    echo "== $folder: $(ls "$OUT/$folder" | wc -l | tr -d ' ') files at $(date -u +%T)"
    cat "$OUT/$folder/notes.txt" 2>/dev/null || echo "(no notes: the walk did not finish)"
}

walk dark
walk light
xcrun simctl shutdown "$UDID" || true

# Crash reports of the app from this run, if any.
mkdir -p "$OUT/crashes"
find "$HOME/Library/Logs/DiagnosticReports" -name 'Tollgate*' -newer "$OUT/build.log" \
    -exec cp {} "$OUT/crashes/" \; 2>/dev/null || true
for report in "$OUT/crashes"/*; do
    [ -f "$report" ] || continue
    echo "== crash report $(basename "$report")"
    head -c 6000 "$report" || true
    echo
done
rmdir "$OUT/crashes" 2>/dev/null || true

rm -rf "$OUT/raw"
count="$(find "$OUT" -name '*.jpg' | wc -l | tr -d ' ')"
echo "$count pictures in $OUT"
[ "$count" -gt 0 ] || { echo "::error::the walk took no pictures"; exit 1; }
