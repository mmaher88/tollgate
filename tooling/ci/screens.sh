#!/usr/bin/env bash
# Runs the screens walk (ios/Screens) in the iOS Simulator and collects its pictures: on an
# iPhone or an iPad, in the dark and the light appearance. Needs the Xcode project and the
# Rust core for the simulator (build-core-ios.sh --sim). Runs on the macOS CI runner.
#
#   screens.sh <output dir> <iphone|ipad|ipad11|duo>
#
# ipad is the 13-inch one, ipad11 the 11-inch one, on which the app arranges itself
# differently, and duo the iPhone that folds. The output directory gets one folder for
# each appearance, with the pictures as JPEGs of a size that is quick to download and look
# at, and the walk's notes.txt.
#
# One device to a run, and its simulator starts only after the build: the runner has 7 GB
# of memory, and a build beside two simulators starting for the first time did not finish
# in twenty minutes.
set -euo pipefail

USAGE="usage: screens.sh <output dir> <iphone|ipad|ipad11|duo>"
OUT="${1:?$USAGE}"
DEVICE="${2:?$USAGE}"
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
    ipad) IFS=$'\t' read -r UDID NAME < <(pick '^iPad Pro 13-inch' '^iPad Air 13-inch' '^iPad') ;;
    ipad11) IFS=$'\t' read -r UDID NAME < <(pick '^iPad Pro 11-inch' '^iPad Air 11-inch' '^iPad \(') ;;
    duo) IFS=$'\t' read -r UDID NAME < <(pick '^iPhone Duo') ;;
    *) echo "$USAGE" >&2; exit 2 ;;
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

# Copies the app's crash reports of this run into the output, and prints the start of each.
crashes() {
    mkdir -p "$OUT/crashes"
    find "$HOME/Library/Logs/DiagnosticReports" -name 'Tollgate*' -newer "$OUT/build.log" \
        -exec cp {} "$OUT/crashes/" ';' 2>/dev/null || true
    for report in "$OUT/crashes"/*; do
        [ -f "$report" ] || continue
        echo "== crash report $(basename "$report")"
        head -c 4000 "$report" || true
        echo
    done
    rmdir "$OUT/crashes" 2>/dev/null || true
}

# The app is started once on its own first: a walk of an app that crashes at launch, or
# that never gets round to drawing, takes a quarter of an hour to say nothing. What the app
# writes to its console is kept, with a picture of the screen and a sample of what its
# threads are doing. A main thread that is not waiting for events is looked at again, for
# a minute and a half: a runner that has just started a simulator is slow, and slower when
# other jobs share its machine, and slow is not stuck. One that is still busy then is
# stuck, and the sample says where.
APP="$(find "$DERIVED/Build/Products" -maxdepth 2 -name Tollgate.app | head -n 1)"
xcrun simctl install "$UDID" "$APP"
xcrun simctl launch --console-pty "$UDID" "$TOLLGATE_BUNDLE_ID" -demo protected -demoStill YES \
    > "$OUT/launch.log" 2>&1 &
LAUNCH=$!
# The app's process, looked for by its path: simctl prints the process ID only when it
# leaves, since what it writes to a file is buffered.
app_pid() { pgrep -n -f "/Tollgate.app/Tollgate" || true; }
PID=""
for _ in $(seq 1 60); do
    PID="$(app_pid)"
    [ -n "$PID" ] && break
    sleep 2
done
STATE=gone
if [ -n "$PID" ]; then
    sleep 12
    for _ in 1 2 3 4 5 6 7 8; do
        if [ -z "$(app_pid)" ]; then
            STATE=gone
            break
        fi
        xcrun simctl io "$UDID" screenshot "$OUT/launch.png" > /dev/null 2>&1 || true
        # From sample, or from the debugger where sample may not look into the process.
        sudo rm -f "$OUT/sample.txt"
        sudo sample "$PID" 3 -file "$OUT/sample.txt" > "$OUT/sample.log" 2>&1 || true
        if [ ! -s "$OUT/sample.txt" ]; then
            cat "$OUT/sample.log" || true
            lldb --batch -p "$PID" -o "thread backtrace all" -o detach > "$OUT/sample.txt" 2>&1 || true
        fi
        rm -f "$OUT/sample.log"
        STATE="$("$ROOT/tooling/ci/main-thread.py" "$OUT/sample.txt")"
        [ "$STATE" = busy ] || break
        sleep 8
    done
fi
xcrun simctl terminate "$UDID" "$TOLLGATE_BUNDLE_ID" > /dev/null 2>&1 || true
kill "$LAUNCH" 2>/dev/null || true
wait "$LAUNCH" 2>/dev/null || true
if [ "$STATE" = gone ]; then
    echo "::error::the app did not start, or did not stay up; its console and its crash report follow"
    tail -n 60 "$OUT/launch.log" || true
    sleep 15 # the crash report takes a moment to be written
    crashes
    exit 1
fi
echo "launched alone: the main thread is $STATE"
if [ "$STATE" = busy ]; then
    echo "::error::the app's main thread is still busy two minutes after launch; what it is doing:"
    "$ROOT/tooling/ci/main-thread.py" --show "$OUT/sample.txt"
    sips -s format jpeg -s formatOptions 80 -Z 1600 "$OUT/launch.png" --out "$OUT/launch.jpg" > /dev/null 2>&1 || true
    rm -f "$OUT/launch.png"
    # What the app wrote to its console. Kept short: an app going round in circles says
    # the same thing many thousand times.
    echo "== what the app said meanwhile, from the start"
    head -c 400000 "$OUT/launch.log" > "$OUT/launch.txt" && mv "$OUT/launch.txt" "$OUT/launch.log"
    head -n 150 "$OUT/launch.log" || true
    exit 1
fi
rm -f "$OUT/launch.png"
[ "$STATE" = waiting ] && sudo rm -f "$OUT/sample.txt"

walk() { # walk <light|dark>
    local appearance="$1" folder="$DEVICE-$1" attempt
    xcrun simctl ui "$UDID" appearance "$appearance"
    mkdir -p "$OUT/$folder"
    shopt -s nullglob
    # Twice at most: now and then the simulator does not start the app for the test, or
    # does not stop it, and the walk ends where that happened. A walk that reached its end
    # has written its notes.
    for attempt in 1 2; do
        rm -rf "$OUT/raw/$folder" "$OUT/raw/$folder.xcresult"
        mkdir -p "$OUT/raw/$folder"
        # TEST_RUNNER_ variables reach the test without the prefix.
        TEST_RUNNER_SCREENS_DIR="$OUT/raw/$folder" xcodebuild test-without-building \
            -xctestrun "$XCTESTRUN" -destination "id=$UDID" \
            -resultBundlePath "$OUT/raw/$folder.xcresult" > "$OUT/test-$folder.log" 2>&1 || true
        grep -E "Test Case|\*\* TEST" "$OUT/test-$folder.log" || true
        # Where the walk puts its pictures when the variable above did not reach it.
        local found=("$OUT/raw/$folder"/*.png)
        if [ "${#found[@]}" -eq 0 ] && [ -d "$HOME/tollgate-screens/$folder" ]; then
            cp "$HOME/tollgate-screens/$folder"/* "$OUT/raw/$folder/"
            found=("$OUT/raw/$folder"/*.png)
        fi
        [ -f "$OUT/raw/$folder/notes.txt" ] && break
        echo "the walk did not reach its end (attempt $attempt, ${#found[@]} pictures)"
        grep -E "error:" "$OUT/test-$folder.log" | head -n 5 || true
    done
    for png in "$OUT/raw/$folder"/*.png; do
        sips -s format jpeg -s formatOptions 82 -Z 1600 "$png" \
            --out "$OUT/$folder/$(basename "${png%.png}").jpg" > /dev/null
    done
    [ -f "$OUT/raw/$folder/notes.txt" ] && cp "$OUT/raw/$folder/notes.txt" "$OUT/$folder/notes.txt"
    echo "== $folder: $(ls "$OUT/$folder" | wc -l | tr -d ' ') files at $(date -u +%T)"
    cat "$OUT/$folder/notes.txt" 2>/dev/null || echo "(no notes: the walk did not finish)"
    # A walk that did not reach its end fails the run, once everything has been collected.
    [ -f "$OUT/$folder/notes.txt" ] || MISSING="$MISSING $folder"
}

MISSING=""
walk dark
walk light
xcrun simctl shutdown "$UDID" || true

# A crash during the walk leaves its report as well.
crashes

rm -rf "$OUT/raw"
count="$(find "$OUT" -name '*.jpg' | wc -l | tr -d ' ')"
echo "$count pictures in $OUT"
[ -z "$MISSING" ] || { echo "::error::the walk did not reach its end in:$MISSING"; exit 1; }
