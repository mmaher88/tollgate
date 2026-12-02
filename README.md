# Tollgate

Tollgate is a personal ad blocker for iPhone and iPad. It runs as an on-device packet tunnel (a Network
Extension "VPN" whose traffic never leaves the phone), blocks ad and tracker domains at the
DNS layer, and filters HTTPS requests through a local proxy that trusts a user-installed root
certificate, so full URL rules (EasyList, uBlock Origin and AdGuard syntax) apply to Safari,
web views and third-party apps. On pages loaded through that proxy it also hides what the
lists' cosmetic rules name (the space an ad left, cookie notices), applies their
procedural rules and runs their scriptlets, which answer the notices that hiding cannot
remove. A setting keeps the videos of those pages from starting by themselves.

It is not distributed through the App Store. It is built and signed by GitHub Actions with
the owner's Apple Developer account, and either installed from a Linux workstation or
uploaded to TestFlight for the owner's own testers.

Status: M3. The tunnel runs the Rust core (DNS blocking with DNS over HTTPS, and HTTPS
filtering through a local proxy once the certificate is trusted). The app downloads,
caches and compiles the filter lists (daily, in the background), installs the certificate,
and has a Home screen that shows what the tunnel is doing, an Activity tab with recent
blocks, and Settings for lists, your own rules, allowed sites, never-filtered hosts and
learned certificate pins. The core is verified on Linux with
`devproxy`; the on-device checks are in [docs/experiments/m2.md](docs/experiments/m2.md) and
[docs/experiments/m3.md](docs/experiments/m3.md). See the
[design](docs/superpowers/specs/2026-09-24-tollgate-design.md) and the
[feasibility research](docs/research/2026-09-23-feasibility-brief.md).

## How it is built

- `core/`: Rust workspace. Filtering, DNS and the HTTPS proxy live here and are developed and
  tested on Linux with `cargo test`. `tollgate-ffi` exposes them to Swift through uniffi.
- `core/tools/devproxy`: runs the same DNS responder and proxy on the workstation for
  Firefox; `devproxy --help` and [the checklist](docs/experiments/m1-devproxy.md).
- `tooling/scripts/browser-check.sh`: loads a test page through the proxy in Chromium
  (Node.js with Playwright) and checks what only a browser can show: that the page's
  Content-Security-Policy lets cosmetic filtering in, that the right elements are hidden,
  that each scriptlet does its work, and that with the setting for it videos do not start
  until the page is tapped.
- `ios/`: a SwiftUI app and a `NEPacketTunnelProvider` extension. The Xcode project is
  generated from `ios/project.yml` with XcodeGen; nobody edits a `.xcodeproj`. The app needs
  iOS 26, whose Liquid Glass its interface is built on; the tunnel builds for iOS 17.
- `.github/workflows/screens.yml`: [what the app looks like](#what-the-app-looks-like),
  without a Mac.
- `.github/workflows/ios.yml`: on an Apple silicon runner, cross-compiles the Rust core for
  `aarch64-apple-ios`, generates the Swift bindings, generates the project, archives, signs
  and uploads `Tollgate.ipa` as a workflow artifact. Without signing secrets (for example on
  pull requests from forks) it only checks that everything compiles. A push to `main` is
  also signed for distribution and uploaded to [TestFlight](#testflight).
- Identifiers (bundle IDs, App Group, profile names) live in `tooling/config.env` only.

## One-time signing setup

1. In App Store Connect, Users and Access, Integrations, create a Team API key with Admin
   access and save the `.p8` file somewhere private, for example `~/.config/tollgate/`.
2. In the Apple Developer portal, register the App Group named in `tooling/config.env`.
3. With the iPhone connected over USB:

   ```bash
   cat > ~/.config/tollgate/asc.env <<EOF
   ASC_KEY_ID="XXXX"
   ASC_ISSUER_ID="your-issuer-id"
   ASC_KEY_PATH="~/.config/tollgate/AuthKey_XXXX.p8"
   EOF
   tooling/asc/provision.py setup
   ```

   The tool reads `~/.config/tollgate/asc.env` for any of the three variables not set in the
   environment.

   This registers the phone, creates both App IDs with the Network Extensions and App Groups
   capabilities, creates an Apple Development certificate and the development profiles.
   The phone's UDID and name are read with libimobiledevice, or with the pinned
   pymobiledevice3 when it is not installed. If more than one device is connected, or
   neither tool can read them, add `--udid <UDID> --name <name>`.
4. In the portal, assign the App Group to both App IDs, then run
   `tooling/asc/provision.py profiles` again.
5. `tooling/asc/push-secrets.sh` stores the certificate and profiles as repository secrets.

Everything written by the provisioning tool goes to `tooling/asc/out/`, which is gitignored.

## Install and debug

```bash
gh workflow run ios.yml --repo mmaher88/tollgate --ref <branch>   # build the branch tip first
tooling/scripts/fetch-ipa.sh <branch>   # the CI build of the branch tip (default main)
tooling/scripts/install.sh        # install on the USB-connected iPhone
tooling/scripts/logs.sh tunnel    # stream the extension's logs
```

`fetch-ipa.sh` refuses a build older than the branch tip unless given `--allow-stale`, and
prints the run number (`#N`), run id and URL, and the commit (kept in `build/ipa/BUILD_INFO`).
The app shows "N (short commit)" under Diagnostics, Build, which matches the run number and
the short commit.

The first install of a development-signed app asks for Developer Mode on the phone
(Settings, Privacy & Security, Developer Mode), followed by a reboot.

In the app: tap Turn On (allow the VPN configuration), let the filter lists download, then
follow the Filtering steps on Home to install and trust the certificate before switching on
HTTPS filtering. `tooling/scripts/logs.sh` streams the app, the tunnel and the Rust core together.

To try the core on Linux without a phone, run `devproxy` (see
[docs/experiments/m1-devproxy.md](docs/experiments/m1-devproxy.md)).

## What the app looks like

There is no Mac in this project, and the simulator has no packet tunnel. So the app has a
demo run, in debug builds for the simulator only: launched with `-demo protected`, `-demo
off` or `-demo setup`, a stand-in takes the tunnel's place (`ios/App/Demo.swift`). Its status
changes the way the real one does and it answers the app's commands in the tunnel's own
formats, with counters that keep climbing, so every screen shows what it would show on a
phone.

The `screens` workflow builds the Rust core for the simulator, starts such runs in the
light and the dark appearance, and has a UI test (`ios/Screens/ScreensWalk.swift`) walk
through every screen and keep a picture of each. Every device is a job with an artifact
of its own: an iPhone (`screens-iphone`) and a 13-inch iPad (`screens-ipad`) on every run,
and when asked an 11-inch iPad (`screens-ipad11`), on which Home and Activity arrange
themselves differently, and the iPhone that folds (`screens-duo`). Each artifact has the
walk's `notes.txt`, which says which steps it could not do. The workflow runs on a branch
whenever something under `ios/App` changes, and by hand:

```bash
gh workflow run screens.yml --repo mmaher88/tollgate --ref <branch>
gh workflow run screens.yml --repo mmaher88/tollgate --ref <branch> -f devices="ipad11 and duo"
```

A new screen gets a step in the walk, so that it is in the pictures from then on.

## TestFlight

A push to `main` is also uploaded to TestFlight, and so is a manual run that asks for it:
Actions, **ios**, **Run workflow**, pick the branch and tick "Also upload this build to
TestFlight". From a terminal:

```bash
gh workflow run ios.yml --repo mmaher88/tollgate --ref <branch> -f testflight=true
```

CI exports the archive it already built a second time, for App Store Connect. Xcode signs
that export with a distribution certificate and App Store profiles that Apple manages,
through an App Store Connect API key, and uploads it. No certificate or profile is created
or stored for it. Apple processes a build for 5 to 15 minutes before it shows up in
TestFlight. The build number is the run number, as in the development build, so App Store
Connect refuses the upload of a re-run of a run that already uploaded; start a new run
instead.

One-time setup, all of it in a browser:

1. In App Store Connect, [Apps](https://appstoreconnect.apple.com/apps), add a new iOS app
   with the app's bundle ID from `tooling/config.env` and any SKU. The name has to be unique
   on the App Store, so "Tollgate" alone may be taken; it is only shown in TestFlight.
2. Have a Team API key with the Admin role (Users and Access, Integrations, App Store
   Connect API). Lesser roles may not create the distribution certificate. A key made for
   another app works here too.
3. Add three secrets to this repository (Settings, Secrets and variables, Actions):

   | Secret | Value |
   | --- | --- |
   | `ASC_KEY_ID` | the key's Key ID |
   | `ASC_ISSUER_ID` | the Issuer ID |
   | `ASC_PRIVATE_KEY` | the full contents of the key's `.p8` file |

   Until they exist a push to `main` skips the upload, and a manual run that asked for it
   fails within seconds and says which secret is missing or looks mistyped.
4. Run the workflow as above.
5. In App Store Connect open the app, TestFlight, Internal Testing, create a group and add
   yourself, then install the build from the TestFlight app on the iPhone.

Things to know:

- The archive is still signed with the development certificate from the signing setup
  above, because the export takes the app's entitlements from that signature. TestFlight
  therefore needs those secrets too.
- Builds are marked for internal testing only: they do not go through review and cannot be
  released publicly. Internal testers are members of the App Store Connect team.
- `ios/project.yml` sets `ITSAppUsesNonExemptEncryption` to false, the owner's export
  compliance declaration, so a build does not wait in App Store Connect as "Missing
  Compliance" for the encryption question.
- A TestFlight build stops working 90 days after its upload.

## Reporting a problem

Home, Diagnostics, **Report a problem** sends what you write together with the build, the
device, the settings, the counters and, unless switched off, the recent blocks and the logs
of the app and the tunnel. It files them as an issue on this repository, titled "App
report: ...", with the logs as comments. A report is therefore public, and its logs and
blocks name sites the iPhone contacted. **Copy report** puts the same text on the clipboard
instead and needs no token.

The app and the tunnel keep their recent log lines, their own and the Rust core's, in the
App Group (`logs/app.log` and `logs/tunnel.log`, a few hundred kilobytes each), so a report
still has the tunnel's lines after the tunnel stopped or was killed.

One-time setup: on GitHub, create a
[fine-grained token](https://github.com/settings/personal-access-tokens/new) with repository
access to this repository alone and the Issues permission set to Read and write, and paste
it into the Report screen. It is kept in the iPhone's keychain.

## License

MIT
