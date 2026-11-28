#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["pyjwt[crypto]>=2.10", "cryptography>=45", "requests>=2.32"]
# ///
"""Provision Tollgate's signing assets through the App Store Connect API.

Environment (any variable not set is read from ~/.config/tollgate/asc.env, same KEY="value" format):
  ASC_KEY_ID     API key ID
  ASC_ISSUER_ID  issuer ID of the Team key (individual keys cannot use provisioning endpoints)
  ASC_KEY_PATH   path to AuthKey_<KEYID>.p8

Commands (all idempotent):
  check        verify credentials, list what exists
  device       register the connected iPhone (or --udid/--name)
  bundle-ids   create the app and tunnel App IDs, enable Network Extensions and App Groups
  cert         create an Apple Development certificate and a macOS-compatible .p12
  profiles     (re)create development profiles and verify their entitlements
  setup        device (or --udid/--name), bundle-ids, cert (if missing), profiles
  testflight   create an Apple Distribution certificate (if missing) and the App Store
               profiles, which CI needs to upload builds to TestFlight
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import plistlib
import re
import secrets
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "out"
API = "https://api.appstoreconnect.apple.com/v1"
ASC_ENV_FILE = Path("~/.config/tollgate/asc.env").expanduser()
ASC_VARIABLES = ("ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_KEY_PATH")
CAPABILITIES = ("NETWORK_EXTENSIONS", "APP_GROUPS")


@dataclass(frozen=True)
class Signing:
    """One way of signing the app: its certificate and its two profiles."""
    certificate_type: str  # certificateType of the App Store Connect API
    profile_type: str      # profileType of the App Store Connect API
    state_key: str         # key of the certificate's id in out/state.json
    prefix: str            # out/<prefix>-cert.p12, <prefix>-cert.password, ...
    p12_name: bytes        # friendly name of the identity in the .p12
    # (config key of the bundle ID, config key of the profile name, file name in out/)
    profiles: tuple[tuple[str, str, str], ...]


# Builds installed over USB on registered devices.
DEVELOPMENT = Signing(
    "DEVELOPMENT", "IOS_APP_DEVELOPMENT", "certificate_id", "dev", b"Tollgate Development",
    (("TOLLGATE_BUNDLE_ID", "TOLLGATE_APP_PROFILE", "app.mobileprovision"),
     ("TOLLGATE_TUNNEL_BUNDLE_ID", "TOLLGATE_TUNNEL_PROFILE", "tunnel.mobileprovision")))
# Builds uploaded to App Store Connect for TestFlight.
DISTRIBUTION = Signing(
    "DISTRIBUTION", "IOS_APP_STORE", "distribution_certificate_id", "dist", b"Tollgate Distribution",
    (("TOLLGATE_BUNDLE_ID", "TOLLGATE_APP_STORE_PROFILE", "app-store.mobileprovision"),
     ("TOLLGATE_TUNNEL_BUNDLE_ID", "TOLLGATE_TUNNEL_STORE_PROFILE", "tunnel-store.mobileprovision")))


# ---------- pure helpers (unit tested) ----------

def load_config(path: Path) -> dict[str, str]:
    values = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r'^([A-Z_][A-Z0-9_]*)="?(.*?)"?$', line.strip())
        if m:
            values[m.group(1)] = m.group(2)
    return values


def asc_settings(environ, env_file: Path) -> dict[str, str]:
    """API key settings from the environment, falling back to env_file for missing ones."""
    from_file = load_config(env_file) if env_file.exists() else {}
    settings = {}
    for name in ASC_VARIABLES:
        if name in environ:
            settings[name] = environ[name]
        elif name in from_file:
            settings[name] = from_file[name]
    return settings


def make_token(key_id: str, issuer_id: str, private_key_pem: bytes, now: dt.datetime) -> str:
    iat = int(now.timestamp())
    claims = {"iss": issuer_id, "iat": iat, "exp": iat + 15 * 60, "aud": "appstoreconnect-v1"}
    return jwt.encode(claims, private_key_pem, algorithm="ES256", headers={"kid": key_id, "typ": "JWT"})


def make_csr(private_key: rsa.RSAPrivateKey, common_name: str) -> str:
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
           .sign(private_key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def make_p12(private_key, cert_der: bytes, password: str, name: bytes = DEVELOPMENT.p12_name) -> bytes:
    cert = x509.load_der_x509_certificate(cert_der)
    encryption = (serialization.PrivateFormat.PKCS12.encryption_builder()
                  .kdf_rounds(50000)
                  .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                  .hmac_hash(hashes.SHA1())
                  .build(password.encode()))
    return pkcs12.serialize_key_and_certificates(name, private_key, cert, None, encryption)


def profile_plist(profile_bytes: bytes) -> dict:
    start = profile_bytes.index(b"<?xml")
    end = profile_bytes.index(b"</plist>") + len(b"</plist>")
    return plistlib.loads(profile_bytes[start:end])


def profile_request(name: str, profile_type: str, bundle_id: str, certificate_id: str,
                    device_ids: list[str]) -> dict:
    """The body of POST /profiles. An App Store profile lists no devices."""
    relationships = {
        "bundleId": {"data": {"type": "bundleIds", "id": bundle_id}},
        "certificates": {"data": [{"type": "certificates", "id": certificate_id}]},
    }
    if device_ids:
        relationships["devices"] = {"data": [{"type": "devices", "id": d} for d in device_ids]}
    return {"data": {"type": "profiles", "attributes": {"name": name, "profileType": profile_type},
                     "relationships": relationships}}


# ---------- API client ----------

class Client:
    def __init__(self) -> None:
        settings = asc_settings(os.environ, ASC_ENV_FILE)
        try:
            self.key_id = settings["ASC_KEY_ID"]
            self.issuer_id = settings["ASC_ISSUER_ID"]
            self.key_pem = Path(settings["ASC_KEY_PATH"]).expanduser().read_bytes()
        except KeyError as missing:
            sys.exit(f"{missing} is not set in the environment or in {ASC_ENV_FILE}")
        except OSError as err:
            sys.exit(f"cannot read ASC_KEY_PATH: {err}")
        if not self.issuer_id:
            sys.exit("ASC_ISSUER_ID is empty: individual API keys cannot call provisioning endpoints, use a Team key")
        self.session = requests.Session()

    def request(self, method: str, path: str, **kwargs) -> dict:
        token = make_token(self.key_id, self.issuer_id, self.key_pem, dt.datetime.now(dt.timezone.utc))
        url = path if path.startswith("http") else f"{API}{path}"
        r = self.session.request(method, url, headers={"Authorization": f"Bearer {token}"}, timeout=60, **kwargs)
        if r.status_code >= 400:
            sys.exit(f"{method} {path} -> {r.status_code}\n{r.text}")
        return r.json() if r.content else {}

    def get_all(self, path: str, params: dict | None = None) -> list[dict]:
        items, url, first = [], path, True
        while url:
            page = self.request("GET", url, params=params if first else None)
            items += page.get("data", [])
            url, first = page.get("links", {}).get("next"), False
        return items


# ---------- commands ----------

def cmd_check(c: Client, cfg: dict) -> None:
    devices = c.get_all("/devices", {"filter[platform]": "IOS", "limit": 200})
    certs = c.get_all("/certificates", {"filter[certificateType]": "DEVELOPMENT", "limit": 200})
    print(f"credentials ok: {len(devices)} iOS devices, {len(certs)} Apple Development certificates")
    for ident in (cfg["TOLLGATE_BUNDLE_ID"], cfg["TOLLGATE_TUNNEL_BUNDLE_ID"]):
        print(f"{ident}: {'exists' if find_bundle_id(c, ident) else 'missing'}")


def connected_udid() -> tuple[str, str]:
    """The UDID and name of the one iPhone connected by USB: through libimobiledevice when
    it is installed, otherwise through the pinned pymobiledevice3 (tooling/scripts/device.sh)."""
    try:
        out = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True).stdout.split()
    except FileNotFoundError:
        return connected_udid_pymobiledevice3()
    if len(out) != 1:
        sys.exit("connect exactly one iPhone by USB, or pass --udid and --name")
    name = subprocess.run(["ideviceinfo", "-u", out[0], "-k", "DeviceName"], capture_output=True, text=True).stdout.strip()
    return out[0], name or "iPhone"


def connected_udid_pymobiledevice3() -> tuple[str, str]:
    script = ROOT / "tooling" / "scripts" / "device.sh"
    try:
        run = subprocess.run([str(script), "usbmux", "list", "--usb"], capture_output=True, text=True)
    except FileNotFoundError:
        sys.exit("neither idevice_id nor uv found; install libimobiledevice or uv, or pass --udid and --name")
    try:
        devices = json.loads(run.stdout) if run.returncode == 0 else None
    except json.JSONDecodeError:
        devices = None
    if devices is None:
        sys.exit(f"could not list devices with pymobiledevice3 ({run.stderr.strip()}); pass --udid and --name")
    if len(devices) != 1:
        sys.exit("connect exactly one iPhone by USB, or pass --udid and --name")
    device = devices[0]
    udid = device.get("UniqueDeviceID") or device.get("Identifier")
    if not udid:
        sys.exit("pymobiledevice3 reported no UDID; pass --udid and --name")
    return udid, device.get("DeviceName") or "iPhone"


def cmd_device(c: Client, udid: str | None, name: str | None) -> None:
    if not udid:
        udid, name = connected_udid()
    existing = c.get_all("/devices", {"filter[udid]": udid})
    if existing:
        print(f"device {udid} already registered ({existing[0]['attributes']['status']})")
        return
    c.request("POST", "/devices", json={"data": {"type": "devices", "attributes": {
        "name": name or "iPhone", "platform": "IOS", "udid": udid}}})
    print(f"registered device {udid}")


def find_bundle_id(c: Client, identifier: str) -> dict | None:
    for item in c.get_all("/bundleIds", {"filter[identifier]": identifier, "limit": 200}):
        if item["attributes"]["identifier"] == identifier:
            return item
    return None


def cmd_bundle_ids(c: Client, cfg: dict) -> None:
    for identifier, name in ((cfg["TOLLGATE_BUNDLE_ID"], "Tollgate"),
                             (cfg["TOLLGATE_TUNNEL_BUNDLE_ID"], "Tollgate Tunnel")):
        item = find_bundle_id(c, identifier)
        if not item:
            item = c.request("POST", "/bundleIds", json={"data": {"type": "bundleIds", "attributes": {
                "identifier": identifier, "name": name, "platform": "IOS"}}})["data"]
            print(f"created App ID {identifier}")
        enabled = {cap["attributes"]["capabilityType"]
                   for cap in c.get_all(f"/bundleIds/{item['id']}/bundleIdCapabilities")}
        for cap in CAPABILITIES:
            if cap in enabled:
                continue
            c.request("POST", "/bundleIdCapabilities", json={"data": {
                "type": "bundleIdCapabilities", "attributes": {"capabilityType": cap},
                "relationships": {"bundleId": {"data": {"type": "bundleIds", "id": item["id"]}}}}})
            print(f"enabled {cap} on {identifier}")
    print(f"next: in the developer portal, assign {cfg['TOLLGATE_APP_GROUP']} to both App IDs (App Groups > Configure)")


def write_secret(path: Path, data: bytes) -> None:
    OUT.mkdir(mode=0o700, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)


def load_state() -> dict:
    p = OUT / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def cmd_cert(c: Client, signing: Signing = DEVELOPMENT, force: bool = False) -> None:
    state = load_state()
    stem = f"{signing.prefix}-cert"
    if not force and state.get(signing.state_key) and (OUT / f"{stem}.p12").exists():
        live = {cert["id"] for cert in
                c.get_all("/certificates", {"filter[certificateType]": signing.certificate_type, "limit": 200})}
        if state[signing.state_key] in live:
            print(f"certificate {state[signing.state_key]} already present; use --force to replace")
            return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    created = c.request("POST", "/certificates", json={"data": {"type": "certificates", "attributes": {
        "certificateType": signing.certificate_type, "csrContent": make_csr(key, "Tollgate CI")}}})["data"]
    cert_der = base64.b64decode(created["attributes"]["certificateContent"])
    password = secrets.token_urlsafe(24)
    write_secret(OUT / f"{signing.prefix}-key.pem", key.private_bytes(serialization.Encoding.PEM,
                 serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write_secret(OUT / f"{stem}.cer", cert_der)
    write_secret(OUT / f"{stem}.p12", make_p12(key, cert_der, password, signing.p12_name))
    write_secret(OUT / f"{stem}.password", password.encode())
    write_secret(OUT / "state.json", json.dumps({**state, signing.state_key: created["id"]}).encode())
    print(f"created certificate {created['id']} ({created['attributes'].get('name')})")


def cmd_profiles(c: Client, cfg: dict, signing: Signing = DEVELOPMENT) -> None:
    cert_id = load_state().get(signing.state_key) or sys.exit("run `cert` first")
    device_ids = []
    if signing is DEVELOPMENT:
        # Apple TVs also register under the IOS platform but are rejected by iOS profiles.
        device_ids = [d["id"] for d in
                      c.get_all("/devices", {"filter[platform]": "IOS", "filter[status]": "ENABLED", "limit": 200})
                      if d["attributes"].get("deviceClass") in ("IPHONE", "IPAD", "IPOD")]
        if not device_ids:
            sys.exit("no enabled iOS devices; run `device` first")
    installs_on = f"{len(device_ids)} device(s)" if device_ids else "TestFlight"
    team_ids = set()
    for bundle_key, name_key, out_name in signing.profiles:
        identifier, profile_name = cfg[bundle_key], cfg[name_key]
        bundle = find_bundle_id(c, identifier) or sys.exit(f"{identifier} missing; run `bundle-ids` first")
        for old in c.get_all("/profiles", {"filter[name]": profile_name}):
            if old["attributes"]["name"] == profile_name:
                c.request("DELETE", f"/profiles/{old['id']}")
        created = c.request("POST", "/profiles", json=profile_request(
            profile_name, signing.profile_type, bundle["id"], cert_id, device_ids))["data"]
        blob = base64.b64decode(created["attributes"]["profileContent"])
        write_secret(OUT / out_name, blob)
        info = profile_plist(blob)
        ents = info.get("Entitlements", {})
        team_ids.update(info.get("TeamIdentifier", []))
        ne = ents.get("com.apple.developer.networking.networkextension", [])
        groups = ents.get("com.apple.security.application-groups", [])
        print(f"{profile_name}: {installs_on}, network extensions {ne}, app groups {groups}")
        if "packet-tunnel-provider" not in ne:
            print(f"  WARNING: packet-tunnel-provider missing from {profile_name}")
        if cfg["TOLLGATE_APP_GROUP"] not in groups:
            print(f"  WARNING: {cfg['TOLLGATE_APP_GROUP']} not assigned to {identifier}; assign it in the portal and rerun this command")
    if len(team_ids) != 1:
        sys.exit(f"unexpected team identifiers {team_ids}")
    write_secret(OUT / "team-id", team_ids.pop().encode())
    print("profiles written; run tooling/asc/push-secrets.sh to update the repo secrets")


def cmd_testflight(c: Client, cfg: dict, force: bool = False) -> None:
    cmd_cert(c, DISTRIBUTION, force)
    cmd_profiles(c, cfg, DISTRIBUTION)
    bundle_id = cfg["TOLLGATE_BUNDLE_ID"]
    apps = [app for app in c.get_all("/apps", {"filter[bundleId]": bundle_id, "limit": 200})
            if app["attributes"].get("bundleId") == bundle_id]
    if apps:
        print(f"App Store Connect app for {bundle_id}: {apps[0]['attributes'].get('name')}")
    else:
        # The API cannot create an app; an upload is refused until one exists.
        print(f"next: in App Store Connect, Apps, add a new iOS app with the bundle ID {bundle_id}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    # The device options, shared by `device` and `setup` so they cannot drift apart.
    device_options = argparse.ArgumentParser(add_help=False)
    device_options.add_argument("--udid", help="UDID of the iPhone to register (default: the one connected by USB)")
    device_options.add_argument("--name", help="name for the iPhone in the developer portal")
    sub.add_parser("check")
    sub.add_parser("device", parents=[device_options])
    sub.add_parser("bundle-ids")
    cert = sub.add_parser("cert")
    cert.add_argument("--force", action="store_true")
    sub.add_parser("profiles")
    sub.add_parser("setup", parents=[device_options])
    testflight = sub.add_parser("testflight")
    testflight.add_argument("--force", action="store_true", help="replace the distribution certificate")
    args = parser.parse_args()

    cfg = load_config(ROOT / "tooling" / "config.env")
    c = Client()
    if args.command == "check":
        cmd_check(c, cfg)
    elif args.command == "device":
        cmd_device(c, args.udid, args.name)
    elif args.command == "bundle-ids":
        cmd_bundle_ids(c, cfg)
    elif args.command == "cert":
        cmd_cert(c, force=args.force)
    elif args.command == "profiles":
        cmd_profiles(c, cfg)
    elif args.command == "setup":
        cmd_device(c, args.udid, args.name)
        cmd_bundle_ids(c, cfg)
        cmd_cert(c)
        cmd_profiles(c, cfg)
    elif args.command == "testflight":
        cmd_testflight(c, cfg, args.force)


if __name__ == "__main__":
    main()
