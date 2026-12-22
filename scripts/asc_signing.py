#!/usr/bin/env python3
"""Makes sure a bundle ID, its capabilities and its App Store provisioning profile exist, then writes the profile.

Used by scripts/testflight.sh for the app and the widget extension, so no profile has to be made by hand or
stored as a secret: each is fetched (or created once) with the App Store Connect API key.

    asc_signing.py <bundle id> <bundle name> <profile name> <distribution .p12> <output .mobileprovision> [CAPABILITY,...]

CAPABILITY is an App Store Connect capability type to turn on for the bundle ID first, such as ICLOUD.
A profile made before a capability was turned on does not carry it, so give such a profile a new name.

Reads ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_P8_BASE64 and IOS_DIST_P12_PASSWORD from the environment.
Prints identifiers and states only, never a key, token or password. Standard library plus the
openssl command line, so it runs on the macOS runner without installing anything.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.appstoreconnect.apple.com/v1"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def der_to_raw(der):
    """ECDSA signature from openssl (DER) to the 64-byte r||s form JWS expects."""
    if der[0] != 0x30:
        raise ValueError("unexpected signature encoding")
    index = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    parts = []
    for _ in range(2):
        if der[index] != 0x02:
            raise ValueError("unexpected signature encoding")
        length = der[index + 1]
        value = der[index + 2:index + 2 + length].lstrip(b"\x00")
        parts.append(value.rjust(32, b"\x00"))
        index += 2 + length
    return parts[0] + parts[1]


def token(key_path):
    header = {"alg": "ES256", "kid": os.environ["ASC_KEY_ID"], "typ": "JWT"}
    now = int(time.time())
    payload = {"iss": os.environ["ASC_ISSUER_ID"], "iat": now, "exp": now + 1000, "aud": "appstoreconnect-v1"}
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}"
    der = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input.encode(), capture_output=True, check=True,
    ).stdout
    return f"{signing_input}.{b64url(der_to_raw(der))}"


class Client:
    def __init__(self, jwt):
        self.jwt = jwt

    def call(self, method, path, body=None):
        url = path if path.startswith("http") else API + path
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Authorization", f"Bearer {self.jwt}")
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                text = response.read().decode()
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")
            try:
                errors = json.loads(detail).get("errors", [])
                detail = "; ".join(f"{e.get('title')}: {e.get('detail')}" for e in errors)
            except ValueError:
                pass
            raise SystemExit(f"App Store Connect API {method} {urllib.parse.urlparse(url).path} failed ({error.code}): {detail}")

    def all(self, path):
        items = []
        while path:
            page = self.call("GET", path)
            items.extend(page.get("data", []))
            path = page.get("links", {}).get("next")
        return items


def certificate_serial(p12_path):
    """Serial number of the distribution certificate the build signs with, to pick the same one."""
    password = os.environ.get("IOS_DIST_P12_PASSWORD", "")
    for extra in ([], ["-legacy"]):
        extracted = subprocess.run(
            ["openssl", "pkcs12", "-in", p12_path, "-nokeys", "-clcerts", "-passin", "env:IOS_DIST_P12_PASSWORD", *extra],
            capture_output=True, env={**os.environ, "IOS_DIST_P12_PASSWORD": password},
        )
        if extracted.returncode == 0 and b"BEGIN CERTIFICATE" in extracted.stdout:
            serial = subprocess.run(
                ["openssl", "x509", "-noout", "-serial"], input=extracted.stdout, capture_output=True, check=True,
            ).stdout.decode().strip()
            return serial.split("=", 1)[1].upper().lstrip("0")
    return None


def main():
    if len(sys.argv) not in (6, 7):
        raise SystemExit(__doc__)
    bundle_id, bundle_name, profile_name, p12_path, out_path = sys.argv[1:6]
    wanted = [c for c in (sys.argv[6].split(",") if len(sys.argv) == 7 else []) if c]
    for name in ("ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_KEY_P8_BASE64"):
        if not os.environ.get(name):
            raise SystemExit(f"Missing {name}.")

    with tempfile.TemporaryDirectory() as folder:
        key_path = os.path.join(folder, "key.p8")
        with open(key_path, "wb") as handle:
            handle.write(base64.b64decode(os.environ["ASC_KEY_P8_BASE64"]))
        os.chmod(key_path, 0o600)
        api = Client(token(key_path))

    # 1. Bundle ID.
    query = urllib.parse.urlencode({"filter[identifier]": bundle_id, "limit": 200})
    matches = [b for b in api.all(f"/bundleIds?{query}") if b["attributes"]["identifier"] == bundle_id]
    if matches:
        bundle = matches[0]
        print(f"Bundle ID {bundle_id} exists.")
    else:
        bundle = api.call("POST", "/bundleIds", {"data": {"type": "bundleIds", "attributes": {
            "identifier": bundle_id, "name": bundle_name, "platform": "IOS"}}})["data"]
        print(f"Bundle ID {bundle_id} created.")

    # 1b. Capabilities the app's entitlements need, turned on before any profile is made.
    if wanted:
        have = {c["attributes"].get("capabilityType") for c in api.all(f"/bundleIds/{bundle['id']}/bundleIdCapabilities")}
        for capability in wanted:
            if capability in have:
                print(f"Capability {capability} is on.")
                continue
            attributes = {"capabilityType": capability}
            if capability == "ICLOUD":
                attributes["settings"] = [{"key": "ICLOUD_VERSION", "options": [{"key": "XCODE_6"}]}]
            api.call("POST", "/bundleIdCapabilities", {"data": {
                "type": "bundleIdCapabilities",
                "attributes": attributes,
                "relationships": {"bundleId": {"data": {"type": "bundleIds", "id": bundle["id"]}}},
            }})
            print(f"Capability {capability} turned on.")

    # 2. The distribution certificate in the .p12.
    query = urllib.parse.urlencode({"filter[certificateType]": "DISTRIBUTION,IOS_DISTRIBUTION", "limit": 200})
    certificates = api.all(f"/certificates?{query}")
    serial = certificate_serial(p12_path)
    chosen = [c for c in certificates if serial and c["attributes"].get("serialNumber", "").upper().lstrip("0") == serial]
    if not chosen and len(certificates) == 1:
        chosen = certificates
    if not chosen:
        raise SystemExit(f"No distribution certificate matches the .p12 ({len(certificates)} on the account).")
    certificate = chosen[0]
    print(f"Distribution certificate found (expires {certificate['attributes'].get('expirationDate', '?')[:10]}).")

    # 3. An active App Store profile for this bundle ID with that certificate, or a new one.
    profiles = api.all(f"/bundleIds/{bundle['id']}/profiles")
    profile = None
    for candidate in profiles:
        attributes = candidate["attributes"]
        if attributes.get("name") != profile_name or attributes.get("profileType") != "IOS_APP_STORE":
            continue
        if attributes.get("profileState") != "ACTIVE":
            continue
        certs = api.all(f"/profiles/{candidate['id']}/certificates")
        if any(c["id"] == certificate["id"] for c in certs):
            profile = candidate
            break
    if profile:
        print(f"Profile '{profile_name}' exists (expires {profile['attributes'].get('expirationDate', '?')[:10]}).")
    else:
        profile = api.call("POST", "/profiles", {"data": {
            "type": "profiles",
            "attributes": {"name": profile_name, "profileType": "IOS_APP_STORE"},
            "relationships": {
                "bundleId": {"data": {"type": "bundleIds", "id": bundle["id"]}},
                "certificates": {"data": [{"type": "certificates", "id": certificate["id"]}]},
            },
        }})["data"]
        print(f"Profile '{profile_name}' created.")

    content = profile["attributes"].get("profileContent")
    if not content:
        profile = api.call("GET", f"/profiles/{profile['id']}")["data"]
        content = profile["attributes"]["profileContent"]
    with open(out_path, "wb") as handle:
        handle.write(base64.b64decode(content))
    print(f"Profile written to {os.path.basename(out_path)}.")


if __name__ == "__main__":
    main()
