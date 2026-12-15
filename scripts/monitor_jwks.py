#!/usr/bin/env python3
# Copyright (c) 2022, Mysten Labs, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Poll the zkLogin JWKS endpoints once and notify Slack of size or scheme changes."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import fcntl
import html
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


# Keep these in sync with OIDCProvider::get_config in fastcrypto-zkp/src/bn254/zk_login.rs.
ENDPOINTS = {
    "Google": "https://www.googleapis.com/oauth2/v2/certs",
    "Twitch": "https://id.twitch.tv/oauth2/keys",
    "Facebook": "https://www.facebook.com/.well-known/oauth/openid/jwks/",
    "Kakao": "https://kauth.kakao.com/.well-known/jwks.json",
    "Apple": "https://appleid.apple.com/auth/keys",
    "Slack": "https://slack.com/openid/connect/keys",
    "Microsoft": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
    "KarrierOne": "https://accounts.karrier.one/.well-known/jwks",
    "Credenza3": "https://accounts.credenza3.com/jwks",
    "Playtron": "https://oauth2.playtron.one/.well-known/jwks.json",
    "Threedos": "https://auth.3dos.io/.well-known/jwks.json",
    "Onefc": (
        "https://login.onepassport.onefc.com/de3ee5c1-5644-4113-922d-e8336569a462/"
        "b2c_1a_prod_signupsignin_onesuizklogin/discovery/v2.0/keys"
    ),
    # TODO: Re-enable FanTV alongside zk_login_e2e_tests.rs once its JWKS host resolves again.
    "Arden": "https://api.arden.cc/auth/jwks",
    "EveFrontier": "https://auth.evefrontier.com/.well-known/jwks.json",
    "TestEveFrontier": "https://test.auth.evefrontier.com/.well-known/jwks.json",
    "PtuEveFrontier": "https://ptu.auth.evefrontier.com/.well-known/jwks.json",
}

TEST_ENDPOINTS = {
    "TestIssuer": "https://jwt-tester.mystenlabs.com/.well-known/jwks.json",
    "TestIssuerKey8192": "https://jwt-tester.mystenlabs.com/8192/jwks.json",
}


def configured_endpoints():
    endpoints = ENDPOINTS.copy()
    for pool in os.environ.get("JWKS_AWS_TENANTS", "").split():
        match = re.fullmatch(r"([a-z]{2}(?:-[a-z]+)+-\d+)_[A-Za-z0-9]+", pool)
        if not match:
            raise ValueError("JWKS_AWS_TENANTS must contain space-separated Cognito user pool IDs")
        region = match[1]
        endpoints[f"AwsTenant {pool}"] = (
            f"https://cognito-idp.{region}.amazonaws.com/{pool}/.well-known/jwks.json"
        )
    return endpoints


def modulus_bits(modulus):
    if not isinstance(modulus, str) or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", modulus):
        raise ValueError("Invalid RSA modulus")
    modulus = modulus.rstrip("=")
    decoded = base64.urlsafe_b64decode(modulus + "=" * (-len(modulus) % 4))
    bits = int.from_bytes(decoded, "big").bit_length()
    if bits == 0:
        raise ValueError("RSA modulus is zero")
    return bits


def snapshot(jwks):
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ValueError("Expected a JWKS object with a keys array")
    sizes, schemes = {}, {}
    for key in jwks["keys"]:
        if not isinstance(key, dict) or not isinstance(key.get("kty"), str) or not key["kty"]:
            raise ValueError("JWK is missing a key type")
        kid = key.get("kid", "")
        if not isinstance(kid, str):
            raise ValueError("Invalid JWK key ID")
        if key["kty"] == "RSA":
            sizes.setdefault(kid, set()).add(modulus_bits(key.get("n")))
        if key.get("use") not in (None, "sig"):
            continue
        if "key_ops" in key:
            operations = key["key_ops"]
            if not isinstance(operations, list):
                raise ValueError("Invalid JWK key operations")
            if "sign" not in operations and "verify" not in operations:
                continue
        scheme = [key["kty"]]
        for field in ("crv", "alg"):
            if field in key:
                value = key[field]
                if not isinstance(value, str) or not value:
                    raise ValueError(f"Invalid JWK {field}")
                scheme.append(f"{field}={value}")
            elif field == "alg":
                scheme.append("alg unspecified")
        schemes.setdefault(kid, set()).add(", ".join(scheme))
    return {
        "sizes": {kid: sorted(values) for kid, values in sizes.items()},
        "schemes": {kid: sorted(values) for kid, values in schemes.items()},
    }


def fetch_snapshot(url):
    request = Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "MystenLabs-zkLogin-JWKS-Monitor/1.0",
    })
    with urlopen(request, timeout=10) as response:
        return snapshot(json.load(response))


def describe_change(before, after, label, format_value):
    def describe(values):
        return "; ".join(format_value(value) for value in sorted(values)) or "none"

    old_values = {value for values in before.values() for value in values}
    new_values = {value for values in after.values() for value in values}
    if old_values != new_values:
        return f"{label} is now {describe(new_values)} (was {describe(old_values)})"

    # A retained key ID can change even while the endpoint still advertises the same overall set.
    for kid in sorted((before.keys() & after.keys()) - {""}):
        if before[kid] != after[kid]:
            return (
                f"{label} for kid {json.dumps(kid)} is now {describe(after[kid])} "
                f"(was {describe(before[kid])})"
            )
    return None


def save_state(path, state):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(state, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def post_slack(webhook, title, summary):
    payload = {"text": f"<!here> {title}\n" + html.escape(summary, quote=False)}
    try:
        request = Request(webhook, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10) as response:
            acknowledged = response.status == 200 and response.read().strip() == b"ok"
    except HTTPError as error:
        raise ValueError(f"Slack webhook returned HTTP {error.code}") from None
    except (HTTPException, OSError, ValueError):
        raise ValueError("Slack webhook request failed") from None
    if not acknowledged:
        raise ValueError("Slack did not acknowledge the webhook")


def test_ping(webhook):
    results = []
    for name, url in TEST_ENDPOINTS.items():
        current = fetch_snapshot(url)
        sizes = sorted({size for values in current["sizes"].values() for size in values})
        if not sizes:
            raise ValueError(f"{name} returned no RSA keys")
        schemes = sorted({scheme for values in current["schemes"].values() for scheme in values})
        size_labels = ", ".join(f"{size}-bit" for size in sizes)
        scheme_labels = "; ".join(schemes) or "no signing scheme advertised"
        results.append(f"• {name}: {size_labels} ({scheme_labels})")
    post_slack(webhook, "TEST — zkLogin JWKS monitor", "\n".join(results))
    print("Delivered JWKS test ping to Slack")


def poll(path, endpoints, webhook):
    state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"providers": {}, "pending": []}
    providers = state["providers"]
    # Older cached runs may have queued test-issuer notices alongside production alerts.
    test_alert_prefixes = tuple(f"• {name}: " for name in TEST_ENDPOINTS)
    pending = []
    for message in state["pending"]:
        lines = [line for line in message.split("\n") if not line.startswith(test_alert_prefixes)]
        if lines:
            pending.append("\n".join(lines))
    updated = pending != state["pending"]
    state["pending"] = pending
    changes = []
    failed = False
    with ThreadPoolExecutor(max_workers=10) as pool:
        requests = {name: pool.submit(fetch_snapshot, url) for name, url in endpoints.items()}
        for name, request in requests.items():
            try:
                current = request.result()
            except (HTTPException, OSError, ValueError) as error:
                print(f"{name} JWKS check failed ({error})", file=sys.stderr)
                failed = True
                continue
            previous = providers.get(name)
            if previous is None:
                print(f"{name} baseline recorded")
            elif previous != current:
                size = describe_change(previous["sizes"], current["sizes"], "RSA key size", lambda bits: f"{bits} bits")
                scheme = describe_change(previous["schemes"], current["schemes"], "Signing scheme", str)
                details = "\n  ".join(change for change in (size, scheme) if change)
                if details:
                    changes.append(f"• Issuer {name} JWK status changed\n  {endpoints[name]}\n  {details}")
            if previous != current:
                providers[name] = current
                updated = True

    if changes:
        pending.append("\n\n".join(changes))
    if updated:
        save_state(path, state)
    while pending:
        post_slack(webhook, "zkLogin JWKS alert", pending[0])
        pending.pop(0)
        save_state(path, state)
        print("Delivered JWKS change alert to Slack")
    print(f"Checked {len(endpoints)} JWKS endpoints")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--state-file", type=Path, help="Persistent JSON baseline and pending alerts")
    mode.add_argument("--test-ping", action="store_true", help="Check the test issuers and send a Slack test ping")
    args = parser.parse_args()
    webhook = os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook:
        parser.error("Set SLACK_WEBHOOK_URL to the destination channel's incoming webhook")
    try:
        if args.test_ping:
            test_ping(webhook)
            return 0
        path = args.state_file
        endpoints = configured_endpoints()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.with_suffix(path.suffix + ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return poll(path, endpoints, webhook)
    except (HTTPException, OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
