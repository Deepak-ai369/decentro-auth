#!/usr/bin/env python3
"""decentro-auth - hold a Decentro JWT properly.

Decentro's APIs take a short-lived JWT: you mint one with client_credentials,
it lives 15 minutes, and every module call carries it. The failure this avoids
is the boring one: ten workers each notice the token expired at the same second,
all mint a new one, and the account gets a burst of auth calls it did not need.

This keeps one token per process, refreshes it a little before it expires, and
makes sure only one refresh runs at a time while the rest wait for it.

    python3 decentro_auth.py --selftest
    python3 decentro_auth.py --base-url http://localhost:8080 --client-id ... --client-secret ...

Standard library only. No Decentro account needed for the self-test: it runs
against a mock server that speaks the request and response shapes in their docs.
"""

import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request

TOKEN_PATH = "/oauth2/2.0/token"
REFRESH_MARGIN_SECONDS = 30


class TokenError(Exception):
    pass


class Auth:
    """One JWT per process, refreshed once, shared by every caller."""

    def __init__(self, client_id, client_secret, base_url, refresh_margin=REFRESH_MARGIN_SECONDS,
                 clock=time.time, transport=None):
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = base_url.rstrip("/")
        self.refresh_margin = refresh_margin
        self.clock = clock
        self.transport = transport or post_json
        self._token = None
        self._expires_at = 0.0
        self._lock = threading.Lock()
        self.mints = 0

    def _expired(self):
        return self._token is None or self.clock() >= self._expires_at - self.refresh_margin

    def token(self, force=False):
        if not force and not self._expired():
            return self._token
        with self._lock:                      # single flight: one mint, others wait
            if not force and not self._expired():
                return self._token            # someone else refreshed while we waited
            body = {"grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret}
            status, payload = self.transport(self.base_url + TOKEN_PATH, body)
            if status != 200 or "access_token" not in payload:
                raise TokenError("token mint failed: %s %s" % (status, payload))
            self._token = payload["access_token"]
            self._expires_at = self.clock() + float(payload.get("expires_in", 900))
            self.mints += 1
            return self._token

    def call(self, path, body):
        """A module call: mint if needed, retry once on a 401 with a fresh token."""
        status, payload = self.transport(self.base_url + path, body, self.token())
        if status == 401:
            status, payload = self.transport(self.base_url + path, body, self.token(force=True))
        return status, payload


def post_json(url, body, token=None):
    data = json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


# ---------------------------------------------------------------------- selftest


class FakeTransport:
    """Stands in for the network, with the shapes from Decentro's docs."""

    def __init__(self, lifetime=900, clock=None):
        self.lifetime = lifetime
        self.clock = clock or time.time
        self.minted = []
        self.valid = set()
        self.calls = 0
        self.unauthorised_onces = 0

    def __call__(self, url, body, token=None):
        if url.endswith(TOKEN_PATH):
            minted = "jwt-%d" % (len(self.minted) + 1)
            self.minted.append(minted)
            self.valid.add(minted)
            return 200, {"access_token": minted, "expires_in": self.lifetime,
                         "token_type": "Bearer"}
        self.calls += 1
        if token not in self.valid:
            self.unauthorised_onces += 1
            return 401, {"status": "FAILURE", "message": "token expired"}
        return 200, {"status": "SUCCESS", "responseKey": "ok"}


def selftest():
    failures = 0

    def check(name, got, want):
        nonlocal failures
        if got != want:
            failures += 1
            print("FAIL %s: got %r want %r" % (name, got, want))

    now = [1000.0]
    transport = FakeTransport(clock=lambda: now[0])
    auth = Auth("id", "secret", "https://staging.example", transport=transport,
                clock=lambda: now[0])

    # One mint, reused for every call inside the window.
    for _ in range(5):
        status, _body = auth.call("/kyc/pan", {"reference_id": "x"})
        check("call_ok", status, 200)
    check("one_mint", len(transport.minted), 1)

    # 14 minutes in, still the same token: 15 minute life, 30 second margin.
    now[0] += 14 * 60
    auth.call("/kyc/pan", {"reference_id": "x"})
    check("still_one_mint", len(transport.minted), 1)

    # Past the margin: exactly one new mint, and the old token is not reused.
    now[0] += 90
    auth.call("/kyc/pan", {"reference_id": "x"})
    check("refreshed_once", len(transport.minted), 2)

    # A 401 from the server forces one fresh mint and one retry.
    transport.valid.clear()
    status, _body = auth.call("/kyc/pan", {"reference_id": "x"})
    check("retry_after_401", status, 200)
    check("mints_after_401", len(transport.minted), 3)

    # Ten threads at expiry: one mint, not ten.
    now[0] += 20 * 60
    before = len(transport.minted)
    threads = [threading.Thread(target=auth.call, args=("/kyc/pan", {"reference_id": "y"}))
               for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check("single_flight", len(transport.minted) - before, 1)

    print("%d checks failed" % failures if failures else "all checks passed")
    return 1 if failures else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hold a Decentro JWT properly.")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--base-url", default="https://staging.decentro.tech")
    parser.add_argument("--client-id")
    parser.add_argument("--client-secret")
    parser.add_argument("--path", default="/kyc/public_registry/validate")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not (args.client_id and args.client_secret):
        parser.error("give --client-id and --client-secret, or --selftest")

    auth = Auth(args.client_id, args.client_secret, args.base_url)
    status, payload = auth.call(args.path, {"reference_id": "demo-1"})
    print(json.dumps({"status": status, "body": payload}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
