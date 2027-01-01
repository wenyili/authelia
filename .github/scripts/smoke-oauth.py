# SPDX-FileCopyrightText: 2026 Authelia
# SPDX-License-Identifier: Apache-2.0
"""Exercise the release binary or container against a disposable HTTPS issuer and SQLite database."""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
from copy import copy
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode, urlsplit


HOST = "login.example.test"
RESOURCE = "https://reports.example.test/api"
CALLBACK = "http://127.0.0.1:12345/callback"


def nonce():
    return secrets.token_urlsafe(40)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


class Browser:
    def __init__(self, port, certificate):
        self.port = port
        self.issuer = f"https://{HOST}:{port}"
        self.context = ssl.create_default_context(cafile=str(certificate))
        self.cookies = {}

    def request(self, path, method="GET", data=None, *, form=False, expected=(200,), headers=None):
        if path.startswith(self.issuer + "/"):
            path = path[len(self.issuer):]
        assert path.startswith("/") and not path.startswith("//")
        request_headers = {
            "Host": f"{HOST}:{self.port}", "Origin": self.issuer,
            "Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items()),
            "Accept": "application/json",
        }
        request_headers.update(headers or {})
        for name, value in self.cookies.items():
            if "csrf" in name:
                request_headers["X-CSRF-Token"] = value
        body = None
        if data is not None:
            request_headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
            body = urlencode(data) if form else json.dumps(data)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=10)
        try:
            conn.request(method, path, body, request_headers)
            response = conn.getresponse()
            for key, value in response.getheaders():
                if key.lower() == "set-cookie":
                    self.cookies.update({k: v.value for k, v in SimpleCookie(value).items()})
            raw = response.read()
            if response.status not in expected:
                raise AssertionError(f"{method} {urlsplit(path).path} returned {response.status}, expected {expected}")
            if response.getheader("Location"):
                return response.getheader("Location")
            if "application/json" in response.getheader("Content-Type", ""):
                return json.loads(raw)
            return raw
        finally:
            conn.close()

    def authorize(self, client, managed=False, scope="openid", callback_uri=None, *, expected_error=None, exchange_uri=None):
        callback_uri = callback_uri or (CALLBACK if managed else "https://legacy.example.test/oauth/callback")
        verifier = nonce()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = dict(client_id=client, response_type="code", redirect_uri=callback_uri, state=nonce(),
                      code_challenge=challenge, code_challenge_method="S256", scope=scope)
        if managed:
            params.update(resource=RESOURCE, scope="reports.read offline_access")
        start = self.request("/api/oidc/authorization?" + urlencode(params), expected=(302, 303))
        if expected_error:
            assert parse_qs(urlsplit(start).query)["error"] == [expected_error]
            return start
        flow = parse_qs(urlsplit(start).query)["flow_id"][0]
        consent = self.request("/api/oidc/consent?flow_id=" + flow)["data"]
        assert consent["client_id"] == client
        if managed:
            assert consent["resource_name"] == "Reports"
        answer = self.request("/api/oidc/consent", "POST", dict(flow_id=flow, client_id=client,
                              consent=True, pre_configure=False, claims=[]))
        callback = self.request(answer["data"]["redirect_uri"], expected=(302, 303))
        assert callback.split("?")[0] == callback_uri
        query = parse_qs(urlsplit(callback).query)
        assert query["state"] == [params["state"]]
        return self.request("/api/oidc/token", "POST", dict(grant_type="authorization_code",
                            client_id=client, code=query["code"][0], redirect_uri=exchange_uri or callback_uri,
                            code_verifier=verifier), form=True, expected=(400,) if exchange_uri else (200,))


def settings(root, issuer, port, signing_key):
    return {
        "server": {"address": f"tcp://0.0.0.0:{port}", "tls": {
            "certificate": str(root / "cert.pem"), "key": str(root / "tls.pem")}},
        "ntp": {"disable_startup_check": True},
        "authentication_backend": {"file": {"path": str(root / "users.yml")}},
        "session": {"secret": nonce(), "cookies": [{"domain": "example.test", "authelia_url": issuer}]},
        "access_control": {"default_policy": "one_factor"},
        "storage": {"encryption_key": nonce(), "local": {"path": str(root / "db.sqlite3")}},
        "notifier": {"filesystem": {"filename": str(root / "notifications")}},
        "identity_validation": {"reset_password": {"jwt_secret": nonce()}},
        "identity_providers": {"oidc": {"hmac_secret": nonce(), "jwks": [
            {"key_id": "test-key", "algorithm": "RS256", "use": "sig", "key": signing_key}], "clients": [
            {"client_id": "legacy-client", "client_name": "Legacy client", "public": True,
             "authorization_policy": "one_factor", "redirect_uris": ["https://legacy.example.test/oauth/callback"], "scopes": ["openid", "offline_access"],
             "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "token_endpoint_auth_method": "none"}]}}
    }


@contextlib.contextmanager
def server(args, local, port, config):
    (local / "config.yml").write_text(json.dumps(config))
    name = "authelia-ci-" + secrets.token_hex(6)
    if args.image:
        command = ["docker", "run", "--rm", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
                   *(["--network", args.network] if args.network else []),
                   "-v", f"{local}:/config", "-p", f"127.0.0.1:{port}:{port}", args.image, "--config", "/config/config.yml"]
    else:
        command = [args.binary, "--config", str(local / "config.yml")]
    with (local / "server.log").open("w") as log:
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            browser = Browser(port, local / "cert.pem")
            for _ in range(100):
                if proc.poll() is not None:
                    messages = (local / "server.log").read_text().splitlines()
                    raise RuntimeError("Server exited during startup: " + "\n".join(messages[-8:]))
                try:
                    browser.request("/api/health")
                    break
                except OSError:
                    time.sleep(0.3)
            else:
                raise RuntimeError("Timed out waiting for health endpoint")
            yield browser
        finally:
            if args.image:
                subprocess.run(["docker", "stop", "--time", "5", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=20)


def decode_jwt_part(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def smoke(args, local):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={HOST}",
        "-addext", f"subjectAltName=DNS:{HOST},IP:127.0.0.1", "-keyout", local / "tls.pem", "-out", local / "cert.pem",
        stderr=subprocess.DEVNULL)
    signing_key = run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                      capture_output=True, text=True).stdout
    password = nonce()
    digest = run("openssl", "passwd", "-6", "-stdin", input=password + "\n", capture_output=True, text=True).stdout.strip()
    users = {
        "alice": {"displayname": "Alice", "email": "alice@example.test", "password": digest, "groups": ["operators"]},
        "bob": {"displayname": "Bob", "email": "bob@example.test", "password": digest, "groups": ["users"]},
    }
    (local / "users.yml").write_text(json.dumps({"users": users}))
    root = Path("/config") if args.image else local
    config = settings(root, f"https://{HOST}:{port}", port, signing_key)
    forward_headers = {"X-Forwarded-Method": "GET", "X-Forwarded-Proto": "https",
                       "X-Forwarded-Host": "web.example.test", "X-Forwarded-Uri": "/"}
    previous_cookies = None
    if args.previous_binary or args.previous_image:
        config["session"]["redis"] = {"host": args.redis_host, "port": args.redis_port}
        previous = copy(args)
        previous.binary, previous.image = args.previous_binary, args.previous_image
        with server(previous, local, port, config) as browser:
            browser.request("/api/firstfactor", "POST", {"username": "alice", "password": password})
            browser.request("/api/authz/forward-auth", headers=forward_headers)
            tokens = browser.authorize("legacy-client", scope="openid offline_access")
            previous_subject = decode_jwt_part(tokens["id_token"].split(".")[1])["sub"]
            previous_refresh = tokens["refresh_token"]
            previous_cookies = dict(browser.cookies)
        with sqlite3.connect(local / "db.sqlite3") as db:
            assert db.execute("SELECT version_after FROM migrations ORDER BY id DESC LIMIT 1").fetchone() == (29,)

    for managed in (False, True):
        if managed:
            config["administration"] = {"enabled": True, "enable_oauth_resource_management": True, "admin_group": "operators",
                                        "elevated_session": {"require_second_factor": False, "require_reauthentication": "password"}}
        with server(args, local, port, config) as browser:
            if previous_cookies is not None and not managed:
                browser.cookies = previous_cookies
                browser.request("/api/authz/forward-auth", headers=forward_headers)
                refreshed = browser.request("/api/oidc/token", "POST", dict(client_id="legacy-client",
                                            grant_type="refresh_token", refresh_token=previous_refresh), form=True)
                assert refreshed["access_token"].count(".") != 2
                sub = decode_jwt_part(browser.authorize("legacy-client")["id_token"].split(".")[1])["sub"]
                assert sub == previous_subject
                with sqlite3.connect(local / "db.sqlite3") as db:
                    assert db.execute("SELECT version_after FROM migrations ORDER BY id DESC LIMIT 1").fetchone() == (30,)
                print("PASS v4.39.28 upgrade: existing browser session, subject and refresh grant", flush=True)
            assert "registration_endpoint" not in browser.request("/.well-known/oauth-authorization-server")
            assert b"<html" in browser.request("/")
            assert b"openapi:" in browser.request("/api/openapi.yml")
            assert browser.request("/jwks.json")["keys"]
            browser.request("/api/firstfactor", "POST", {"username": "alice", "password": password})
            browser.request("/api/authz/forward-auth", headers={
                "X-Forwarded-Method": "GET", "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "web.example.test", "X-Forwarded-Uri": "/"})
            tokens = browser.authorize("legacy-client")
            assert tokens["access_token"].count(".") != 2
            subject = decode_jwt_part(tokens["id_token"].split(".")[1])["sub"]
            if not managed:
                original_subject = subject
                print("PASS default configuration: login, forward-auth, static OIDC, opaque access token", flush=True)
                continue
            assert subject == original_subject
            browser.request("/api/admin/oauth/resources", expected=(403,))
            browser.request("/api/admin/session/elevation", "POST", {})
            codes = re.findall(r"(?<![A-Za-z0-9])[A-Z0-9]{8}(?![A-Za-z0-9])", (local / "notifications").read_text())
            browser.request("/api/admin/session/elevation", "PUT", {"otc": codes[-1]})
            policy = browser.request("/api/admin/oauth/resources")["data"]["settings"]
            policy.update(open=True, resources=[dict(uri=RESOURCE, name="Reports", enabled=True,
                          group="operators", level="one_factor", scopes=[dict(name="reports.read", description="Read reports")])])
            browser.request("/api/admin/oauth/resources", "PUT", policy)
            assert browser.request("/.well-known/oauth-authorization-server")["registration_endpoint"] == browser.issuer + "/api/oidc/register"
            anonymous = Browser(port, local / "cert.pem")
            def register(callback):
                client = anonymous.request("/api/oidc/register", "POST", dict(client_name="Reports client",
                                           redirect_uris=[callback], grant_types=["authorization_code", "refresh_token"],
                                           token_endpoint_auth_method="none"), expected=(201,))
                assert client["redirect_uris"] == [callback]
                return client["client_id"]

            remote_uri = "https://new-client.example.test/oauth/return"
            remote_id = register(remote_uri)
            local_id = register(CALLBACK)
            assert remote_id != local_id
            rejected = browser.authorize(remote_id, managed=True, callback_uri=CALLBACK, expected_error="invalid_request")
            assert rejected.startswith(browser.issuer + "/")
            native = browser.authorize(local_id, managed=True, callback_uri=CALLBACK.replace("12345", "23456"))
            assert native["access_token"]
            rejected = browser.authorize(remote_id, managed=True, callback_uri=remote_uri, exchange_uri=CALLBACK)
            assert rejected["error"] == "invalid_grant"
            outsider = Browser(port, local / "cert.pem")
            outsider.request("/api/firstfactor", "POST", {"username": "bob", "password": password})
            outsider.authorize(remote_id, managed=True, callback_uri=remote_uri, expected_error="access_denied")
            grant = browser.authorize(remote_id, managed=True, callback_uri=remote_uri)
            print("PASS anonymous HTTPS and loopback registration, per-client callbacks, code exchange and group admission", flush=True)
            token = grant["access_token"]
            header, claims, signature = token.split(".")
            assert decode_jwt_part(header)["typ"].lower() == "at+jwt"
            payload = decode_jwt_part(claims)
            assert payload["iss"] == browser.issuer and payload["aud"] in (RESOURCE, [RESOURCE])
            assert payload["sub"] == original_subject and set(payload["scope"].split()) == {"reports.read", "offline_access"}
            assert payload["exp"] - payload["iat"] == 300
            public_key = local / "signing-public.pem"
            run("openssl", "pkey", "-pubout", "-out", public_key, input=signing_key, text=True, capture_output=True)
            sig = local / "signature"
            sig.write_bytes(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            run("openssl", "dgst", "-sha256", "-verify", public_key, "-signature", sig, input=f"{header}.{claims}".encode())
            refresh = dict(client_id=remote_id, grant_type="refresh_token", refresh_token=grant["refresh_token"])
            renewed = browser.request("/api/oidc/token", "POST", refresh, form=True)
            renewed_claims = decode_jwt_part(renewed["access_token"].split(".")[1])
            assert renewed_claims["aud"] == payload["aud"] and renewed_claims["sub"] == payload["sub"]
            policy = browser.request("/api/admin/oauth/resources")["data"]["settings"]
            policy["resources"][0]["group"] = "new-operators"
            browser.request("/api/admin/oauth/resources", "PUT", policy)
            refresh["refresh_token"] = renewed["refresh_token"]
            browser.request("/api/oidc/token", "POST", refresh, form=True, expected=(400,))
            print("PASS resource refresh and denial after administrator changes admission group", flush=True)
            print("PASS opt-in configuration: same subject after restart, static client, registration and signed resource token")

    # Reuse the same settings and database to exercise a change of administrator authentication policy.
    config["administration"]["oauth_resource_password_only"] = True
    with server(args, local, port, config) as browser:
        target = browser.issuer + "/settings/oauth-resources"
        response = browser.request("/api/firstfactor", "POST", {"username": "alice", "password": password, "targetURL": target})
        assert response["data"]["redirect"] == target
        state = browser.request("/api/admin/session/elevation")["data"]
        assert state["password_only"] and not state["require_reauthentication"] and not state["second_factor"]
        policy = browser.request("/api/admin/oauth/resources")["data"]["settings"]
        browser.request("/api/admin/oauth/resources", "PUT", policy)
        del browser.cookies["__Host-authelia_oauth_password"]
        state = browser.request("/api/admin/session/elevation")["data"]
        assert state["require_reauthentication"] and state["reauthentication_methods"] == ["password"]
        browser.request("/api/admin/oauth/resources", expected=(403,))
        browser.request("/api/firstfactor/reauthenticate", "POST", {"password": password})
        browser.request("/api/admin/oauth/resources")
        member = Browser(port, local / "cert.pem")
        member.request("/api/firstfactor", "POST", {"username": "bob", "password": password})
        member.request("/api/admin/oauth/resources", expected=(403,))
        print("PASS original settings destination and password-only admin access for fresh and existing sessions", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image")
    mode.add_argument("--binary")
    previous = parser.add_mutually_exclusive_group()
    previous.add_argument("--previous-binary")
    previous.add_argument("--previous-image")
    parser.add_argument("--network")
    parser.add_argument("--redis-host", default="127.0.0.1")
    parser.add_argument("--redis-port", type=int, default=6379)
    with tempfile.TemporaryDirectory() as temp:
        smoke(parser.parse_args(), Path(temp))
