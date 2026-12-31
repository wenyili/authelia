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
import ssl
import subprocess
import tempfile
import time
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

    def authorize(self, client, managed=False):
        verifier = nonce()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = dict(client_id=client, response_type="code", redirect_uri=CALLBACK, state=nonce(),
                      code_challenge=challenge, code_challenge_method="S256", scope="openid")
        if managed:
            params.update(resource=RESOURCE, scope="reports.read")
        start = self.request("/api/oidc/authorization?" + urlencode(params), expected=(302, 303))
        flow = parse_qs(urlsplit(start).query)["flow_id"][0]
        consent = self.request("/api/oidc/consent?flow_id=" + flow)["data"]
        assert consent["client_id"] == client
        if managed:
            assert consent["resource_name"] == "Reports"
        answer = self.request("/api/oidc/consent", "POST", dict(flow_id=flow, client_id=client,
                              consent=True, pre_configure=False, claims=[]))
        callback = self.request(answer["data"]["redirect_uri"], expected=(302, 303))
        assert callback.split("?")[0] == CALLBACK
        query = parse_qs(urlsplit(callback).query)
        assert query["state"] == [params["state"]]
        return self.request("/api/oidc/token", "POST", dict(grant_type="authorization_code",
                            client_id=client, code=query["code"][0], redirect_uri=CALLBACK,
                            code_verifier=verifier), form=True)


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
             "authorization_policy": "one_factor", "redirect_uris": [CALLBACK], "scopes": ["openid"],
             "grant_types": ["authorization_code"], "response_types": ["code"], "token_endpoint_auth_method": "none",
             "application_type": "native"}]}}
    }


@contextlib.contextmanager
def server(args, local, port, config):
    (local / "config.yml").write_text(json.dumps(config))
    name = "authelia-ci-" + secrets.token_hex(6)
    if args.image:
        command = ["docker", "run", "--rm", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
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
    (local / "users.yml").write_text(json.dumps({"users": {"alice": {"displayname": "Alice", "email": "alice@example.test",
                                                  "password": digest, "groups": ["operators"]}}}))
    root = Path("/config") if args.image else local
    config = settings(root, f"https://{HOST}:{port}", port, signing_key)
    for managed in (False, True):
        if managed:
            config["administration"] = {"enabled": True, "enable_oauth_resource_management": True, "admin_group": "operators",
                                        "elevated_session": {"require_second_factor": False, "require_reauthentication": "password"}}
        with server(args, local, port, config) as browser:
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
            policy.update(open=True, loopback=True, resources=[dict(uri=RESOURCE, name="Reports", enabled=True,
                          group="operators", level="one_factor", scopes=[dict(name="reports.read", description="Read reports")])])
            browser.request("/api/admin/oauth/resources", "PUT", policy)
            assert browser.request("/.well-known/oauth-authorization-server")["registration_endpoint"] == browser.issuer + "/api/oidc/register"
            client = browser.request("/api/oidc/register", "POST", dict(client_name="Reports client",
                                     redirect_uris=[CALLBACK], token_endpoint_auth_method="none"), expected=(201,))
            token = browser.authorize(client["client_id"], managed=True)["access_token"]
            header, claims, signature = token.split(".")
            assert decode_jwt_part(header)["typ"].lower() == "at+jwt"
            payload = decode_jwt_part(claims)
            assert payload["iss"] == browser.issuer and payload["aud"] in (RESOURCE, [RESOURCE])
            assert payload["sub"] == original_subject and payload["scope"].split() == ["reports.read"]
            public_key = local / "signing-public.pem"
            run("openssl", "pkey", "-pubout", "-out", public_key, input=signing_key, text=True, capture_output=True)
            sig = local / "signature"
            sig.write_bytes(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            run("openssl", "dgst", "-sha256", "-verify", public_key, "-signature", sig, input=f"{header}.{claims}".encode())
            print("PASS opt-in configuration: same subject after restart, static client, registration and signed resource token")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image")
    mode.add_argument("--binary")
    with tempfile.TemporaryDirectory() as temp:
        smoke(parser.parse_args(), Path(temp))
