# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests the receiving-agent sample with a local issuer and JWKS."""

import base64
import hashlib
import http.client
import http.server
import importlib
import json
import ssl
import threading
import time

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from conftest import CALLER_ID
from conftest import OTHER_ID
from conftest import RECEIVER_ID
from conftest import TRUST_DOMAIN

AUDIENCE = "https://receiver.example.com"
CLUSTER = "projects/test-project/locations/us-central1/clusters/test-cluster"


def _thumbprint(der):
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()


class Issuer:
    """Serves a JWKS with an RSA key and an EC key, and signs ID tokens."""

    def __init__(self):
        self.keys = {
            "rsa-key": ("RS256", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            "ec-key": ("ES256", ec.generate_private_key(ec.SECP256R1())),
        }
        jwks = {"keys": []}
        for kid, (alg, key) in self.keys.items():
            algorithm = jwt.get_algorithm_by_name(alg)
            jwk = algorithm.to_jwk(key.public_key(), as_dict=True)
            jwk.update({"kid": kid, "alg": alg, "use": "sig"})
            jwks["keys"].append(jwk)
        body = json.dumps(jwks).encode()

        class Handler(http.server.BaseHTTPRequestHandler):

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def token(self, kid="rsa-key", alg=None, **overrides):
        key_alg, key = self.keys[kid]
        claims = {
            "iss": self.url,
            "aud": [AUDIENCE],
            "sub": CALLER_ID,
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
            "container": {"cluster_name": CLUSTER},
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key, algorithm=alg or key_alg, headers={"kid": kid})


@pytest.fixture
def receiver(monkeypatch, pki):
    issuer = Issuer()
    monkeypatch.setenv("TRUST_DOMAIN", TRUST_DOMAIN)
    monkeypatch.setenv("ISSUER", issuer.url)
    monkeypatch.setenv("AUDIENCE", AUDIENCE)
    monkeypatch.setenv("ALLOWED_CALLERS", CALLER_ID)
    monkeypatch.setenv("EXPECTED_CLUSTER_NAME", CLUSTER)
    import receiving_agent
    module = importlib.reload(receiving_agent)
    caller_bundle, caller_der = pki.bundle("caller", CALLER_ID)
    receiver_bundle, _ = pki.bundle("receiver", RECEIVER_ID)
    monkeypatch.setattr(module, "BUNDLE_PATH", receiver_bundle)
    monkeypatch.setattr(module, "TRUST_BUNDLE_PATH", pki.ca_path)
    module.test_issuer = issuer
    module.test_caller_bundle = caller_bundle
    module.test_caller_der = caller_der
    module.test_ca = pki.ca_path
    yield module
    issuer.httpd.shutdown()


def _status(receiver, token, peer_der):
    try:
        receiver.validate_request(f"Bearer {token}", peer_der)
        return 200
    except receiver.AuthError as e:
        return e.status


def test_bound_token_over_mtls_is_accepted(receiver):
    der = receiver.test_caller_der
    token = receiver.test_issuer.token(cnf={"x5t#S256": _thumbprint(der)})
    claims = receiver.validate_request(f"Bearer {token}", der)
    assert claims["sub"] == CALLER_ID


def test_any_key_type_in_the_jwks_works_without_code_changes(receiver):
    der = receiver.test_caller_der
    token = receiver.test_issuer.token(kid="ec-key", cnf={"x5t#S256": _thumbprint(der)})
    assert _status(receiver, token, der) == 200


def test_token_alg_that_doesnt_match_the_jwk_is_rejected(receiver):
    der = receiver.test_caller_der
    token = receiver.test_issuer.token(alg="RS384", cnf={"x5t#S256": _thumbprint(der)})
    assert _status(receiver, token, der) == 401


@pytest.mark.parametrize(
    "overrides, expected",
    [
        ({"aud": ["https://other.example.com"]}, 401),
        ({"exp": int(time.time()) - 60}, 401),
        ({"iss": "https://sts.googleapis.com/v1/other"}, 401),
        ({"sub": OTHER_ID}, 403),
        ({"container": {"cluster_name": "projects/p/locations/l/clusters/other"}}, 403),
    ],
)
def test_invalid_claims_are_rejected(receiver, overrides, expected):
    der = receiver.test_caller_der
    token = receiver.test_issuer.token(cnf={"x5t#S256": _thumbprint(der)}, **overrides)
    assert _status(receiver, token, der) == expected


def test_missing_bearer_token_is_rejected(receiver):
    with pytest.raises(receiver.AuthError):
        receiver.validate_request(None, receiver.test_caller_der)


def test_token_bound_to_another_certificate_is_rejected(receiver):
    token = receiver.test_issuer.token(cnf={"x5t#S256": _thumbprint(b"another cert")})
    assert _status(receiver, token, receiver.test_caller_der) == 401


def test_unbound_token_over_mtls_is_rejected(receiver):
    token = receiver.test_issuer.token()
    assert _status(receiver, token, receiver.test_caller_der) == 401


def test_bound_token_without_mtls_is_rejected(receiver):
    der = receiver.test_caller_der
    token = receiver.test_issuer.token(cnf={"x5t#S256": _thumbprint(der)})
    assert _status(receiver, token, None) == 401


def test_unbound_token_without_mtls_is_accepted(receiver):
    assert _status(receiver, receiver.test_issuer.token(), None) == 200


def _post(connection, token):
    connection.request(
        "POST", "/", body=b'{"task": "t"}', headers={"Authorization": f"Bearer {token}"}
    )
    response = connection.getresponse()
    return response.status, json.loads(response.read())


def test_mtls_server_accepts_a_bound_token(receiver):
    server = receiver.MTLSServer(("127.0.0.1", 0), receiver.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        context = ssl.create_default_context(cafile=receiver.test_ca)
        context.check_hostname = False
        context.load_cert_chain(receiver.test_caller_bundle)
        token = receiver.test_issuer.token(
            cnf={"x5t#S256": _thumbprint(receiver.test_caller_der)}
        )
        connection = http.client.HTTPSConnection(
            "127.0.0.1", server.server_address[1], context=context, timeout=10
        )
        assert _post(connection, token) == (200, {"caller": CALLER_ID, "task": "t"})
    finally:
        server.shutdown()


def test_unbound_port_accepts_only_unbound_tokens(receiver):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), receiver.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        unbound_token = receiver.test_issuer.token()
        bound_token = receiver.test_issuer.token(
            cnf={"x5t#S256": _thumbprint(receiver.test_caller_der)}
        )
        status, _ = _post(http.client.HTTPConnection("127.0.0.1", port), unbound_token)
        assert status == 200
        status, _ = _post(http.client.HTTPConnection("127.0.0.1", port), bound_token)
        assert status == 401
    finally:
        server.shutdown()
