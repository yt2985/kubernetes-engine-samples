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

"""A receiving agent that validates the agent identity ID tokens of callers.

The agent serves HTTPS with mTLS on port 8443 and validates the bound ID token
in each request by doing the steps in "Validate the request in the receiving
agent" in "Authenticate by using an agent identity in GKE":

*   PyJWT does steps 2, 3, 4, and 6: the issuer, the JWKS, the signature, and
    the expiration and audience.
*   This code does steps 1, 5, 7, and 8: it extracts the token, checks that
    the token is bound to the caller's mTLS certificate, checks the cluster of
    the caller, and authorizes the caller's SPIFFE ID.

Optionally, the agent also accepts unbound ID tokens on a plain HTTP port
(UNBOUND_PORT). Use that port only behind a proxy that terminates TLS, such as
a GKE Gateway, so that tokens aren't sent in cleartext.

Requirements: Python 3.10 or later, and PyJWT with the crypto extra
(pip install "pyjwt[crypto]").
"""

# [START gke_security_agent_identity_receiving_agent]
import base64
import hashlib
import hmac
import http.server
import json
import os
import ssl
import threading

import jwt

CREDENTIALS_DIR = "/var/run/secrets/workload-spiffe-credentials"
BUNDLE_PATH = f"{CREDENTIALS_DIR}/x509.credential-bundle.private-key.pem"
TRUST_BUNDLE_PATH = (
    f"{CREDENTIALS_DIR}/{os.environ['TRUST_DOMAIN']}.spiffe-trust-bundle.pem"
)

# The issuer of the calling agents' ID tokens. For a project in an
# organization, the format is https://sts.googleapis.com/v1/organizations/
# ORGANIZATION_ID/locations/global/workloadIdentityPools/TRUST_DOMAIN.
ISSUER = os.environ["ISSUER"]
# The audience that the calling agents request for this agent.
AUDIENCE = os.environ["AUDIENCE"]
# The SPIFFE IDs of the agents that can call this agent, separated by commas.
ALLOWED_CALLERS = frozenset(os.environ["ALLOWED_CALLERS"].split(","))
# Optional: the cluster of the calling agents, in the format
# projects/PROJECT_ID/locations/CONTROL_PLANE_LOCATION/clusters/CLUSTER_NAME.
EXPECTED_CLUSTER_NAME = os.environ.get("EXPECTED_CLUSTER_NAME")
# Optional: a plain HTTP port for unbound ID tokens, behind a TLS proxy.
UNBOUND_PORT = os.environ.get("UNBOUND_PORT")

# Step 3: PyJWKClient gets the JWKS from the issuer and caches it. When a
# token has a kid that isn't in the cache, PyJWKClient fetches the JWKS again.
jwks_client = jwt.PyJWKClient(f"{ISSUER}/openid/jwks")


class AuthError(Exception):
    """The request isn't authenticated (HTTP 401) or authorized (HTTP 403)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def validate_request(authorization: str | None, peer_der: bytes | None) -> dict:
    """Validates the ID token in a request and returns the token's claims.

    Args:
        authorization: The value of the Authorization header of the request.
        peer_der: The DER-encoded leaf certificate that the calling agent used
            for the mTLS connection, or None if the request didn't use mTLS.

    Raises:
        AuthError: The ID token isn't valid, or the caller isn't allowed.
    """
    # Step 1: extract the ID token from the Authorization: Bearer header.
    if not authorization or not authorization.startswith("Bearer "):
        raise AuthError(401, "The request doesn't have a bearer token.")
    token = authorization.removeprefix("Bearer ")

    # Steps 2, 3, 4, and 6: PyJWT finds the JWK that matches the kid header,
    # checks the signature with the algorithm of that JWK (not a hard-coded
    # algorithm), and checks the iss, exp, and aud claims.
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=[signing_key.algorithm_name],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["iss", "sub", "aud", "exp"]},
        )
    except jwt.PyJWTError as e:
        raise AuthError(401, f"The ID token isn't valid: {e}") from e

    # Step 5: a bound ID token must arrive over mTLS with the certificate that
    # it's bound to. An unbound ID token is accepted only without mTLS.
    cnf = (claims.get("cnf") or {}).get("x5t#S256")
    if peer_der is not None:
        if not cnf:
            raise AuthError(401, "The ID token isn't bound to a certificate.")
        thumbprint = (
            base64.urlsafe_b64encode(hashlib.sha256(peer_der).digest())
            .rstrip(b"=")
            .decode()
        )
        if not hmac.compare_digest(cnf, thumbprint):
            raise AuthError(401, "The ID token is bound to another certificate.")
    elif cnf:
        raise AuthError(401, "A bound ID token must be sent over mTLS.")

    # Step 7 (optional): check the cluster of the caller. Only full format ID
    # tokens have the container claim, and its cluster_name uses the project ID.
    container = claims.get("container")
    if EXPECTED_CLUSTER_NAME and container is not None:
        if container.get("cluster_name") != EXPECTED_CLUSTER_NAME:
            raise AuthError(403, "The calling agent is in another cluster.")

    # Step 8: authorize the calling agent based on its SPIFFE ID.
    if claims["sub"] not in ALLOWED_CALLERS:
        raise AuthError(403, "The calling agent isn't authorized.")
    return claims


class ServerContext:
    """Re-creates the mTLS server context after GKE rotates the certificate."""

    def __init__(self):
        self._lock = threading.Lock()
        self._mtimes = None
        self._context = None

    def get(self) -> ssl.SSLContext:
        mtimes = (
            os.stat(BUNDLE_PATH).st_mtime_ns,
            os.stat(TRUST_BUNDLE_PATH).st_mtime_ns,
        )
        with self._lock:
            if mtimes != self._mtimes:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(BUNDLE_PATH)
                # Require a client certificate that chains to the trust bundle.
                context.load_verify_locations(cafile=TRUST_BUNDLE_PATH)
                context.verify_mode = ssl.CERT_REQUIRED
                self._context, self._mtimes = context, mtimes
            return self._context


class Handler(http.server.BaseHTTPRequestHandler):

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        peer_der = None
        if isinstance(self.connection, ssl.SSLSocket):
            peer_der = self.connection.getpeercert(binary_form=True)
        try:
            claims = validate_request(self.headers.get("Authorization"), peer_der)
        except AuthError as e:
            self._reply(e.status, {"error": str(e)})
            return
        # The caller is authorized. Handle the request.
        task = json.loads(body or b"{}").get("task")
        self._reply(200, {"caller": claims["sub"], "task": task})

    def _reply(self, status: int, response: dict) -> None:
        data = json.dumps(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class MTLSServer(http.server.ThreadingHTTPServer):
    """An HTTPS server that requires a client certificate."""

    daemon_threads = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.server_context = ServerContext()

    def finish_request(self, request, client_address):
        # This method runs in a new thread for each connection, so a slow TLS
        # handshake doesn't block other connections.
        request.settimeout(10)
        context = self.server_context.get()
        try:
            tls = context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # For example, the client didn't send a valid certificate.
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            tls.close()


if __name__ == "__main__":
    if UNBOUND_PORT:
        unbound_server = http.server.ThreadingHTTPServer(
            ("", int(UNBOUND_PORT)), Handler
        )
        threading.Thread(target=unbound_server.serve_forever, daemon=True).start()
    port = int(os.environ.get("PORT", "8443"))
    MTLSServer(("", port), Handler).serve_forever()
# [END gke_security_agent_identity_receiving_agent]
