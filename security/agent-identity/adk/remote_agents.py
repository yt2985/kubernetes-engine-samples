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

"""ADK remote agents that call peer agents with agent identity ID tokens.

RemoteA2aAgent sends A2A requests with the httpx client that you give it. The
clients in this file add an agent identity ID token to every request,
including the request for the peer's agent card:

- create_mtls_remote_agent sends a bound ID token over mTLS. Use it to call
  agents in the same trust domain.
- create_https_remote_agent sends an unbound ID token over HTTPS. Use it to
  call agents or services that don't accept mTLS connections.
"""

import asyncio
import base64
from collections.abc import AsyncGenerator
import hashlib
import os
import re
import ssl

from a2a.client import ClientConfig
from a2a.client import ClientFactory
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from google.adk.a2a.agent import RemoteA2aAgent
from google.auth import jwt
import google.auth.transport.requests
from google.oauth2 import id_token
import httpx

CREDENTIALS_DIR = "/var/run/secrets/workload-spiffe-credentials"
CREDENTIAL_BUNDLE_PATH = (
    f"{CREDENTIALS_DIR}/x509.credential-bundle.private-key.pem"
)
TRUST_DOMAIN = os.environ.get("TRUST_DOMAIN", "TRUST_DOMAIN")
TRUST_BUNDLE_PATH = f"{CREDENTIALS_DIR}/{TRUST_DOMAIN}.spiffe-trust-bundle.pem"

# Agents can take minutes to answer.
_TIMEOUT = httpx.Timeout(300.0, connect=10.0)


# [START gke_security_agent_identity_adk_a2a_mtls]
def _certificate_thumbprint() -> str:
    """Returns the cnf.x5t#S256 value of the Pod's current certificate."""
    with open(CREDENTIAL_BUNDLE_PATH, "rb") as f:
        leaf_pem = re.search(
            rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
            f.read(),
            re.DOTALL,
        ).group()
    leaf_der = ssl.PEM_cert_to_DER_cert(leaf_pem.decode())
    digest = hashlib.sha256(leaf_der).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _spiffe_mtls_context(server_spiffe_id: str) -> ssl.SSLContext:
    """Returns an mTLS context for calls to an agent in the same trust domain.

    The context presents the Pod's certificate, trusts only the trust domain's
    CAs, and accepts only a server certificate with the expected SPIFFE ID.
    """

    def check_server_spiffe_id(tls: ssl.SSLObject | ssl.SSLSocket) -> None:
        # An X.509 SVID has exactly one URI SAN, which is the SPIFFE ID.
        peer_cert = tls.getpeercert() or {}
        uri_sans = [
            value
            for key, value in peer_cert.get("subjectAltName", ())
            if key == "URI"
        ]
        if uri_sans != [server_spiffe_id]:
            raise ssl.SSLCertVerificationError(
                "Server SPIFFE ID doesn't match the expected SPIFFE ID."
            )

    # Check the server's SPIFFE ID right after the TLS handshake, before the
    # client sends the request and its token. Asyncio clients, such as
    # httpx.AsyncClient, use SSLObject. Blocking clients use SSLSocket.
    class SpiffeIdCheckingSSLObject(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()
            check_server_spiffe_id(self)

    class SpiffeIdCheckingSSLSocket(ssl.SSLSocket):
        def do_handshake(self, block: bool = False) -> None:
            super().do_handshake(block)
            check_server_spiffe_id(self)

    # Fail closed if the trust bundle is missing.
    context = ssl.create_default_context(cafile=TRUST_BUNDLE_PATH)
    # SPIFFE certificates identify workloads with URI SANs, not DNS names.
    context.check_hostname = False
    context.load_cert_chain(CREDENTIAL_BUNDLE_PATH)
    context.sslobject_class = SpiffeIdCheckingSSLObject
    context.sslsocket_class = SpiffeIdCheckingSSLSocket
    return context


class BoundIdTokenMtlsTransport(httpx.AsyncBaseTransport):
    """An httpx transport that sends requests over mTLS with a bound ID token.

    Each ID token is bound to the certificate that the connection presents.
    When kubelet rotates the Pod's certificate, the transport opens new
    connections with the new certificate.
    """

    def __init__(self, audience: str, server_spiffe_id: str) -> None:
        self._audience = audience
        self._server_spiffe_id = server_spiffe_id
        self._thumbprint = None
        self._transport = None
        self._retired_transports = []

    async def handle_async_request(
        self, request: httpx.Request
    ) -> httpx.Response:
        # Never send the token in cleartext.
        if request.url.scheme != "https":
            raise httpx.UnsupportedProtocol("Use an https:// URL.")
        thumbprint = _certificate_thumbprint()
        if thumbprint != self._thumbprint:
            if self._transport is not None:
                self._retired_transports.append(self._transport)
            self._transport = httpx.AsyncHTTPTransport(
                verify=_spiffe_mtls_context(self._server_spiffe_id)
            )
            self._thumbprint = thumbprint
        # Application Default Credentials binds the ID token to the Pod's
        # certificate.
        token = await asyncio.to_thread(
            id_token.fetch_id_token,
            google.auth.transport.requests.Request(),
            self._audience,
            bind_id_token=True,
        )
        # The token's cnf.x5t#S256 claim must match the certificate that the
        # connection presents, or the receiving agent rejects the token.
        claims = jwt.decode(token, verify=False)
        if (claims.get("cnf") or {}).get("x5t#S256") != thumbprint:
            raise RuntimeError(
                "The ID token isn't bound to the client certificate. Check that"
                " bound tokens are turned on, and then retry the request."
            )
        request.headers["Authorization"] = f"Bearer {token}"
        return await self._transport.handle_async_request(request)

    async def aclose(self) -> None:
        for transport in [*self._retired_transports, self._transport]:
            if transport is not None:
                await transport.aclose()


def create_mtls_remote_agent(
    name: str, agent_url: str, audience: str, server_spiffe_id: str
) -> RemoteA2aAgent:
    """Creates a remote agent that calls a peer agent over mTLS.

    Args:
        name: The name of the remote agent in your ADK app.
        agent_url: The base URL of the peer agent, such as
            https://AGENT_HOST:8443.
        audience: The audience of the ID token that the peer agent expects.
        server_spiffe_id: The SPIFFE ID of the peer agent.
    """
    http_client = httpx.AsyncClient(
        transport=BoundIdTokenMtlsTransport(audience, server_spiffe_id),
        timeout=_TIMEOUT,
    )
    return RemoteA2aAgent(
        name=name,
        agent_card=agent_url + AGENT_CARD_WELL_KNOWN_PATH,
        a2a_client_factory=ClientFactory(
            ClientConfig(httpx_client=http_client)
        ),
    )


# [END gke_security_agent_identity_adk_a2a_mtls]


# [START gke_security_agent_identity_adk_a2a_https]
class UnboundIdTokenAuth(httpx.Auth):
    """An httpx authentication flow that adds an unbound ID token."""

    def __init__(self, audience: str) -> None:
        self._audience = audience

    async def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]:
        # Never send the token in cleartext.
        if request.url.scheme != "https":
            raise httpx.UnsupportedProtocol("Use an https:// URL.")
        # Always get an unbound ID token, even though the Pod has a credential
        # bundle. The bind_id_token option is available in version 2.61.0 and
        # later of the google-auth library.
        token = await asyncio.to_thread(
            id_token.fetch_id_token,
            google.auth.transport.requests.Request(),
            self._audience,
            bind_id_token=False,
        )
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


def create_https_remote_agent(
    name: str, agent_url: str, audience: str
) -> RemoteA2aAgent:
    """Creates a remote agent that calls a peer agent over HTTPS.

    The client verifies the peer's server certificate and host name against
    httpx's default CA bundle, like any other HTTPS client.

    Args:
        name: The name of the remote agent in your ADK app.
        agent_url: The base URL of the peer agent, such as https://AGENT_HOST.
        audience: The audience of the ID token that the peer agent expects.
    """
    http_client = httpx.AsyncClient(
        auth=UnboundIdTokenAuth(audience), timeout=_TIMEOUT
    )
    return RemoteA2aAgent(
        name=name,
        agent_card=agent_url + AGENT_CARD_WELL_KNOWN_PATH,
        a2a_client_factory=ClientFactory(
            ClientConfig(httpx_client=http_client)
        ),
    )


# [END gke_security_agent_identity_adk_a2a_https]
