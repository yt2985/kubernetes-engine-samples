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

"""Calls another agent over mTLS by using a bound agent identity ID token.

The receiving agent must be in the same agent identity trust domain. The sample
verifies the receiving agent's SPIFFE ID during the TLS handshake.

Usage (TRUST_DOMAIN is the trust domain of your agent identity pool):
  TRUST_DOMAIN=TRUST_DOMAIN python call_agent_bound_id_token.py \
      TARGET_MTLS_URL TARGET_AUDIENCE EXPECTED_PEER_SPIFFE_ID
"""

import sys

from get_bound_id_token import get_bound_id_token

# [START gke_security_agent_identity_call_agent_bound]
import json
import os
import ssl
import urllib3

BUNDLE_PATH = "/var/run/secrets/workload-spiffe-credentials/x509.credential-bundle.private-key.pem"
TRUST_BUNDLE_PATH = "/var/run/secrets/workload-spiffe-credentials/TRUST_DOMAIN.spiffe-trust-bundle.pem"

def create_spiffe_pool_manager(
    # The expected SPIFFE ID of the receiving agent.
    expected_peer_spiffe_id: str,
) -> urllib3.PoolManager:
    class SpiffeHTTPSConnection(urllib3.connection.HTTPSConnection):
        # SpiffeHTTPSConnection.connect() verifies the peer's SPIFFE ID
        # during the TLS handshake before sending any request data.
        def connect(self) -> None:
            super().connect()
            peer_cert = self.sock.getpeercert() or {}
            # An X.509 SVID contains exactly one URI SAN, which is the
            # SPIFFE ID.
            uri_sans = [
                value
                for key, value in peer_cert.get("subjectAltName", ())
                if key == "URI"
            ]
            if uri_sans != [expected_peer_spiffe_id]:
                self.close()
                raise ssl.SSLCertVerificationError(
                    "Peer certificate SPIFFE ID does not match expected ID."
                )

    class SpiffeHTTPSConnectionPool(urllib3.HTTPSConnectionPool):
        ConnectionCls = SpiffeHTTPSConnection

    # Fail closed if the trust bundle is missing.
    if not os.path.isfile(TRUST_BUNDLE_PATH):
        raise FileNotFoundError(f"Trust bundle not found: {TRUST_BUNDLE_PATH!r}")
    # Configure the mTLS context by using the certificate chain and trust
    # bundle from the Pod. If the cafile argument has an empty value, then
    # Python trusts the system's public CAs.
    ctx = ssl.create_default_context(cafile=TRUST_BUNDLE_PATH)
    ctx.load_cert_chain(BUNDLE_PATH)
    # Disable DNS hostname matching, because SPIFFE certificates use URI
    # SANs. Set check_hostname on the context, because urllib3 1.26 doesn't
    # apply assert_hostname=False to the context.
    ctx.check_hostname = False
    # Disable retries and redirects, so that a redirect can't send the
    # request to another URL.
    http = urllib3.PoolManager(
        ssl_context=ctx, assert_hostname=False, retries=False
    )
    # Allow only HTTPS, so that an http:// URL fails instead of sending the
    # token in cleartext.
    http.pool_classes_by_scheme = {"https": SpiffeHTTPSConnectionPool}
    return http

def call_peer_agent_bound_mtls(
    target_mtls_url: str,
    target_audience: str,
    expected_peer_spiffe_id: str,
) -> None:
    # Create a pool manager for each call, so that the connection uses the
    # Pod's current certificate after a rotation. The with statement closes
    # the connection when the call finishes.
    with create_spiffe_pool_manager(expected_peer_spiffe_id) as http:
        # Call a peer agent's mTLS endpoint by using the bound ID token and
        # Pod certificate chain.
        bound_id_token = get_bound_id_token(target_audience)
        response = http.request(
            "POST",
            target_mtls_url,
            headers={
                "Authorization": f"Bearer {bound_id_token}",
                "Content-Type": "application/json",
            },
            body=json.dumps({"task": "analyze_data"}),
            timeout=10,
            redirect=False,
        )
        if not 200 <= response.status < 300:
            raise RuntimeError(
                f"Request failed with HTTP {response.status}: "
                f"{response.data.decode()}"
            )
        print(json.loads(response.data))
# [END gke_security_agent_identity_call_agent_bound]


if __name__ == "__main__":
    TRUST_BUNDLE_PATH = TRUST_BUNDLE_PATH.replace(
        "TRUST_DOMAIN", os.environ["TRUST_DOMAIN"]
    )
    call_peer_agent_bound_mtls(sys.argv[1], sys.argv[2], sys.argv[3])
