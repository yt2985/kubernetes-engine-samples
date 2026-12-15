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

"""Calls another agent or service over HTTPS by using an unbound ID token.

Usage: python call_agent_unbound_id_token.py TARGET_URL TARGET_AUDIENCE
"""

import sys

from get_unbound_id_token import get_unbound_id_token

# [START gke_security_agent_identity_call_agent_unbound]
import urllib.parse

import requests

def call_peer_agent_unbound(target_url: str, target_audience: str) -> None:
    # Allow only HTTPS, so that the ID token isn't sent in cleartext.
    if urllib.parse.urlsplit(target_url).scheme != "https":
        raise ValueError(f"Use an https:// URL instead of {target_url!r}.")
    unbound_id_token = get_unbound_id_token(target_audience)
    # Send the request by using a standard TLS connection. Don't follow
    # redirects, so that a redirect can't send the request to another URL.
    response = requests.post(
        target_url,
        headers={"Authorization": f"Bearer {unbound_id_token}"},
        json={"task": "analyze_data"},
        timeout=10,
        allow_redirects=False,
    )
    if not 200 <= response.status_code < 300:
        raise RuntimeError(
            f"Request failed with HTTP {response.status_code}: "
            f"{response.text}"
        )
    print(response.json())
# [END gke_security_agent_identity_call_agent_unbound]


if __name__ == "__main__":
    call_peer_agent_unbound(sys.argv[1], sys.argv[2])
