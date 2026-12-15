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

"""Calls the Cloud Storage JSON API directly by using the google-auth library.

Use this approach for Google Cloud APIs that don't have a Cloud Client Library
for your language. A bound access token works only on the API's mTLS endpoint,
so the sample sends the request to the mTLS endpoint when the session has an
mTLS channel, and to the regular endpoint otherwise.

Usage: python call_api_with_authorized_session.py BUCKET_NAME OBJECT_NAME
"""

import sys

# [START gke_security_agent_identity_authorized_session]
from urllib.parse import quote

import google.auth
from google.auth.transport.requests import AuthorizedSession


def read_object(bucket_name: str, object_name: str) -> bytes:
    # Get the agent identity credentials from the GKE metadata server.
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    session = AuthorizedSession(credentials)
    # If the Pod has the agent identity credential bundle, then configure an
    # mTLS channel that uses the Pod's X.509 certificate.
    session.configure_mtls_channel()
    # Bound access tokens work only on the mTLS endpoint.
    host = "storage.mtls.googleapis.com" if session.is_mtls else "storage.googleapis.com"
    url = (
        f"https://{host}/storage/v1/b/{bucket_name}"
        f"/o/{quote(object_name, safe='')}?alt=media"
    )
    response = session.get(url, timeout=30)
    response.raise_for_status()
    return response.content
# [END gke_security_agent_identity_authorized_session]


if __name__ == "__main__":
    print(read_object(sys.argv[1], sys.argv[2]).decode())
