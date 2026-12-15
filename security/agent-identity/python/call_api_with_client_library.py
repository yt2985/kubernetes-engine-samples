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

"""Reads a Cloud Storage object by using the Cloud Client Library for Python.

If the Pod has the agent identity credential bundle, the library gets bound
access tokens and sends requests to the Cloud Storage mTLS endpoint. To use
unbound access tokens instead, set the GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN
environment variable to "false".

Usage: python call_api_with_client_library.py BUCKET_NAME OBJECT_NAME
"""

import sys

# [START gke_security_agent_identity_client_library]
from google.cloud import storage


def read_object(bucket_name: str, object_name: str) -> bytes:
    # The client uses Application Default Credentials, which get the agent
    # identity credentials from the GKE metadata server.
    client = storage.Client()
    blob = client.bucket(bucket_name).blob(object_name)
    return blob.download_as_bytes()
# [END gke_security_agent_identity_client_library]


if __name__ == "__main__":
    print(read_object(sys.argv[1], sys.argv[2]).decode())
