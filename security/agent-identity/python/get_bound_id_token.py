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

"""Gets a bound agent identity ID token from the GKE metadata server.

Usage: python get_bound_id_token.py TARGET_AUDIENCE
"""

import sys

# [START gke_security_agent_identity_get_bound_id_token]
import google.auth.transport.requests
from google.oauth2 import id_token


# Application Default Credentials automatically requests a bound
# ID token.
def get_bound_id_token(target_audience: str) -> str:
    auth_req = google.auth.transport.requests.Request()
    return id_token.fetch_id_token(auth_req, audience=target_audience)
# [END gke_security_agent_identity_get_bound_id_token]


if __name__ == "__main__":
    print(get_bound_id_token(sys.argv[1]))
