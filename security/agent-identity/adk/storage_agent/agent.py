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

"""An ADK agent that calls Google APIs with the Pod's agent identity.

The agent uses Gemini on Vertex AI, and its tool reads a Cloud Storage object
with the Cloud Storage client library. Neither call needs code for the agent
identity: when the Pod has an agent identity credential bundle, Application
Default Credentials gets access tokens bound to the Pod's certificate, and the
client libraries send them over mTLS to the mTLS endpoints of the APIs.
"""

import os

from google.adk.agents import Agent
from google.api_core import exceptions
from google.cloud import storage


# [START gke_security_agent_identity_adk_storage_tool]
def read_storage_object(bucket_name: str, object_name: str) -> dict:
    """Reads a text object from Cloud Storage.

    Args:
        bucket_name: The name of the Cloud Storage bucket.
        object_name: The name of the object in the bucket.

    Returns:
        A dictionary with the text of the object, or an error message.
    """
    # The client uses Application Default Credentials. If the Pod has an agent
    # identity credential bundle, the client gets an access token that's bound
    # to the Pod's certificate and sends it over mTLS to
    # storage.mtls.googleapis.com.
    client = storage.Client()
    try:
        text = client.bucket(bucket_name).blob(object_name).download_as_text()
    except exceptions.GoogleAPICallError as e:
        return {"status": "error", "error_message": str(e)}
    return {"status": "success", "text": text}


# [END gke_security_agent_identity_adk_storage_tool]


# [START gke_security_agent_identity_adk_agent]
# The agent calls Gemini on Vertex AI when the Pod sets these environment
# variables: GOOGLE_GENAI_USE_VERTEXAI=TRUE, GOOGLE_CLOUD_PROJECT, and
# GOOGLE_CLOUD_LOCATION. Like the Cloud Storage client, the Gen AI client sends
# bound access tokens over mTLS to the Vertex AI mTLS endpoint.
root_agent = Agent(
    name="storage_agent",
    model=os.environ.get("MODEL", "gemini-3.5-flash"),
    description="Reads text objects from Cloud Storage.",
    instruction=(
        "You read text objects from Cloud Storage. When the user asks for an"
        " object, call read_storage_object, and then answer with the text"
        " that it returns. If the tool returns an error, show the error."
    ),
    tools=[read_storage_object],
)
# [END gke_security_agent_identity_adk_agent]
