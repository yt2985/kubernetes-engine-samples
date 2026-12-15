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

"""Sends one message to the storage agent and prints the agent's response.

Set BUCKET_NAME and OBJECT_NAME to the Cloud Storage object for the agent to
read, and set the Vertex AI environment variables that storage_agent/agent.py
describes.
"""

import asyncio
import os
import sys

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import errors
from google.genai import types

from storage_agent.agent import root_agent

APP_NAME = "storage_agent"
USER_ID = "user"


# [START gke_security_agent_identity_adk_run]
async def ask_agent(prompt: str) -> str:
    """Sends a message to the agent and returns the agent's final response."""
    session_service = InMemorySessionService()
    runner = Runner(
        app_name=APP_NAME, agent=root_agent, session_service=session_service
    )
    session = await session_service.create_session(
        app_name=APP_NAME, user_id=USER_ID
    )
    message = types.Content(role="user", parts=[types.Part(text=prompt)])
    response = ""
    try:
        async for event in runner.run_async(
            user_id=USER_ID, session_id=session.id, new_message=message
        ):
            for call in event.get_function_calls():
                print(f"Tool call: {call.name}({call.args})")
            for result in event.get_function_responses():
                print(f"Tool result: {result.response}")
            if (
                event.is_final_response()
                and event.content
                and event.content.parts
            ):
                response = "".join(
                    part.text or "" for part in event.content.parts
                )
    finally:
        await runner.close()
    return response


# [END gke_security_agent_identity_adk_run]


def main() -> None:
    bucket_name = os.environ["BUCKET_NAME"]
    object_name = os.environ["OBJECT_NAME"]
    try:
        response = asyncio.run(
            ask_agent(
                f"Read the object {object_name} in the bucket {bucket_name}."
            )
        )
    except errors.APIError as e:
        # For example, 403 PERMISSION_DENIED if the agent identity can't use
        # Vertex AI.
        sys.exit(f"Gemini request failed: {e.code} {e.status}: {e.message}")
    print(f"Agent response: {response}")


if __name__ == "__main__":
    main()
