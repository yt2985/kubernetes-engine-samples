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

"""Sends one message to a peer agent through an ADK remote agent.

Set A2A_MODE to mtls (the default) or https, and set the variables for the
mode:

- mtls: AGENT_URL, AUDIENCE, SERVER_SPIFFE_ID, and TRUST_DOMAIN.
- https: AGENT_URL and AUDIENCE.
"""

import asyncio
import os

from google.adk.agents import BaseAgent
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

import remote_agents

APP_NAME = "a2a_client"
USER_ID = "user"


async def ask_remote_agent(agent: BaseAgent, prompt: str) -> str:
    """Sends a message to a remote agent and returns its final response."""
    session_service = InMemorySessionService()
    runner = Runner(
        app_name=APP_NAME, agent=agent, session_service=session_service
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
            # RemoteA2aAgent reports failures, such as a rejected TLS handshake
            # or token, as events with an error message.
            if event.error_code or event.error_message:
                raise RuntimeError(event.error_message or event.error_code)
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


def main() -> None:
    mode = os.environ.get("A2A_MODE", "mtls")
    if mode == "mtls":
        agent = remote_agents.create_mtls_remote_agent(
            name="peer_agent",
            agent_url=os.environ["AGENT_URL"],
            audience=os.environ["AUDIENCE"],
            server_spiffe_id=os.environ["SERVER_SPIFFE_ID"],
        )
    elif mode == "https":
        agent = remote_agents.create_https_remote_agent(
            name="peer_agent",
            agent_url=os.environ["AGENT_URL"],
            audience=os.environ["AUDIENCE"],
        )
    else:
        raise ValueError(f"A2A_MODE must be mtls or https, not {mode!r}.")
    response = asyncio.run(ask_remote_agent(agent, "Hello from an ADK agent."))
    print(f"Peer agent response: {response}")


if __name__ == "__main__":
    main()
