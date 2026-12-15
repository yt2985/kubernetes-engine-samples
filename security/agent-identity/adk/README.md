# Agent Development Kit (ADK) samples for agent identity on GKE

These samples show how an [ADK](https://google.github.io/adk-docs/) agent that
runs in a GKE Pod with an agent identity calls Google APIs and other agents.

| File | What it shows |
| --- | --- |
| `storage_agent/agent.py` | An agent that uses Gemini on Vertex AI and a tool that reads a Cloud Storage object. |
| `run_storage_agent.py` | Runs the storage agent once with an in-memory session. |
| `remote_agents.py` | `RemoteA2aAgent` clients that send an ID token to another agent: a bound ID token over mTLS, or an unbound ID token over HTTPS. |
| `run_remote_agent.py` | Sends one message to another agent through a remote agent. |

## Before you begin

1.  Run the samples in a Pod that has an agent identity, such as one from
    [`../manifests/agent-identity-deployment.yaml`](../manifests/agent-identity-deployment.yaml).

1.  Install the dependencies:

    ```sh
    pip install -r requirements.txt
    ```

## Call Google APIs from an ADK agent

The agent doesn't need any agent identity code. When the Pod has a credential
bundle, Application Default Credentials gets access tokens that are bound to the
Pod's certificate. The Gen AI SDK, which ADK uses for Gemini, and the Cloud
Storage client library send these tokens over mTLS to the mTLS endpoints, such
as `aiplatform.mtls.googleapis.com` and `storage.mtls.googleapis.com`.

1.  Give the agent identity access: `roles/aiplatform.user` on the project (the
    Vertex AI API must be turned on), and `roles/storage.objectViewer` on the
    bucket. For the principal identifiers to use, see
    [Manage access to Google Cloud APIs for agents](https://cloud.google.com/kubernetes-engine/security/manage-agent-access).

1.  Run the agent:

    ```sh
    export GOOGLE_GENAI_USE_VERTEXAI=TRUE
    export GOOGLE_CLOUD_PROJECT=PROJECT_ID
    export GOOGLE_CLOUD_LOCATION=global
    export BUCKET_NAME=BUCKET_NAME
    export OBJECT_NAME=OBJECT_NAME
    python run_storage_agent.py
    ```

    The command uses the global endpoint, because `gemini-3.5-flash` (the
    default model) might not be available in your region. To use another
    model, set `MODEL`.

To use unbound tokens instead, set `GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN=false`.
The client libraries still use the mTLS endpoints.

## Call another agent with an ID token

`RemoteA2aAgent` sends A2A requests with the httpx client that you pass in
`a2a_client_factory`. The clients in `remote_agents.py` add an agent identity ID
token to every request, including the request for the agent card:

-   `create_mtls_remote_agent` sends a bound ID token over mTLS, for agents in
    the same trust domain. The client presents the Pod's certificate, accepts
    only a server certificate with the expected SPIFFE ID, and switches to the
    new certificate when kubelet rotates it.
-   `create_https_remote_agent` sends an unbound ID token over HTTPS, for agents
    that don't accept mTLS connections. The server needs a certificate that the
    client trusts, such as one from a public CA.

The receiving agent must verify the token. For a bound token, it also checks
that the token's `cnf.x5t#S256` claim matches the client certificate of the mTLS
connection.

To send a message over mTLS:

```sh
export TRUST_DOMAIN=TRUST_DOMAIN
export AGENT_URL=https://AGENT_HOST:8443
export AUDIENCE=https://AGENT_HOST
export SERVER_SPIFFE_ID=SERVER_SPIFFE_ID
python run_remote_agent.py
```

To send a message over HTTPS, set `A2A_MODE=https`, `AGENT_URL`, and
`AUDIENCE`, and then run `python run_remote_agent.py`.
