# Agent Identity for GKE samples

These samples show how agents that run on Google Kubernetes Engine (GKE) use
their agent identities to call Google Cloud APIs and other agents with bound and
unbound access tokens and ID tokens.

Visit https://cloud.google.com/kubernetes-engine/security/authenticate-agent-identity
to follow the guide.

| Directory | Contents |
| --- | --- |
| [`python`](python) | Get ID tokens, call Cloud Storage with the Cloud Client Library or the google-auth library, call other agents, and run a receiving agent that validates ID tokens. |
| [`java`](java) | Get ID tokens, call Cloud Storage, and call other agents. |
| [`adk`](adk) | An Agent Development Kit (ADK) agent that calls Gemini on Vertex AI and Cloud Storage, and ADK remote agents that call other agents with ID tokens. |
| [`manifests`](manifests) | A Deployment that requests agent identities, and a Deployment and Service for the receiving agent. |
