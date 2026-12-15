# Agent Identity for GKE: Python samples

Python samples for
[Authenticate by using an agent identity in GKE](https://cloud.google.com/kubernetes-engine/security/authenticate-agent-identity).
That page is the source of truth for setup and for when to use each token type.

| Sample | What it does |
| --- | --- |
| [`get_bound_id_token.py`](get_bound_id_token.py) | Gets an ID token that's bound to the Pod's certificate. |
| [`get_unbound_id_token.py`](get_unbound_id_token.py) | Gets an ID token that isn't bound to a certificate. |
| [`call_api_with_client_library.py`](call_api_with_client_library.py) | Reads a Cloud Storage object with the Cloud Client Library. |
| [`call_api_with_authorized_session.py`](call_api_with_authorized_session.py) | Calls the Cloud Storage JSON API directly with the google-auth library. |
| [`call_agent_bound_id_token.py`](call_agent_bound_id_token.py) | Calls another agent over mTLS with a bound ID token. |
| [`call_agent_unbound_id_token.py`](call_agent_unbound_id_token.py) | Calls another agent over HTTPS with an unbound ID token. |
| [`receiving_agent.py`](receiving_agent.py) | A receiving agent that validates bound ID tokens over mTLS, and optionally unbound ID tokens behind a TLS proxy. |

## Requirements

* `google-auth` 2.61.0 or later for bound tokens. These samples pin the
  versions in [`requirements.txt`](requirements.txt).
* To run the samples, a Pod that has an agent identity, such as one from
  [`../manifests/agent-identity-deployment.yaml`](../manifests/agent-identity-deployment.yaml).
  The unit tests run anywhere.

## Run the samples

In the Pod, install the dependencies and run each sample. Replace the
placeholders with your values.

```sh
pip install -r requirements.txt
python get_bound_id_token.py AUDIENCE
python get_unbound_id_token.py AUDIENCE
python call_api_with_client_library.py BUCKET_NAME OBJECT_NAME
python call_api_with_authorized_session.py BUCKET_NAME OBJECT_NAME
TRUST_DOMAIN=TRUST_DOMAIN \
  python call_agent_bound_id_token.py TARGET_MTLS_URL AUDIENCE PEER_SPIFFE_ID
python call_agent_unbound_id_token.py TARGET_HTTPS_URL AUDIENCE
```

To use unbound access tokens with the Cloud Storage samples, set
`GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN=false` in the Pod.

## Deploy the receiving agent

Build an image from the [`Dockerfile`](Dockerfile) in this directory, push it to
Artifact Registry, and then deploy
[`../manifests/receiving-agent.yaml`](../manifests/receiving-agent.yaml) after
you replace the placeholders.

## Test

```sh
pip install -r requirements.txt -r requirements-test.txt
python -m pytest tests
```
