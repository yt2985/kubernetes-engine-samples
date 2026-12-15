# Agent Identity for GKE: Java samples

Java samples for
[Authenticate by using an agent identity in GKE](https://cloud.google.com/kubernetes-engine/security/authenticate-agent-identity).
That page is the source of truth for setup and for when to use each token type.

| Sample | What it does |
| --- | --- |
| [`GetBoundIdToken`](src/main/java/com/example/agentidentity/GetBoundIdToken.java) | Gets an ID token that's bound to the Pod's certificate. |
| [`GetUnboundIdToken`](src/main/java/com/example/agentidentity/GetUnboundIdToken.java) | Gets an ID token that isn't bound to a certificate. |
| [`ReadObjectWithBoundToken`](src/main/java/com/example/agentidentity/ReadObjectWithBoundToken.java) | Reads a Cloud Storage object with a bound access token. |
| [`ReadObjectWithUnboundToken`](src/main/java/com/example/agentidentity/ReadObjectWithUnboundToken.java) | Reads a Cloud Storage object with an unbound access token. |
| [`CallPeerAgentBoundMtls`](src/main/java/com/example/agentidentity/CallPeerAgentBoundMtls.java) | Calls another agent over mTLS with a bound ID token. |
| [`CallPeerAgentUnbound`](src/main/java/com/example/agentidentity/CallPeerAgentUnbound.java) | Calls another agent over HTTPS with an unbound ID token. |

## Requirements

* Java 17 or later and Maven 3.9 or later.
* `libraries-bom` 26.91.0 or later for bound tokens. This project uses 26.96.0.
* To run the samples, a Pod that has an agent identity, such as one from
  [`../manifests/agent-identity-deployment.yaml`](../manifests/agent-identity-deployment.yaml).
  The unit tests run anywhere.

## Build and test

```sh
mvn -q compile
mvn -q test
```

## Run the samples

In the Pod, run each sample with `exec:java`. Replace the placeholders with your
values.

```sh
mvn -q compile exec:java -Dexec.args="bound-id-token AUDIENCE"
mvn -q compile exec:java -Dexec.args="unbound-id-token AUDIENCE"
mvn -q compile exec:java -Dexec.args="read-object-bound-token BUCKET_NAME OBJECT_NAME"
GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN=false \
  mvn -q compile exec:java -Dexec.args="read-object-unbound-token BUCKET_NAME OBJECT_NAME"
mvn -q compile exec:java -Dexec.args="call-peer-bound-mtls TARGET_MTLS_URL AUDIENCE PEER_SPIFFE_ID"
mvn -q compile exec:java -Dexec.args="call-peer-unbound TARGET_HTTPS_URL AUDIENCE"
```

The ID token commands print the token's `iss`, `aud`, `sub`, and
`cnf.x5t#S256` claims, not the token.

The Cloud Storage client's default transports (`StorageOptions.http()` and
`StorageOptions.grpc()`) don't send requests to the mTLS endpoint with the Pod's
certificate, so they fail with bound access tokens. `ReadObjectWithBoundToken`
uses the generated gRPC `StorageClient` instead, which does.
