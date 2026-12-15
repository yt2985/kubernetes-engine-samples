// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package com.example.agentidentity;

// [START gke_security_agent_identity_bound_id_token_java]
import com.google.auth.oauth2.GoogleCredentials;
import com.google.auth.oauth2.IdTokenCredentials;
import com.google.auth.oauth2.IdTokenProvider;
import java.io.IOException;

public class GetBoundIdToken {

  /**
   * Gets an ID token that's bound to the Pod's agent identity certificate.
   *
   * <p>When the Pod has an agent identity credential bundle, Application Default Credentials
   * requests a certificate-bound ID token. The token has a {@code cnf.x5t#S256} claim with the
   * SHA-256 fingerprint of the Pod's certificate, so send it only over mTLS with that certificate.
   *
   * @param targetAudience the audience of the ID token, such as the URL of the receiving agent
   * @return the ID token
   */
  public static String getBoundIdToken(String targetAudience) throws IOException {
    GoogleCredentials credentials = GoogleCredentials.getApplicationDefault();
    IdTokenCredentials idTokenCredentials =
        IdTokenCredentials.newBuilder()
            .setIdTokenProvider((IdTokenProvider) credentials)
            .setTargetAudience(targetAudience)
            .build();
    idTokenCredentials.refreshIfExpired();
    return idTokenCredentials.getIdToken().getTokenValue();
  }
}
// [END gke_security_agent_identity_bound_id_token_java]
