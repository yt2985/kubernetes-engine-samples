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

// [START gke_security_agent_identity_unbound_id_token_java]
import com.google.auth.oauth2.GoogleCredentials;
import com.google.auth.oauth2.IdTokenCredentials;
import com.google.auth.oauth2.IdTokenProvider;
import java.io.IOException;
import java.util.Arrays;

public class GetUnboundIdToken {

  /**
   * Gets an ID token that isn't bound to a certificate, even if the Pod has an agent identity
   * credential bundle. Use unbound ID tokens for connections that don't use mTLS.
   *
   * @param targetAudience the audience of the ID token, such as the URL of the receiving service
   * @return the ID token
   */
  public static String getUnboundIdToken(String targetAudience) throws IOException {
    GoogleCredentials credentials = GoogleCredentials.getApplicationDefault();
    IdTokenCredentials idTokenCredentials =
        IdTokenCredentials.newBuilder()
            .setIdTokenProvider((IdTokenProvider) credentials)
            .setTargetAudience(targetAudience)
            .setOptions(
                Arrays.asList(
                    // Include the full set of claims, which bound ID tokens always have.
                    IdTokenProvider.Option.FORMAT_FULL,
                    // Request an unbound ID token. Other tokens are still bound.
                    IdTokenProvider.Option.DISABLE_BOUND_ID_TOKEN))
            .build();
    idTokenCredentials.refreshIfExpired();
    return idTokenCredentials.getIdToken().getTokenValue();
  }
}
// [END gke_security_agent_identity_unbound_id_token_java]
