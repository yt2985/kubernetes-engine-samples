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

// [START gke_security_agent_identity_call_peer_unbound_java]
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class CallPeerAgentUnbound {

  // Doesn't follow redirects, so the ID token goes only to the URL that you specify.
  static final HttpClient HTTP_CLIENT =
      HttpClient.newBuilder()
          .followRedirects(HttpClient.Redirect.NEVER)
          .connectTimeout(Duration.ofSeconds(10))
          .build();

  /**
   * Sends a JSON request with an unbound ID token to a peer agent over HTTPS.
   *
   * @param targetUrl the HTTPS endpoint of the peer agent, such as {@code https://AGENT_HOST/hello}
   * @param targetAudience the audience that the peer agent expects in the ID token
   * @param jsonBody the JSON request body
   * @return the response body
   */
  public static String callPeerAgent(String targetUrl, String targetAudience, String jsonBody)
      throws IOException, InterruptedException {
    URI uri = URI.create(targetUrl);
    // Anyone who gets an unbound ID token can use it until it expires, so send it only over HTTPS.
    if (!"https".equalsIgnoreCase(uri.getScheme())) {
      throw new IllegalArgumentException("Use an https:// URL: " + targetUrl);
    }
    String unboundIdToken = GetUnboundIdToken.getUnboundIdToken(targetAudience);
    return post(HTTP_CLIENT, uri, unboundIdToken, jsonBody);
  }

  /** Sends the request and returns the response body, or throws for a non-2xx status. */
  static String post(HttpClient httpClient, URI uri, String idToken, String jsonBody)
      throws IOException, InterruptedException {
    HttpRequest request =
        HttpRequest.newBuilder(uri)
            .timeout(Duration.ofSeconds(10))
            .header("Authorization", "Bearer " + idToken)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
            .build();
    HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() < 200 || response.statusCode() > 299) {
      throw new IOException("The peer agent returned HTTP " + response.statusCode());
    }
    return response.body();
  }
}
// [END gke_security_agent_identity_call_peer_unbound_java]
