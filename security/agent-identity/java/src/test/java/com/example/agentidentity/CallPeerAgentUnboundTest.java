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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.agentidentity.TestHttpsServer.Request;
import com.example.agentidentity.TestPki.Credential;
import java.io.IOException;
import java.net.http.HttpClient;
import java.util.List;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CallPeerAgentUnboundTest {

  private static final String TOKEN = "unbound-id-token";
  private static final String BODY = "{\"task\": \"analyze_data\"}";

  private static TestHttpsServer peer;
  private static HttpClient httpClient;

  @BeforeAll
  static void startPeer() throws Exception {
    Credential rootCa = TestPki.newRootCa("Test root CA");
    Credential peerCredential = TestPki.newLeaf(rootCa, "localhost", null, "localhost", "EC");
    peer =
        new TestHttpsServer(
            peerCredential.toSslContext(rootCa.certificate()),
            /* requireClientCertificate= */ false);
    SSLContext clientSslContext = SSLContext.getInstance("TLS");
    clientSslContext.init(null, TestPki.trustManagers(rootCa.certificate()), null);
    // Same settings as CallPeerAgentUnbound.HTTP_CLIENT, but trusts the test root CA.
    httpClient =
        HttpClient.newBuilder()
            .sslContext(clientSslContext)
            .followRedirects(CallPeerAgentUnbound.HTTP_CLIENT.followRedirects())
            .build();
  }

  @AfterAll
  static void stopPeer() {
    peer.close();
  }

  @BeforeEach
  void clearRequests() {
    peer.requests().clear();
  }

  @Test
  void callPeerAgent_withHttpUrl_throwsBeforeGettingToken() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            CallPeerAgentUnbound.callPeerAgent(
                "http://localhost:8080/unbound/hello", "https://localhost", BODY));
  }

  @Test
  void httpClient_doesNotFollowRedirects() {
    assertEquals(HttpClient.Redirect.NEVER, CallPeerAgentUnbound.HTTP_CLIENT.followRedirects());
  }

  @Test
  void post_sendsTokenAndReturnsResponseBody() throws Exception {
    String response = CallPeerAgentUnbound.post(httpClient, peer.uri("/hello"), TOKEN, BODY);

    assertEquals(TestHttpsServer.OK_BODY, response);
    assertEquals(1, peer.requests().size());
    Request request = peer.requests().get(0);
    assertEquals("Bearer " + TOKEN, request.authorization());
    assertEquals(BODY, request.body());
  }

  @Test
  void post_withErrorStatus_throws() {
    IOException e =
        assertThrows(
            IOException.class,
            () -> CallPeerAgentUnbound.post(httpClient, peer.uri("/denied"), TOKEN, BODY));
    assertTrue(e.getMessage().contains("401"), e.getMessage());
  }

  @Test
  void post_withRedirect_throwsWithoutFollowing() {
    IOException e =
        assertThrows(
            IOException.class,
            () -> CallPeerAgentUnbound.post(httpClient, peer.uri("/redirect"), TOKEN, BODY));
    assertTrue(e.getMessage().contains("302"), e.getMessage());
    assertEquals(List.of("/redirect"), peer.requests().stream().map(Request::path).toList());
  }
}
