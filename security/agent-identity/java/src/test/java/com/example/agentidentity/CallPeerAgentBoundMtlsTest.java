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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.agentidentity.TestHttpsServer.Request;
import com.example.agentidentity.TestPki.Credential;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CallPeerAgentBoundMtlsTest {

  private static final String TRUST_DOMAIN = "example.org";
  private static final String RECEIVER_ID = "spiffe://example.org/ns/demo/sa/receiver";
  private static final String CALLER_ID = "spiffe://example.org/ns/demo/sa/caller";
  private static final String OTHER_ID = "spiffe://example.org/ns/demo/sa/other";
  private static final String TOKEN = "bound-id-token";
  private static final String BODY = "{\"task\": \"analyze_data\"}";

  private static Credential rootCa;
  private static Credential intermediateCa;
  private static TestHttpsServer receiver;

  @TempDir Path credentialsDir;

  @BeforeAll
  static void startReceiver() throws Exception {
    rootCa = TestPki.newRootCa("Test root CA");
    intermediateCa = TestPki.newIntermediateCa(rootCa, "Test intermediate CA");
    // Like an agent identity certificate: a SPIFFE ID and no DNS name or subject.
    Credential receiverCredential = TestPki.newLeaf(intermediateCa, null, RECEIVER_ID, null, "EC");
    receiver = startServer(receiverCredential);
  }

  @AfterAll
  static void stopReceiver() {
    receiver.close();
  }

  @BeforeEach
  void clearRequests() {
    receiver.requests().clear();
  }

  @Test
  void post_presentsPodCertificateAndReturnsResponseBody() throws Exception {
    Credential caller = newCaller("EC");

    String response =
        CallPeerAgentBoundMtls.post(
            receiver.uri("/hello"),
            createSslContext(caller, RECEIVER_ID),
            RECEIVER_ID,
            TOKEN,
            BODY);

    assertEquals(TestHttpsServer.OK_BODY, response);
    Request request = onlyRequest();
    assertEquals("Bearer " + TOKEN, request.authorization());
    assertEquals(BODY, request.body());
    assertEquals(caller.certificate(), request.clientCertificate());
  }

  @Test
  void post_withRsaPodCertificate_works() throws Exception {
    Credential caller = newCaller("RSA");

    CallPeerAgentBoundMtls.post(
        receiver.uri("/hello"), createSslContext(caller, RECEIVER_ID), RECEIVER_ID, TOKEN, BODY);

    assertEquals(caller.certificate(), onlyRequest().clientCertificate());
  }

  @Test
  void post_reloadsRotatedPodCertificate() throws Exception {
    Credential before = newCaller("EC");
    Credential after = newCaller("EC");

    CallPeerAgentBoundMtls.post(
        receiver.uri("/hello"), createSslContext(before, RECEIVER_ID), RECEIVER_ID, TOKEN, BODY);
    CallPeerAgentBoundMtls.post(
        receiver.uri("/hello"), createSslContext(after, RECEIVER_ID), RECEIVER_ID, TOKEN, BODY);

    List<Request> requests = receiver.requests();
    assertEquals(2, requests.size());
    assertEquals(before.certificate(), requests.get(0).clientCertificate());
    assertEquals(after.certificate(), requests.get(1).clientCertificate());
  }

  @Test
  void post_withWrongPeerSpiffeId_failsHandshake() throws Exception {
    SSLContext sslContext = createSslContext(newCaller("EC"), OTHER_ID);

    assertThrows(
        SSLHandshakeException.class,
        () ->
            CallPeerAgentBoundMtls.post(receiver.uri("/hello"), sslContext, OTHER_ID, TOKEN, BODY));
    assertTrue(receiver.requests().isEmpty());
  }

  @Test
  void post_whenPeerCommonNameMatchesHost_stillChecksSpiffeId() throws Exception {
    // HttpsURLConnection skips the HostnameVerifier when the host matches the subject common
    // name, so the trust manager must check the SPIFFE ID.
    Credential impostor = TestPki.newLeaf(intermediateCa, "localhost", OTHER_ID, null, "EC");
    try (TestHttpsServer impostorServer = startServer(impostor)) {
      SSLContext sslContext = createSslContext(newCaller("EC"), RECEIVER_ID);

      assertThrows(
          SSLHandshakeException.class,
          () ->
              CallPeerAgentBoundMtls.post(
                  impostorServer.uri("/hello"), sslContext, RECEIVER_ID, TOKEN, BODY));
      assertTrue(impostorServer.requests().isEmpty());
    }
  }

  @Test
  void post_withPeerFromAnotherCa_failsHandshake() throws Exception {
    Credential otherRootCa = TestPki.newRootCa("Other root CA");
    Credential impostor = TestPki.newLeaf(otherRootCa, null, RECEIVER_ID, null, "EC");
    try (TestHttpsServer impostorServer = startServer(impostor)) {
      SSLContext sslContext = createSslContext(newCaller("EC"), RECEIVER_ID);

      assertThrows(
          SSLHandshakeException.class,
          () ->
              CallPeerAgentBoundMtls.post(
                  impostorServer.uri("/hello"), sslContext, RECEIVER_ID, TOKEN, BODY));
    }
  }

  @Test
  void post_withErrorStatus_throws() throws Exception {
    SSLContext sslContext = createSslContext(newCaller("EC"), RECEIVER_ID);

    IOException e =
        assertThrows(
            IOException.class,
            () ->
                CallPeerAgentBoundMtls.post(
                    receiver.uri("/denied"), sslContext, RECEIVER_ID, TOKEN, BODY));
    assertTrue(e.getMessage().contains("401"), e.getMessage());
  }

  @Test
  void post_withRedirect_throwsWithoutFollowing() throws Exception {
    SSLContext sslContext = createSslContext(newCaller("EC"), RECEIVER_ID);

    IOException e =
        assertThrows(
            IOException.class,
            () ->
                CallPeerAgentBoundMtls.post(
                    receiver.uri("/redirect"), sslContext, RECEIVER_ID, TOKEN, BODY));
    assertTrue(e.getMessage().contains("302"), e.getMessage());
    assertEquals(List.of("/redirect"), receiver.requests().stream().map(Request::path).toList());
  }

  @Test
  void callPeerAgent_withHttpUrl_throwsBeforeGettingToken() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            CallPeerAgentBoundMtls.callPeerAgent(
                "http://localhost:8443/hello", "https://localhost", RECEIVER_ID, BODY));
  }

  @Test
  void hasSpiffeId_requiresExactlyOneMatchingUriSan() throws Exception {
    X509Certificate receiverCertificate =
        TestPki.newLeaf(intermediateCa, null, RECEIVER_ID, null, "EC").certificate();
    X509Certificate dnsOnlyCertificate =
        TestPki.newLeaf(intermediateCa, "localhost", null, "localhost", "EC").certificate();

    assertTrue(CallPeerAgentBoundMtls.hasSpiffeId(receiverCertificate, RECEIVER_ID));
    assertFalse(CallPeerAgentBoundMtls.hasSpiffeId(receiverCertificate, OTHER_ID));
    assertFalse(CallPeerAgentBoundMtls.hasSpiffeId(receiverCertificate, RECEIVER_ID + "/"));
    assertFalse(CallPeerAgentBoundMtls.hasSpiffeId(dnsOnlyCertificate, RECEIVER_ID));
  }

  private static TestHttpsServer startServer(Credential credential) throws Exception {
    return new TestHttpsServer(
        credential.toSslContext(rootCa.certificate()), /* requireClientCertificate= */ true);
  }

  private static Credential newCaller(String keyAlgorithm) throws Exception {
    return TestPki.newLeaf(intermediateCa, null, CALLER_ID, null, keyAlgorithm);
  }

  /** Writes the caller's credential bundle and the trust bundle, and then loads them. */
  private SSLContext createSslContext(Credential caller, String peerSpiffeId) throws Exception {
    Path credentialBundle = credentialsDir.resolve("x509.credential-bundle.private-key.pem");
    Path trustBundle = credentialsDir.resolve(TRUST_DOMAIN + ".spiffe-trust-bundle.pem");
    Files.writeString(credentialBundle, caller.toBundlePem(), StandardCharsets.US_ASCII);
    Files.writeString(trustBundle, TestPki.toPem(rootCa.certificate()), StandardCharsets.US_ASCII);
    return CallPeerAgentBoundMtls.createSslContext(credentialBundle, trustBundle, peerSpiffeId);
  }

  private static Request onlyRequest() {
    assertEquals(1, receiver.requests().size());
    return receiver.requests().get(0);
  }
}
