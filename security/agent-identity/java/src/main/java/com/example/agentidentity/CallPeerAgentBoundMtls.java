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

// [START gke_security_agent_identity_call_peer_bound_mtls_java]
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

public class CallPeerAgentBoundMtls {

  // GKE mounts the Pod's agent identity credentials in this directory and rotates them.
  static final Path CREDENTIALS_DIR = Path.of("/var/run/secrets/workload-spiffe-credentials");
  // The Pod's private key, certificate, and intermediate CA certificate.
  static final Path CREDENTIAL_BUNDLE =
      CREDENTIALS_DIR.resolve("x509.credential-bundle.private-key.pem");

  private static final Pattern PEM_BLOCK =
      Pattern.compile("-----BEGIN ([A-Z ]+)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----");
  private static final int URI_SAN = 6;

  /**
   * Sends a JSON request with a bound ID token to the mTLS endpoint of a peer agent.
   *
   * @param targetUrl the mTLS endpoint of the peer agent, such as {@code
   *     https://AGENT_HOST:8443/hello}
   * @param targetAudience the audience that the peer agent expects in the ID token
   * @param peerSpiffeId the SPIFFE ID of the peer agent, such as {@code
   *     spiffe://TRUST_DOMAIN/resources/container/projects/PROJECT_NUMBER/locations/LOCATION/clusters/CLUSTER_NAME/ns/NAMESPACE/sa/KSA_NAME}
   * @param jsonBody the JSON request body
   * @return the response body
   */
  public static String callPeerAgent(
      String targetUrl, String targetAudience, String peerSpiffeId, String jsonBody)
      throws IOException, GeneralSecurityException {
    URI uri = URI.create(targetUrl);
    if (!"https".equalsIgnoreCase(uri.getScheme())) {
      throw new IllegalArgumentException("Use an https:// URL for mTLS: " + targetUrl);
    }
    // The trust bundle of the peer's trust domain has the root CA certificates for the peer.
    Path trustBundle =
        CREDENTIALS_DIR.resolve(trustDomainOf(peerSpiffeId) + ".spiffe-trust-bundle.pem");
    // Load the certificates for every call, because GKE rotates them, and get a new bound ID
    // token, because the token is valid only with the certificate that it's bound to.
    SSLContext sslContext = createSslContext(CREDENTIAL_BUNDLE, trustBundle, peerSpiffeId);
    String boundIdToken = GetBoundIdToken.getBoundIdToken(targetAudience);
    return post(uri, sslContext, peerSpiffeId, boundIdToken, jsonBody);
  }

  /**
   * Creates an SSLContext that presents the Pod's certificate and accepts only a peer certificate
   * that chains to the trust bundle and has the expected SPIFFE ID.
   */
  static SSLContext createSslContext(Path credentialBundle, Path trustBundle, String peerSpiffeId)
      throws IOException, GeneralSecurityException {
    String credentialPem = Files.readString(credentialBundle, StandardCharsets.US_ASCII);
    List<X509Certificate> certificateChain = parseCertificates(credentialPem);
    if (certificateChain.isEmpty()) {
      throw new GeneralSecurityException("No certificate in " + credentialBundle);
    }
    // The first certificate is the Pod's certificate, which has the same key algorithm (EC or
    // RSA) as the private key.
    PrivateKey privateKey =
        parsePrivateKey(credentialPem, certificateChain.get(0).getPublicKey().getAlgorithm());
    char[] password = new char[0]; // The key store is only in memory.
    KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, null);
    keyStore.setKeyEntry(
        "pod", privateKey, password, certificateChain.toArray(new X509Certificate[0]));
    KeyManagerFactory keyManagerFactory =
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    keyManagerFactory.init(keyStore, password);

    KeyStore trustStore = KeyStore.getInstance("PKCS12");
    trustStore.load(null, null);
    List<X509Certificate> rootCertificates =
        parseCertificates(Files.readString(trustBundle, StandardCharsets.US_ASCII));
    if (rootCertificates.isEmpty()) {
      throw new GeneralSecurityException("No certificate in " + trustBundle);
    }
    for (int i = 0; i < rootCertificates.size(); i++) {
      trustStore.setCertificateEntry("root-" + i, rootCertificates.get(i));
    }
    TrustManagerFactory trustManagerFactory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    trustManagerFactory.init(trustStore);
    X509TrustManager trustBundleManager =
        (X509TrustManager) trustManagerFactory.getTrustManagers()[0];

    // Checks the peer's certificate chain against the trust bundle, and then checks the SPIFFE ID.
    // This check runs during every TLS handshake.
    X509TrustManager spiffeTrustManager =
        new X509TrustManager() {
          @Override
          public void checkServerTrusted(X509Certificate[] chain, String authType)
              throws CertificateException {
            trustBundleManager.checkServerTrusted(chain, authType);
            if (!hasSpiffeId(chain[0], peerSpiffeId)) {
              throw new CertificateException("The peer isn't " + peerSpiffeId);
            }
          }

          @Override
          public void checkClientTrusted(X509Certificate[] chain, String authType)
              throws CertificateException {
            throw new CertificateException("This trust manager only checks servers.");
          }

          @Override
          public X509Certificate[] getAcceptedIssuers() {
            return trustBundleManager.getAcceptedIssuers();
          }
        };
    SSLContext sslContext = SSLContext.getInstance("TLS");
    sslContext.init(
        keyManagerFactory.getKeyManagers(), new TrustManager[] {spiffeTrustManager}, null);
    return sslContext;
  }

  /** Sends the request and returns the response body, or throws for a non-2xx status. */
  static String post(
      URI uri, SSLContext sslContext, String peerSpiffeId, String idToken, String jsonBody)
      throws IOException {
    HttpsURLConnection connection = (HttpsURLConnection) uri.toURL().openConnection();
    try {
      connection.setSSLSocketFactory(sslContext.getSocketFactory());
      // The peer's certificate has a SPIFFE ID (a URI SAN) and no DNS name, so check the SPIFFE ID
      // instead of the host name.
      connection.setHostnameVerifier((hostname, session) -> peerHasSpiffeId(session, peerSpiffeId));
      connection.setInstanceFollowRedirects(false);
      connection.setConnectTimeout(10_000);
      connection.setReadTimeout(10_000);
      connection.setRequestMethod("POST");
      connection.setRequestProperty("Authorization", "Bearer " + idToken);
      connection.setRequestProperty("Content-Type", "application/json");
      connection.setDoOutput(true);
      try (OutputStream requestBody = connection.getOutputStream()) {
        requestBody.write(jsonBody.getBytes(StandardCharsets.UTF_8));
      }
      int status = connection.getResponseCode();
      if (status < 200 || status > 299) {
        throw new IOException("The peer agent returned HTTP " + status);
      }
      try (InputStream responseBody = connection.getInputStream()) {
        return new String(responseBody.readAllBytes(), StandardCharsets.UTF_8);
      }
    } finally {
      connection.disconnect();
    }
  }

  /** Returns whether the certificate's only URI SAN is the SPIFFE ID, as in an X.509 SVID. */
  static boolean hasSpiffeId(X509Certificate certificate, String spiffeId)
      throws CertificateParsingException {
    Collection<List<?>> subjectAltNames = certificate.getSubjectAlternativeNames();
    if (subjectAltNames == null) {
      return false;
    }
    List<Object> uris = new ArrayList<>();
    for (List<?> subjectAltName : subjectAltNames) {
      if (Integer.valueOf(URI_SAN).equals(subjectAltName.get(0))) {
        uris.add(subjectAltName.get(1));
      }
    }
    return uris.size() == 1 && spiffeId.equals(uris.get(0));
  }

  private static boolean peerHasSpiffeId(SSLSession session, String spiffeId) {
    try {
      return hasSpiffeId((X509Certificate) session.getPeerCertificates()[0], spiffeId);
    } catch (SSLPeerUnverifiedException | CertificateParsingException e) {
      return false;
    }
  }

  private static String trustDomainOf(String spiffeId) {
    URI uri = URI.create(spiffeId);
    if (!"spiffe".equals(uri.getScheme()) || uri.getHost() == null) {
      throw new IllegalArgumentException("Not a SPIFFE ID: " + spiffeId);
    }
    return uri.getHost();
  }

  static List<X509Certificate> parseCertificates(String pem) throws CertificateException {
    CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
    List<X509Certificate> certificates = new ArrayList<>();
    Matcher matcher = PEM_BLOCK.matcher(pem);
    while (matcher.find()) {
      if (matcher.group(1).equals("CERTIFICATE")) {
        byte[] der = Base64.getMimeDecoder().decode(matcher.group(2));
        certificates.add(
            (X509Certificate)
                certificateFactory.generateCertificate(new ByteArrayInputStream(der)));
      }
    }
    return certificates;
  }

  private static PrivateKey parsePrivateKey(String pem, String keyAlgorithm)
      throws GeneralSecurityException {
    Matcher matcher = PEM_BLOCK.matcher(pem);
    while (matcher.find()) {
      if (matcher.group(1).equals("PRIVATE KEY")) { // PKCS #8
        byte[] der = Base64.getMimeDecoder().decode(matcher.group(2));
        return KeyFactory.getInstance(keyAlgorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
      }
    }
    throw new GeneralSecurityException("No PKCS #8 private key in the credential bundle");
  }
}
// [END gke_security_agent_identity_call_peer_bound_mtls_java]
