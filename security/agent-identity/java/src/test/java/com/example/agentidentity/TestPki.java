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

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Creates test CAs and leaf certificates that look like agent identity credentials. */
final class TestPki {

  /** A private key and its certificate chain, starting with the certificate for the key. */
  record Credential(PrivateKey privateKey, List<X509Certificate> chain) {

    X509Certificate certificate() {
      return chain.get(0);
    }

    /** Returns the PEM credential bundle: the private key, then the certificate chain. */
    String toBundlePem() {
      return toPem(privateKey) + toPem(chain.toArray(new X509Certificate[0]));
    }

    /** Returns an SSLContext that presents this credential and trusts the given roots. */
    SSLContext toSslContext(X509Certificate... trustedRoots) throws Exception {
      KeyStore keyStore = KeyStore.getInstance("PKCS12");
      keyStore.load(null, null);
      keyStore.setKeyEntry("key", privateKey, new char[0], chain.toArray(new X509Certificate[0]));
      KeyManagerFactory keyManagerFactory =
          KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
      keyManagerFactory.init(keyStore, new char[0]);
      SSLContext sslContext = SSLContext.getInstance("TLS");
      sslContext.init(keyManagerFactory.getKeyManagers(), trustManagers(trustedRoots), null);
      return sslContext;
    }
  }

  private static final AtomicLong SERIAL = new AtomicLong(1);

  private TestPki() {}

  static Credential newRootCa(String commonName) throws Exception {
    KeyPair keyPair = newKeyPair("EC");
    X500Name name = new X500Name("CN=" + commonName);
    JcaX509v3CertificateBuilder builder = newBuilder(name, name, keyPair);
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
    builder.addExtension(
        Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
    return new Credential(keyPair.getPrivate(), List.of(sign(builder, keyPair.getPrivate())));
  }

  static Credential newIntermediateCa(Credential issuer, String commonName) throws Exception {
    KeyPair keyPair = newKeyPair("EC");
    JcaX509v3CertificateBuilder builder =
        newBuilder(subjectOf(issuer), new X500Name("CN=" + commonName), keyPair);
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
    builder.addExtension(
        Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
    return issuedBy(issuer, keyPair, builder);
  }

  /**
   * Creates a leaf certificate for both TLS servers and clients.
   *
   * @param commonName the subject common name, or null for an empty subject
   * @param spiffeId the URI SAN, or null for none
   * @param dnsName the DNS SAN, or null for none
   * @param keyAlgorithm EC or RSA
   */
  static Credential newLeaf(
      Credential issuer, String commonName, String spiffeId, String dnsName, String keyAlgorithm)
      throws Exception {
    KeyPair keyPair = newKeyPair(keyAlgorithm);
    X500Name subject =
        commonName == null ? new X500Name(new RDN[0]) : new X500Name("CN=" + commonName);
    JcaX509v3CertificateBuilder builder = newBuilder(subjectOf(issuer), subject, keyPair);
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
    // Agent identity certificates use EC keys with these key usages.
    int keyUsage =
        keyAlgorithm.equals("EC")
            ? KeyUsage.digitalSignature | KeyUsage.keyAgreement
            : KeyUsage.digitalSignature | KeyUsage.keyEncipherment;
    builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
    builder.addExtension(
        Extension.extendedKeyUsage,
        false,
        new ExtendedKeyUsage(
            new KeyPurposeId[] {KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth}));
    List<GeneralName> subjectAltNames = new ArrayList<>();
    if (spiffeId != null) {
      subjectAltNames.add(new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId));
    }
    if (dnsName != null) {
      subjectAltNames.add(new GeneralName(GeneralName.dNSName, dnsName));
    }
    if (!subjectAltNames.isEmpty()) {
      // The SAN extension is critical when the subject is empty (RFC 5280).
      builder.addExtension(
          Extension.subjectAlternativeName,
          commonName == null,
          new GeneralNames(subjectAltNames.toArray(new GeneralName[0])));
    }
    return issuedBy(issuer, keyPair, builder);
  }

  static String toPem(X509Certificate... certificates) {
    StringBuilder pem = new StringBuilder();
    for (X509Certificate certificate : certificates) {
      try {
        pem.append(toPem("CERTIFICATE", certificate.getEncoded()));
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    }
    return pem.toString();
  }

  static String toPem(PrivateKey privateKey) {
    return toPem("PRIVATE KEY", privateKey.getEncoded()); // PKCS #8
  }

  static TrustManager[] trustManagers(X509Certificate... trustedRoots) throws Exception {
    KeyStore trustStore = KeyStore.getInstance("PKCS12");
    trustStore.load(null, null);
    for (int i = 0; i < trustedRoots.length; i++) {
      trustStore.setCertificateEntry("root-" + i, trustedRoots[i]);
    }
    TrustManagerFactory trustManagerFactory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    trustManagerFactory.init(trustStore);
    return trustManagerFactory.getTrustManagers();
  }

  private static String toPem(String label, byte[] der) {
    return "-----BEGIN "
        + label
        + "-----\n"
        + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
        + "\n-----END "
        + label
        + "-----\n";
  }

  private static KeyPair newKeyPair(String keyAlgorithm) throws GeneralSecurityException {
    KeyPairGenerator generator = KeyPairGenerator.getInstance(keyAlgorithm);
    if (keyAlgorithm.equals("EC")) {
      generator.initialize(new ECGenParameterSpec("secp256r1"));
    } else {
      generator.initialize(2048);
    }
    return generator.generateKeyPair();
  }

  private static JcaX509v3CertificateBuilder newBuilder(
      X500Name issuer, X500Name subject, KeyPair keyPair) {
    Instant now = Instant.now();
    return new JcaX509v3CertificateBuilder(
        issuer,
        BigInteger.valueOf(SERIAL.getAndIncrement()),
        Date.from(now.minus(Duration.ofMinutes(5))),
        Date.from(now.plus(Duration.ofHours(1))),
        subject,
        keyPair.getPublic());
  }

  private static X500Name subjectOf(Credential issuer) {
    return X500Name.getInstance(issuer.certificate().getSubjectX500Principal().getEncoded());
  }

  private static Credential issuedBy(
      Credential issuer, KeyPair keyPair, JcaX509v3CertificateBuilder builder) throws Exception {
    List<X509Certificate> chain = new ArrayList<>();
    chain.add(sign(builder, issuer.privateKey()));
    // Like the agent identity credential bundle, the chain doesn't include the root CA.
    if (issuer.chain().size() > 1 || !isSelfSigned(issuer.certificate())) {
      chain.addAll(issuer.chain());
    }
    return new Credential(keyPair.getPrivate(), List.copyOf(chain));
  }

  private static boolean isSelfSigned(X509Certificate certificate) {
    return certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal());
  }

  private static X509Certificate sign(JcaX509v3CertificateBuilder builder, PrivateKey signingKey)
      throws Exception {
    String signatureAlgorithm =
        signingKey.getAlgorithm().equals("EC") ? "SHA256withECDSA" : "SHA256withRSA";
    return new JcaX509CertificateConverter()
        .getCertificate(
            builder.build(new JcaContentSignerBuilder(signatureAlgorithm).build(signingKey)));
  }
}
