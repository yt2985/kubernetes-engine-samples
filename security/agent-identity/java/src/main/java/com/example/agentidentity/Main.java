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

import com.google.api.client.json.gson.GsonFactory;
import com.google.api.client.json.webtoken.JsonWebSignature;
import com.google.api.client.json.webtoken.JsonWebToken;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/** Runs the samples from the command line in a Pod that has an agent identity. */
public class Main {

  private static final String USAGE =
      String.join(
          "\n",
          "Usage: Main COMMAND ARGUMENTS",
          "Commands:",
          "  bound-id-token AUDIENCE",
          "  unbound-id-token AUDIENCE",
          "  read-object-bound-token BUCKET_NAME OBJECT_NAME",
          "  read-object-unbound-token BUCKET_NAME OBJECT_NAME",
          "      (set GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN=false)",
          "  call-peer-bound-mtls TARGET_URL AUDIENCE PEER_SPIFFE_ID",
          "  call-peer-unbound TARGET_URL AUDIENCE");

  private static final String REQUEST_BODY = "{\"task\": \"analyze_data\"}";

  public static void main(String[] args) throws Exception {
    String command = args.length > 0 ? args[0] : "";
    List<String> arguments = Arrays.asList(args).subList(Math.min(1, args.length), args.length);
    switch (command) {
      case "bound-id-token" -> {
        requireArguments(arguments, 1);
        printClaims(GetBoundIdToken.getBoundIdToken(arguments.get(0)));
      }
      case "unbound-id-token" -> {
        requireArguments(arguments, 1);
        printClaims(GetUnboundIdToken.getUnboundIdToken(arguments.get(0)));
      }
      case "read-object-bound-token" -> {
        requireArguments(arguments, 2);
        printObject(ReadObjectWithBoundToken.readObject(arguments.get(0), arguments.get(1)));
      }
      case "read-object-unbound-token" -> {
        requireArguments(arguments, 2);
        printObject(ReadObjectWithUnboundToken.readObject(arguments.get(0), arguments.get(1)));
      }
      case "call-peer-bound-mtls" -> {
        requireArguments(arguments, 3);
        System.out.println(
            CallPeerAgentBoundMtls.callPeerAgent(
                arguments.get(0), arguments.get(1), arguments.get(2), REQUEST_BODY));
      }
      case "call-peer-unbound" -> {
        requireArguments(arguments, 2);
        System.out.println(
            CallPeerAgentUnbound.callPeerAgent(arguments.get(0), arguments.get(1), REQUEST_BODY));
      }
      default -> {
        System.err.println(USAGE);
        System.exit(2);
      }
    }
  }

  private static void requireArguments(List<String> arguments, int count) {
    if (arguments.size() != count) {
      System.err.println(USAGE);
      System.exit(2);
    }
  }

  /** Prints the claims that show who the token is for and whether it's bound. */
  private static void printClaims(String idToken) throws Exception {
    // Only decodes the token. The receiving agent must verify the signature and the claims.
    JsonWebToken.Payload payload =
        JsonWebSignature.parse(GsonFactory.getDefaultInstance(), idToken).getPayload();
    System.out.println("iss: " + payload.getIssuer());
    System.out.println("aud: " + String.join(", ", payload.getAudienceAsList()));
    System.out.println("sub: " + payload.getSubject());
    System.out.println("claims: " + new TreeSet<>(payload.keySet()));
    Object cnf = payload.get("cnf");
    Object thumbprint = cnf instanceof Map<?, ?> cnfClaim ? cnfClaim.get("x5t#S256") : null;
    if (thumbprint == null) {
      System.out.println("cnf.x5t#S256: absent (unbound token)");
      return;
    }
    System.out.println("cnf.x5t#S256: " + thumbprint);
    if (Files.isReadable(CallPeerAgentBoundMtls.CREDENTIAL_BUNDLE)) {
      X509Certificate podCertificate =
          CallPeerAgentBoundMtls.parseCertificates(
                  Files.readString(
                      CallPeerAgentBoundMtls.CREDENTIAL_BUNDLE, StandardCharsets.US_ASCII))
              .get(0);
      // The thumbprint is the unpadded base64url SHA-256 hash of the DER-encoded certificate.
      String podThumbprint =
          Base64.getUrlEncoder()
              .withoutPadding()
              .encodeToString(
                  MessageDigest.getInstance("SHA-256").digest(podCertificate.getEncoded()));
      System.out.println(
          "cnf.x5t#S256 matches the Pod's certificate: " + podThumbprint.equals(thumbprint));
    }
  }

  private static void printObject(byte[] content) {
    System.out.printf(
        "Read %d bytes:%n%s%n", content.length, new String(content, StandardCharsets.UTF_8));
  }
}
