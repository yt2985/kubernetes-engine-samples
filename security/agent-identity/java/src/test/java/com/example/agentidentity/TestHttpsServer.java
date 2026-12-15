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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;

/** A local HTTPS server that records requests, for tests. */
final class TestHttpsServer implements AutoCloseable {

  /** A request that the server received. */
  record Request(
      String path, String authorization, String body, X509Certificate clientCertificate) {}

  static final String OK_BODY = "{\"ok\": true}";

  private final HttpsServer server;
  private final List<Request> requests = new CopyOnWriteArrayList<>();

  /**
   * Starts the server with the paths /hello (200), /denied (401), and /redirect (302 to /hello).
   */
  TestHttpsServer(SSLContext sslContext, boolean requireClientCertificate) throws IOException {
    server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setHttpsConfigurator(
        new HttpsConfigurator(sslContext) {
          @Override
          public void configure(HttpsParameters parameters) {
            SSLParameters sslParameters = sslContext.getDefaultSSLParameters();
            sslParameters.setNeedClientAuth(requireClientCertificate);
            parameters.setSSLParameters(sslParameters);
          }
        });
    server.createContext("/hello", exchange -> respond(exchange, 200, OK_BODY));
    server.createContext("/denied", exchange -> respond(exchange, 401, "{\"error\": \"denied\"}"));
    server.createContext(
        "/redirect",
        exchange -> {
          exchange.getResponseHeaders().add("Location", uri("/hello").toString());
          respond(exchange, 302, "");
        });
    server.start();
  }

  URI uri(String path) {
    return URI.create("https://localhost:" + server.getAddress().getPort() + path);
  }

  List<Request> requests() {
    return requests;
  }

  private void respond(HttpExchange exchange, int status, String body) throws IOException {
    X509Certificate clientCertificate = null;
    try {
      clientCertificate =
          (X509Certificate) ((HttpsExchange) exchange).getSSLSession().getPeerCertificates()[0];
    } catch (SSLPeerUnverifiedException e) {
      // The client didn't present a certificate.
    }
    requests.add(
        new Request(
            exchange.getRequestURI().getPath(),
            exchange.getRequestHeaders().getFirst("Authorization"),
            new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8),
            clientCertificate));
    byte[] responseBody = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, responseBody.length == 0 ? -1 : responseBody.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(responseBody);
    }
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
