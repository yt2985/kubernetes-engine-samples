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

// [START gke_security_agent_identity_storage_bound_token_java]
import com.google.storage.v2.BucketName;
import com.google.storage.v2.ReadObjectRequest;
import com.google.storage.v2.ReadObjectResponse;
import com.google.storage.v2.StorageClient;
import java.io.ByteArrayOutputStream;
import java.io.IOException;

public class ReadObjectWithBoundToken {

  /**
   * Reads a Cloud Storage object by using an access token that's bound to the Pod's agent identity
   * certificate.
   *
   * <p>The generated Cloud Storage client ({@code StorageClient}, which uses gRPC) gets bound
   * access tokens from Application Default Credentials, connects to the Cloud Storage mTLS endpoint
   * ({@code storage.mtls.googleapis.com}), and presents the Pod's certificate.
   *
   * @param bucketName the name of the bucket, such as {@code BUCKET_NAME}
   * @param objectName the name of the object, such as {@code OBJECT_NAME}
   * @return the content of the object
   */
  public static byte[] readObject(String bucketName, String objectName) throws IOException {
    // Create the client once and reuse it for multiple requests. Close the client when you're done.
    try (StorageClient storageClient = StorageClient.create()) {
      ReadObjectRequest request =
          ReadObjectRequest.newBuilder()
              // The "_" project works for any bucket, because bucket names are globally unique.
              .setBucket(BucketName.format("_", bucketName))
              .setObject(objectName)
              .build();
      ByteArrayOutputStream content = new ByteArrayOutputStream();
      for (ReadObjectResponse response : storageClient.readObjectCallable().call(request)) {
        response.getChecksummedData().getContent().writeTo(content);
      }
      return content.toByteArray();
    }
  }
}
// [END gke_security_agent_identity_storage_bound_token_java]
