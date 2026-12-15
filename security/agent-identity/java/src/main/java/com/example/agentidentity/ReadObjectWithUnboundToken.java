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

// [START gke_security_agent_identity_storage_unbound_token_java]
import com.google.cloud.storage.BlobId;
import com.google.cloud.storage.Storage;
import com.google.cloud.storage.StorageOptions;

public class ReadObjectWithUnboundToken {

  /**
   * Reads a Cloud Storage object by using an unbound access token.
   *
   * <p>Set the {@code GOOGLE_API_ENABLE_RUNTIME_BOUND_TOKEN} environment variable to {@code false}
   * in your Pod specification. Application Default Credentials then gets unbound access tokens,
   * which the default Cloud Storage client can use without mTLS.
   *
   * @param bucketName the name of the bucket, such as {@code BUCKET_NAME}
   * @param objectName the name of the object, such as {@code OBJECT_NAME}
   * @return the content of the object
   */
  public static byte[] readObject(String bucketName, String objectName) throws Exception {
    // Create the client once and reuse it for multiple requests. Close the client when you're done.
    try (Storage storage = StorageOptions.getDefaultInstance().getService()) {
      return storage.readAllBytes(BlobId.of(bucketName, objectName));
    }
  }
}
// [END gke_security_agent_identity_storage_unbound_token_java]
