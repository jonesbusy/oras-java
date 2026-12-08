/*-
 * =LICENSE=
 * ORAS Java SDK
 * ===
 * Copyright (C) 2024 - 2026 ORAS
 * ===
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * =LICENSEEND=
 */

package land.oras.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import land.oras.ContainerRef;
import land.oras.EnvironmentLock;
import land.oras.auth.AuthStore.Credential;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
@Execution(ExecutionMode.CONCURRENT)
@ResourceLock(providers = EnvironmentLock.class)
class AuthStoreAuthenticationProviderTest {

    @Mock
    private AuthStore mockAuthStore;

    public static final String REGISTRY = "localhost:5000";

    @Test
    void testGetAuthHeader() throws Exception {
        // Mock valid credentials for the server address
        Credential credential = new Credential("testUser", "testPassword");
        doReturn(credential).when(mockAuthStore).get(any(ContainerRef.class));

        // Create the authentication provider
        AuthStoreAuthenticationProvider authProvider = new AuthStoreAuthenticationProvider(mockAuthStore);

        // Verify that the getAuthHeader method returns the expected Basic Auth header
        String authHeader = authProvider.getAuthHeader(ContainerRef.parse("%s/%s".formatted(REGISTRY, "alpine")));
        String expectedAuthString = "testUser:testPassword";
        String expectedEncodedAuth =
                "Basic " + Base64.getEncoder().encodeToString(expectedAuthString.getBytes(StandardCharsets.UTF_8));

        assertEquals(expectedEncodedAuth, authHeader);
    }

    @Test
    void testGetNullAuthHeader() throws Exception {

        // No credentials
        doReturn(null).when(mockAuthStore).get(any(ContainerRef.class));

        // Create the authentication provider
        AuthStoreAuthenticationProvider authProvider = new AuthStoreAuthenticationProvider(mockAuthStore);

        // Verify that the getAuthHeader method returns the expected Basic Auth header
        String authHeader = authProvider.getAuthHeader(ContainerRef.parse("%s/%s".formatted(REGISTRY, "alpine")));
        String expectedAuthString = "testUser:testPassword";
        String expectedEncodedAuth =
                "Basic " + Base64.getEncoder().encodeToString(expectedAuthString.getBytes(StandardCharsets.UTF_8));

        assertNull(authHeader, "Auth header should be null");
    }

    @Test
    void testDefaultLocation() {
        new AuthStoreAuthenticationProvider();
    }

    @Test
    void identityShouldFollowTheResolvedCredentialPerRegistry() {
        ContainerRef alpine = ContainerRef.parse("%s/%s".formatted(REGISTRY, "alpine"));
        ContainerRef busybox = ContainerRef.parse("%s/%s".formatted(REGISTRY, "busybox"));

        doReturn(new Credential("alice", "alice-pass")).when(mockAuthStore).get(alpine);
        doReturn(new Credential("bob", "bob-pass")).when(mockAuthStore).get(busybox);

        AuthStoreAuthenticationProvider authProvider = new AuthStoreAuthenticationProvider(mockAuthStore);

        assertNotEquals(authProvider.getIdentity(alpine), authProvider.getIdentity(busybox));
        assertEquals(
                new UsernamePasswordProvider("alice", "alice-pass").getIdentity(alpine),
                authProvider.getIdentity(alpine),
                "Stored credential should resolve to the same identity as the equivalent static provider");
        assertEquals(
                new UsernamePasswordProvider("bob", "bob-pass").getIdentity(busybox),
                authProvider.getIdentity(busybox));
    }

    @Test
    void identityShouldDifferForStoredCredentialsSharingAUsername() {
        ContainerRef alpine = ContainerRef.parse("%s/%s".formatted(REGISTRY, "alpine"));
        ContainerRef busybox = ContainerRef.parse("%s/%s".formatted(REGISTRY, "busybox"));

        doReturn(new Credential("AWS", "token-1")).when(mockAuthStore).get(alpine);
        doReturn(new Credential("AWS", "token-2")).when(mockAuthStore).get(busybox);

        AuthStoreAuthenticationProvider authProvider = new AuthStoreAuthenticationProvider(mockAuthStore);

        assertNotEquals(
                authProvider.getIdentity(alpine),
                authProvider.getIdentity(busybox),
                "Same username with a different password is a different identity");
        assertFalse(authProvider.getIdentity(alpine).contains("token-1"), "Identity must never contain the password");
    }

    @Test
    void identityShouldFallBackToAnonymousWhenNoCredentialIsStored() {
        doReturn(null).when(mockAuthStore).get(any(ContainerRef.class));

        AuthStoreAuthenticationProvider authProvider = new AuthStoreAuthenticationProvider(mockAuthStore);

        assertEquals(
                AuthScheme.BASIC.name(),
                authProvider.getIdentity(ContainerRef.parse("%s/%s".formatted(REGISTRY, "alpine"))));
    }
}
