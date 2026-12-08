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

import land.oras.ContainerRef;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

@Execution(ExecutionMode.CONCURRENT)
class AuthProviderTest {

    private final ContainerRef registry = ContainerRef.parse("localhost:5000/foo/bar");

    /**
     * A provider implemented outside the SDK that does not override {@link AuthProvider#getIdentity(ContainerRef)}.
     */
    private record CustomProvider(@Nullable String header) implements AuthProvider {
        @Override
        public @Nullable String getAuthHeader(ContainerRef registry) {
            return header;
        }

        @Override
        public AuthScheme getAuthScheme() {
            return AuthScheme.BASIC;
        }
    }

    @Test
    void defaultIdentityShouldDifferForCustomProvidersWithDifferentCredentials() {
        AuthProvider tenantA = new CustomProvider("Basic dGVuYW50LWE6c2VjcmV0");
        AuthProvider sameAsTenantA = new CustomProvider("Basic dGVuYW50LWE6c2VjcmV0");
        AuthProvider tenantB = new CustomProvider("Basic dGVuYW50LWI6c2VjcmV0");

        assertNotEquals(
                tenantA.getIdentity(registry),
                tenantB.getIdentity(registry),
                "Custom providers sending different credentials must have different identities");
        assertEquals(
                tenantA.getIdentity(registry),
                sameAsTenantA.getIdentity(registry),
                "Custom providers sending the same credential should share an identity");
        assertFalse(
                tenantA.getIdentity(registry).contains("dGVuYW50LWE6c2VjcmV0"),
                "Identity must never contain the raw auth header");
    }

    @Test
    void defaultIdentityShouldBeTheSchemeWhenNoHeaderIsSent() {
        assertEquals(AuthScheme.BASIC.name(), new CustomProvider(null).getIdentity(registry));
    }
}
