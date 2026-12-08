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

import land.oras.ContainerRef;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@Execution(ExecutionMode.SAME_THREAD)
class BearerTokenProviderTest {

    private final ContainerRef containerRef = ContainerRef.parse("localhost:5000/library/test:latest");

    @Test
    void shouldHaveNoAuthHeader() {
        BearerTokenProvider provider = new BearerTokenProvider();
        assertNull(provider.getAuthHeader(containerRef), "No token should be returned");
    }

    @Test
    void identityShouldDependOnTheTokenValueAndNeverLeakIt() {
        BearerTokenProvider noToken = new BearerTokenProvider();
        assertEquals(AuthScheme.BEARER.name(), noToken.getIdentity(containerRef));

        BearerTokenProvider tokenA = new BearerTokenProvider("secret-token-a");
        BearerTokenProvider sameTokenA = new BearerTokenProvider("secret-token-a");
        BearerTokenProvider tokenB = new BearerTokenProvider("secret-token-b");

        assertNotEquals(noToken.getIdentity(containerRef), tokenA.getIdentity(containerRef));
        assertEquals(
                tokenA.getIdentity(containerRef),
                sameTokenA.getIdentity(containerRef),
                "Same token value should yield the same identity");
        assertNotEquals(
                tokenA.getIdentity(containerRef),
                tokenB.getIdentity(containerRef),
                "Different token values are different identities");
        assertFalse(
                tokenA.getIdentity(containerRef).contains("secret-token-a"),
                "Identity must never contain the raw token");
    }
}
