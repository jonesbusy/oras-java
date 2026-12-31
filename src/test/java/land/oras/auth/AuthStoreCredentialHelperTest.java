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

import static org.junit.jupiter.api.Assertions.*;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import land.oras.ContainerRef;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

/**
 * Test which credential helper {@link AuthStore} asks, and for which key.
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "The fake helpers are shell scripts")
class AuthStoreCredentialHelperTest {

    private static final String DOCKER_HUB_URL = "https://index.docker.io/v1/";

    @TempDir
    private Path tempDir;

    @Test
    void shouldUseDockerIoHelperWhenUrlHelperIsAlsoConfigured() throws Exception {
        createHelper("a", "docker.io");
        createHelper("b", DOCKER_HUB_URL);

        assertEquals("a@docker.io", findUsername("docker.io", """
                { "auths": {}, "credHelpers": { "docker.io": "a", "%s": "b" } }
                """.formatted(DOCKER_HUB_URL)));
    }

    @Test
    void shouldPreferDockerIoEntryOfCredentialStore() throws Exception {
        createHelper("a", "docker.io", DOCKER_HUB_URL);

        assertEquals("a@docker.io", findUsername("docker.io", """
                { "auths": {}, "credsStore": "a" }
                """));
    }

    @Test
    void shouldPreferRegistryHelperOverCredentialStore() throws Exception {
        createHelper("a", "quay.io");
        createHelper("b", "quay.io", "ghcr.io");
        String config = """
                { "auths": {}, "credHelpers": { "quay.io": "a" }, "credsStore": "b" }
                """;

        assertEquals("a@quay.io", findUsername("quay.io", config));
        assertEquals("b@ghcr.io", findUsername("ghcr.io", config));
    }

    @Test
    void shouldWarnAboutBrokenHelperWhenCredentialStoreAnswers() throws Exception {
        createHelper("a", "quay.io");
        Logger logger = (Logger) LoggerFactory.getLogger(AuthStore.class);
        ListAppender<ILoggingEvent> logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);

        try {
            assertEquals("a@quay.io", findUsername("quay.io", """
                    { "auths": {}, "credHelpers": { "quay.io": "missing" }, "credsStore": "a" }
                    """));
        } finally {
            logger.detachAppender(logs);
            logs.stop();
        }

        // Another account may be used, so this must not be silent
        assertTrue(logs.list.stream()
                .filter(event -> event.getLevel() == Level.WARN)
                .anyMatch(event -> event.getFormattedMessage().contains("docker-credential-missing")));
    }

    private String findUsername(String registry, String config) throws Exception {
        Path configFile = Files.writeString(tempDir.resolve("config.json"), config);
        try (MockedStatic<AuthStore> binaries = Mockito.mockStatic(AuthStore.class, Mockito.CALLS_REAL_METHODS)) {
            // The PATH of the JVM can't be changed, so point to the fake helpers directly
            for (String name : List.of("a", "b", "missing")) {
                binaries.when(() -> AuthStore.credentialHelperBinaryName(name))
                        .thenReturn(helperPath(name).toString());
            }
            AuthStore.Credential credential =
                    AuthStore.newStore(List.of(configFile)).get(ContainerRef.parse(registry + "/foo/bar"));
            assertNotNull(credential);
            return credential.username();
        }
    }

    /**
     * Create a helper that answers for the given keys with the user "name@key" and fails for any other key.
     */
    private void createHelper(String name, String... keys) throws Exception {
        Path helper = Files.writeString(helperPath(name), """
                #!/bin/sh
                key=$(cat)
                case " %s " in
                    *" $key "*) echo "{\\"ServerURL\\": \\"$key\\", \\"Username\\": \\"%s@$key\\", \\"Secret\\": \\"password\\"}" ;;
                    *) echo "credentials not found"; exit 1 ;;
                esac
                """.formatted(String.join(" ", keys), name));
        assertTrue(helper.toFile().setExecutable(true));
    }

    private Path helperPath(String name) {
        return tempDir.resolve("docker-credential-" + name);
    }
}
