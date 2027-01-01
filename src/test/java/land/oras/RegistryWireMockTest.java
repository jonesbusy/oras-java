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

package land.oras;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.github.tomakehurst.wiremock.stubbing.Scenario;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import land.oras.auth.AuthStore;
import land.oras.auth.AuthStoreAuthenticationProvider;
import land.oras.auth.BearerTokenProvider;
import land.oras.auth.HttpClient;
import land.oras.auth.NoAuthProvider;
import land.oras.auth.RegistriesConf;
import land.oras.auth.Scopes;
import land.oras.auth.UsernamePasswordProvider;
import land.oras.exception.OrasException;
import land.oras.utils.Const;
import land.oras.utils.ExtractionLimits;
import land.oras.utils.JsonUtils;
import land.oras.utils.SupportedAlgorithm;
import land.oras.utils.TlsUtils;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@WireMockTest
@Execution(ExecutionMode.SAME_THREAD)
@ResourceLock(providers = EnvironmentLock.class)
class RegistryWireMockTest {

    private final UsernamePasswordProvider authProvider = new UsernamePasswordProvider("myuser", "mypass");

    private static final String REFERRERS_SUBJECT_DIGEST =
            "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

    private static final String REFERRERS_FALLBACK_TAG_PATH = "/v2/library/artifact-text/manifests/"
            + "sha256-44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

    @TempDir
    private Path configDir;

    @TempDir
    private static Path homeDir1;

    @TempDir
    private static Path homeDir2;

    @TempDir
    private static Path homeDir3;

    @TempDir
    private static Path homeDir4;

    @TempDir
    private static Path homeDir5;

    @TempDir
    private static Path homeDir6;

    @Test
    void shouldPassBearerTokenWithExternalRequestedToken(WireMockRuntimeInfo wmRuntimeInfo) {
        Registry registry = Registry.Builder.builder()
                .insecure()
                .withAuthToken("insecure-token")
                .build();

        // Ensure WireMock accept only our token
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text/tags/list"))
                .withHeader("Authorization", equalTo("Bearer insecure-token"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest", "0.1.1"))))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text/tags/list"))
                .withHeader("Authorization", equalTo("Bearer invalid-token"))
                .willReturn(WireMock.unauthorized()));

        registry.getTags(ContainerRef.parse("%s/library/artifact-text"
                .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))));

        // Ensure it fail with invalid token
        final Registry newRegistry = registry.withAuthToken("invalid-token");
        OrasException e = assertThrows(
                OrasException.class,
                () -> newRegistry.getTags(ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))));
        assertEquals(401, e.getStatusCode());
    }

    @Test
    void shouldFailToGetManifestOn403(WireMockRuntimeInfo wmRuntimeInfo) {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();

        // Return 403 on getting manifest
        wireMock.register(WireMock.head(WireMock.urlEqualTo("/v2/library/some-artifact/manifests/latest"))
                .willReturn(WireMock.forbidden().withBody("Forbidden")));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/some-artifact:latest".formatted(wmRuntimeInfo.getHttpPort()));
        OrasException exception = assertThrows(OrasException.class, () -> registry.getManifest(containerRef));
        assertEquals(403, exception.getStatusCode());
    }

    @Test
    void shouldRedirectWhenDownloadingBlob(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/artifact-text/blobs/%s".formatted(digest)))
                .willReturn(WireMock.temporaryRedirect("http://localhost:%d/v2/library/artifact-text/blobs/sha256:other"
                        .formatted(wmRuntimeInfo.getHttpPort()))));

        // Return blob on new location
        wireMock.register(head(WireMock.urlEqualTo("/v2/library/artifact-text/blobs/%s".formatted(digest)))
                .willReturn(WireMock.ok()));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text/blobs/sha256:other"))
                .willReturn(
                        WireMock.ok().withBody("blob-data").withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/artifact-text".formatted(wmRuntimeInfo.getHttpPort()));
        byte[] blob = registry.getBlob(containerRef.withDigest(digest));
        assertEquals("blob-data", new String(blob));
    }

    @Test
    void mountBlobShouldReturnFalseOn202(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();

        // Return location without domain when pushing blob
        wireMock.register(WireMock.post(WireMock.urlPathMatching("/.*"))
                .willReturn(WireMock.status(202).withHeader("Location", "/foobar")));

        // Push is on foobar
        wireMock.register(WireMock.put(WireMock.urlPathMatching("/foobar.*")).willReturn(WireMock.status(201)));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse(
                "%s/test@sha512:12345".formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")));
        assertFalse(registry.mountBlob(containerRef, containerRef), "Mount blob should return false");
    }

    @Test
    void shouldRedirectWhenPushingBlob(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();

        // Return location without domain when pushing blob
        wireMock.register(head(WireMock.urlPathMatching("/v2/library/artifact-redirect/blobs/.*"))
                .willReturn(WireMock.status(404)));
        wireMock.register(WireMock.post(WireMock.urlPathMatching("/v2/library/artifact-redirect/blobs/uploads/.*"))
                .willReturn(WireMock.status(202).withHeader("Location", "/foobar")));

        // Push is on foobar
        wireMock.register(WireMock.put(WireMock.urlPathMatching("/foobar.*")).willReturn(WireMock.status(201)));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse(
                "localhost:%d/library/artifact-redirect@sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
                        .formatted(wmRuntimeInfo.getHttpPort()));
        registry.pushBlob(containerRef, "hello".getBytes());

        // Via file
        Path testFile = configDir.resolve("test-data.temp");
        Files.writeString(testFile, "Test Content");
        registry.pushBlob(containerRef, testFile);
    }

    @Test
    void shouldNotSendAuthHeaderOnRedirectToDifferentDomain(WireMockRuntimeInfo wmRuntimeInfo) {
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Setup second WireMock instance on a different port
        WireMockServer redirectTarget =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        redirectTarget.start();

        try {
            String redirectUrl = "http://localhost:%d/v2/other/blobs/sha256:other".formatted(redirectTarget.port());

            WireMock mainMock = wmRuntimeInfo.getWireMock();

            // Main mock responds with redirect to different domain
            mainMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/artifact/blobs/%s".formatted(digest)))
                    .willReturn(WireMock.temporaryRedirect(redirectUrl)));

            // Secondary server returns blob, we inspect headers here
            redirectTarget.stubFor(WireMock.get(WireMock.urlEqualTo("/v2/other/blobs/sha256:other"))
                    .willReturn(WireMock.ok()
                            .withBody("blob-data")
                            .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

            redirectTarget.stubFor(WireMock.head(WireMock.urlEqualTo("/v2/other/blobs/sha256:other"))
                    .willReturn(WireMock.ok()));

            // Registry setup with auth that would inject an Authorization header
            Registry registry = Registry.Builder.builder()
                    .withAuthProvider(authProvider)
                    .withInsecure(true)
                    .build();

            ContainerRef containerRef =
                    ContainerRef.parse("localhost:%d/library/artifact".formatted(wmRuntimeInfo.getHttpPort()));
            byte[] blob = registry.getBlob(containerRef.withDigest(digest));

            assertEquals("blob-data", new String(blob));

            // Assert Authorization header was not sent to the redirect target
            redirectTarget.verify(
                    1,
                    WireMock.getRequestedFor(WireMock.urlEqualTo("/v2/other/blobs/sha256:other"))
                            .withoutHeader("Authorization"));
        } finally {
            redirectTarget.stop();
        }
    }

    @Test
    void shouldResolveRelativeBlobUploadLocation(WireMockRuntimeInfo info) {
        WireMock server = info.getWireMock();
        String uploads = "/v2/library/test/blobs/uploads/";
        server.register(head(urlPathMatching("/v2/library/test/blobs/.*")).willReturn(WireMock.notFound()));
        server.register(post(WireMock.urlPathEqualTo(uploads))
                .willReturn(WireMock.status(202).withHeader("Location", "session")));
        server.register(WireMock.put(WireMock.urlPathEqualTo(uploads + "session"))
                .withQueryParam("digest", WireMock.matching("sha256:.*"))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder().withInsecure(true).build();
        registry.pushBlob(ContainerRef.parse("localhost:" + info.getHttpPort() + "/library/test"), new byte[] {1});
    }

    @Test
    void shouldResolveEachPatchLocationAgainstCurrentSession(WireMockRuntimeInfo info) throws IOException {
        WireMock server = info.getWireMock();
        String uploads = "/v2/library/test/blobs/uploads/";
        server.register(head(urlPathMatching("/v2/library/test/blobs/.*")).willReturn(WireMock.notFound()));
        server.register(post(WireMock.urlPathEqualTo(uploads))
                .willReturn(WireMock.status(202).withHeader("Location", "sessions/first")));
        server.register(WireMock.patch(WireMock.urlEqualTo(uploads + "sessions/first"))
                .willReturn(WireMock.status(202).withHeader("Location", "second")));
        server.register(WireMock.patch(WireMock.urlEqualTo(uploads + "sessions/second"))
                .willReturn(WireMock.status(202).withHeader("Location", "?state=done")));
        server.register(WireMock.put(WireMock.urlPathEqualTo(uploads + "sessions/second"))
                .withQueryParam("state", WireMock.equalTo("done"))
                .withQueryParam("digest", WireMock.matching("sha256:.*"))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder().withInsecure(true).build();
        Path blob = Files.writeString(configDir.resolve("relative-upload.txt"), "abcd");
        registry.pushBlobChunked(ContainerRef.parse("localhost:" + info.getHttpPort() + "/library/test"), blob, 2L);
    }

    @Test
    void shouldRejectForeignBlobUploadLocation(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        WireMockServer foreignUpload =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        foreignUpload.start();

        try {
            wireMock.register(WireMock.head(WireMock.urlPathMatching("/v2/library/foreign-upload/blobs/.*"))
                    .willReturn(WireMock.notFound()));
            wireMock.register(WireMock.post(WireMock.urlPathMatching("/v2/library/foreign-upload/blobs/uploads/.*"))
                    .willReturn(WireMock.aResponse()
                            .withStatus(202)
                            .withHeader(
                                    Const.LOCATION_HEADER,
                                    "http://127.0.0.1:%d/upload".formatted(foreignUpload.port()))));
            foreignUpload.stubFor(
                    WireMock.put(WireMock.urlPathEqualTo("/upload")).willReturn(WireMock.created()));

            Registry registry = Registry.Builder.builder()
                    .withAuthProvider(authProvider)
                    .withInsecure(true)
                    .build();
            ContainerRef ref = ContainerRef.parse("%s/library/foreign-upload"
                    .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")));

            assertAll(
                    () -> assertThrows(OrasException.class, () -> registry.pushBlob(ref, "payload".getBytes())),
                    () -> foreignUpload.verify(
                            0,
                            WireMock.putRequestedFor(WireMock.urlPathEqualTo("/upload"))
                                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+"))));
        } finally {
            foreignUpload.stop();
        }
    }

    /**
     * A secure registry whose prefix rewrite points to an insecure location switches to HTTP for the rewritten
     * registry, which must receive the streamed blob
     */
    @Test
    void shouldPushStreamedBlobToPrefixRewrittenInsecureRegistry(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String host = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        byte[] data = "streamed-rewritten".getBytes(StandardCharsets.UTF_8);
        String digest = SupportedAlgorithm.SHA256.digest(data);
        String uploads = "/v2/other/stream-rewrite/blobs/uploads/";

        wireMock.register(WireMock.head(WireMock.urlPathEqualTo("/v2/other/stream-rewrite/blobs/%s".formatted(digest)))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.post(WireMock.urlPathEqualTo(uploads))
                .willReturn(
                        WireMock.aResponse().withStatus(202).withHeader(Const.LOCATION_HEADER, uploads + "session")));
        wireMock.register(
                WireMock.put(WireMock.urlPathEqualTo(uploads + "session")).willReturn(WireMock.created()));

        Path conf = configDir.resolve("stream-rewrite-registries.conf");
        // language=toml
        Files.writeString(conf, """
                [[registry]]
                prefix = "localhost:59997/team"
                location = "%s/other"

                [[registry]]
                location = "%s"
                insecure = true
                """.formatted(host, host));
        Registry registry = Registry.Builder.builder()
                .withRegistriesConf(RegistriesConf.newConf(List.of(conf)))
                .build();
        ContainerRef ref = ContainerRef.parse("localhost:59997/team/stream-rewrite@%s".formatted(digest));

        Layer layer = registry.pushBlob(ref, data.length, () -> new ByteArrayInputStream(data), Map.of());

        assertEquals(digest, layer.getDigest());
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(uploads + "session"))
                .withQueryParam("digest", WireMock.equalTo(digest)));
    }

    @Test
    void shouldRejectForeignChunkedPatchLocation(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        WireMockServer foreignUpload =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        foreignUpload.start();

        try {
            String repo = "foreign-chunked-upload";
            wireMock.register(WireMock.head(WireMock.urlPathMatching("/v2/library/%s/blobs/.*".formatted(repo)))
                    .willReturn(WireMock.notFound()));
            wireMock.register(WireMock.post(WireMock.urlPathEqualTo("/v2/library/%s/blobs/uploads/".formatted(repo)))
                    .willReturn(WireMock.aResponse().withStatus(202).withHeader(Const.LOCATION_HEADER, "/session")));
            wireMock.register(WireMock.patch(WireMock.urlPathEqualTo("/session"))
                    .willReturn(WireMock.aResponse()
                            .withStatus(202)
                            .withHeader(
                                    Const.LOCATION_HEADER,
                                    "http://127.0.0.1:%d/upload".formatted(foreignUpload.port()))));
            foreignUpload.stubFor(
                    WireMock.patch(WireMock.urlPathEqualTo("/upload")).willReturn(WireMock.status(202)));
            foreignUpload.stubFor(
                    WireMock.put(WireMock.urlPathEqualTo("/upload")).willReturn(WireMock.created()));

            Registry registry = Registry.Builder.builder()
                    .withAuthProvider(authProvider)
                    .withInsecure(true)
                    .build();
            ContainerRef ref = ContainerRef.parse(
                    "%s/library/%s".formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""), repo));
            Path blob = configDir.resolve("foreign-chunked-upload.txt");
            Files.writeString(blob, "payload");

            assertAll(
                    () -> assertThrows(OrasException.class, () -> registry.pushBlobChunked(ref, blob, 2L)),
                    () -> foreignUpload.verify(
                            0,
                            WireMock.anyRequestedFor(WireMock.anyUrl())
                                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+"))));
        } finally {
            foreignUpload.stop();
        }
    }

    @Test
    void shouldSendBasicCredentialsOnlyAfterChallenge(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repo = "basic-auth-challenge";
        String path = "/v2/library/%s/tags/list".formatted(repo);
        String basic = "Basic bXl1c2VyOm15cGFzcw==";
        wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                .atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags(repo, List.of("latest"))))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                .atPriority(2)
                .willReturn(
                        WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, "Basic realm=\"registry\"")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse(
                "%s/library/%s".formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""), repo));

        assertEquals(List.of("latest"), registry.getTags(ref).tags());
        wireMock.verify(
                1, WireMock.getRequestedFor(WireMock.urlEqualTo(path)).withoutHeader(Const.AUTHORIZATION_HEADER));
        wireMock.verify(
                1,
                WireMock.getRequestedFor(WireMock.urlEqualTo(path))
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic)));
    }

    @Test
    void shouldNotForwardCredentialsToForeignUploadTokenRealm(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMockServer foreignUpload =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        WireMockServer foreignToken =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        foreignUpload.start();
        foreignToken.start();

        try {
            String realm = "http://localhost:%d/token".formatted(foreignToken.port());
            String challenge =
                    "Bearer realm=\"%s\",service=\"foreign\",scope=\"repository:library/foreign-upload-token:push\""
                            .formatted(realm);
            foreignUpload.stubFor(WireMock.put(WireMock.urlPathEqualTo("/upload"))
                    .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, challenge)));
            foreignToken.stubFor(WireMock.get(WireMock.urlPathEqualTo("/token"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(new HttpClient.TokenResponse(
                            "foreign-token", null, "foreign", 300, ZonedDateTime.now())))));

            ContainerRef ref = ContainerRef.parse(
                    "127.0.0.1:%d/library/foreign-upload-token".formatted(wmRuntimeInfo.getHttpPort()));
            HttpClient client = HttpClient.Builder.builder().build();

            try {
                client.put(
                        URI.create("http://localhost:%d/upload".formatted(foreignUpload.port())),
                        new byte[0],
                        Map.of(),
                        Scopes.of(ref),
                        authProvider);
            } catch (OrasException ignored) {
                // Rejecting the foreign challenge is also a safe outcome
            }
            assertAll(
                    () -> foreignUpload.verify(
                            0,
                            WireMock.putRequestedFor(WireMock.urlPathEqualTo("/upload"))
                                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+"))),
                    () -> foreignToken.verify(
                            0,
                            WireMock.getRequestedFor(WireMock.urlPathEqualTo("/token"))
                                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+"))));
        } finally {
            foreignUpload.stop();
            foreignToken.stop();
        }
    }

    @Test
    void shouldNotForwardRegistryBearerTokenToCrossHostRealm(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        WireMockServer foreignToken =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        foreignToken.start();

        try {
            String repo = "cross-host-bearer-realm";
            String path = "/v2/library/%s/tags/list".formatted(repo);
            String realm = "http://localhost:%d/token".formatted(foreignToken.port());
            String challenge = "Bearer realm=\"%s\",service=\"registry\",scope=\"repository:library/%s:pull\""
                    .formatted(realm, repo);

            wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                    .inScenario("cross-host bearer realm")
                    .whenScenarioStateIs(Scenario.STARTED)
                    .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, challenge))
                    .willSetStateTo("token issued"));
            wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                    .inScenario("cross-host bearer realm")
                    .whenScenarioStateIs("token issued")
                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo("Bearer realm-token"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags(repo, List.of("latest"))))));
            foreignToken.stubFor(WireMock.get(WireMock.urlPathEqualTo("/token"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(
                            new HttpClient.TokenResponse("realm-token", null, "registry", 300, ZonedDateTime.now())))));

            Registry registry = Registry.Builder.builder()
                    .withAuthProvider(new BearerTokenProvider("resource-token"))
                    .withInsecure(true)
                    .build();
            ContainerRef ref =
                    ContainerRef.parse("127.0.0.1:%d/library/%s".formatted(wmRuntimeInfo.getHttpPort(), repo));

            assertEquals(List.of("latest"), registry.getTags(ref).tags());
            foreignToken.verify(
                    1,
                    WireMock.getRequestedFor(WireMock.urlPathEqualTo("/token"))
                            .withoutHeader(Const.AUTHORIZATION_HEADER));
        } finally {
            foreignToken.stop();
        }
    }

    @Test
    void shouldNotForwardCredentialsToLoopbackRegistryRealm(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        WireMockServer foreignToken =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        foreignToken.start();

        try {
            String repo = "loopback-registry-realm";
            String path = "/v2/library/%s/tags/list".formatted(repo);
            String realm = "http://127.0.0.1:%d/token".formatted(foreignToken.port());
            String challenge = "Bearer realm=\"%s\",service=\"registry\",scope=\"repository:library/%s:pull\""
                    .formatted(realm, repo);

            wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                    .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, challenge)));
            foreignToken.stubFor(WireMock.get(WireMock.urlPathEqualTo("/token")).willReturn(WireMock.ok()));

            Registry registry = Registry.Builder.builder()
                    .withAuthProvider(authProvider)
                    .withInsecure(true)
                    .build();
            ContainerRef ref = ContainerRef.parse(
                    "%s/library/%s".formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""), repo));

            try {
                registry.getTags(ref);
            } catch (OrasException ignored) {
                // Rejecting the unsafe realm is also a safe outcome
            }
            assertAll(
                    () -> wireMock.verify(1, WireMock.getRequestedFor(WireMock.urlEqualTo(path))),
                    () -> foreignToken.verify(
                            0,
                            WireMock.getRequestedFor(WireMock.urlPathEqualTo("/token"))
                                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+"))));
        } finally {
            foreignToken.stop();
        }
    }

    /**
     * Two credentials with the same username but different passwords (e.g. ECR "AWS", ACR
     * "00000000-0000-0000-0000-000000000000", GCR "_json_key") must never share cached bearer tokens.
     */
    @Test
    void shouldNotReuseTokenAcrossCredentialsSharingAUsername(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repo = "same-username-token-isolation";
        String tagsPath = "/v2/library/%s/tags/list".formatted(repo);
        String challenge =
                "Bearer realm=\"http://localhost:%d/token\",service=\"localhost\",scope=\"repository:library/%s:pull\""
                        .formatted(wmRuntimeInfo.getHttpPort(), repo);

        // Each token only grants access to its own view
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(tagsPath))
                .atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, equalTo("Bearer token-a"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags(repo, List.of("from-a"))))));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(tagsPath))
                .atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, equalTo("Bearer token-b"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags(repo, List.of("from-b"))))));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(tagsPath))
                .atPriority(5)
                .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, challenge)));

        // The token endpoint mints a distinct token per credential
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/token"))
                .withHeader(Const.AUTHORIZATION_HEADER, equalTo(basic("ci", "pass-a")))
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse("token-a", null, null, 300, ZonedDateTime.now())))));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/token"))
                .withHeader(Const.AUTHORIZATION_HEADER, equalTo(basic("ci", "pass-b")))
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse("token-b", null, null, 300, ZonedDateTime.now())))));

        ContainerRef ref = ContainerRef.parse("localhost:%d/library/%s".formatted(wmRuntimeInfo.getHttpPort(), repo));
        Registry registryA = Registry.Builder.builder()
                .withAuthProvider(new UsernamePasswordProvider("ci", "pass-a"))
                .withInsecure(true)
                .build();
        Registry registryB = Registry.Builder.builder()
                .withAuthProvider(new UsernamePasswordProvider("ci", "pass-b"))
                .withInsecure(true)
                .build();

        assertEquals(List.of("from-a"), registryA.getTags(ref).tags());
        assertEquals(
                List.of("from-b"),
                registryB.getTags(ref).tags(),
                "Registry B must not be served the token minted for registry A's credential");
        wireMock.verify(
                1,
                WireMock.getRequestedFor(WireMock.urlPathEqualTo("/token"))
                        .withHeader(Const.AUTHORIZATION_HEADER, equalTo(basic("ci", "pass-b"))));
        // Only registry A ever presents token A
        wireMock.verify(
                1,
                WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagsPath))
                        .withHeader(Const.AUTHORIZATION_HEADER, equalTo("Bearer token-a")));
    }

    private static String basic(String username, String password) {
        return "Basic "
                + Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldNotForwardParentCredentialsToInsecureMirror(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {

        String mirrorHost = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // The "original" registry (localhost:59998) is down and has an insecure mirror pointing at the
        // WireMock server. The parent registry is configured with static basic-auth credentials — those
        // credentials must NOT be forwarded to the mirror over plaintext HTTP.
        // language=toml
        String config = """
                [[registry]]
                prefix = "localhost:59998"
                location = "localhost:59998"

                [[registry.mirror]]
                location = "%s"
                insecure = true
                """.formatted(mirrorHost);
        TestUtils.createRegistriesConfFile(homeDir4, config);

        // language=json
        String manifestJson = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
                "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
                "layers":[]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String manifestPath = "/v2/library/cred-mirror/manifests/v1";
        wireMock.register(WireMock.head(WireMock.urlEqualTo(manifestPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(manifestPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withBody(manifestJson)));

        TestUtils.withHome(homeDir4, () -> {
            Registry registry =
                    Registry.Builder.builder().withAuthProvider(authProvider).build();
            ContainerRef ref = ContainerRef.parse("localhost:59998/library/cred-mirror:v1");
            Manifest manifest = registry.getManifest(ref);
            assertNotNull(manifest, "Manifest should be fetched via the mirror");
        });

        // The mirror must have been contacted without the parent registry's Authorization header.
        wireMock.verifyThat(
                WireMock.getRequestedFor(WireMock.urlEqualTo(manifestPath)).withoutHeader(Const.AUTHORIZATION_HEADER));
        wireMock.verifyThat(
                WireMock.headRequestedFor(WireMock.urlEqualTo(manifestPath)).withoutHeader(Const.AUTHORIZATION_HEADER));
    }

    @Test
    void shouldListTags(WireMockRuntimeInfo wmRuntimeInfo) {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text/tags/list"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest", "0.1.1"))))));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        // Test
        List<String> tags = registry.getTags(ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))))
                .tags();

        // Assert
        assertEquals(2, tags.size());
        assertEquals("latest", tags.get(0));
        assertEquals("0.1.1", tags.get(1));
    }

    @Test
    void shouldListTagsWithLimit(WireMockRuntimeInfo wmRuntimeInfo) {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text/tags/list?n=1"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest"))))));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        // Test
        List<String> tags = registry.getTags(
                        ContainerRef.parse("%s/library/artifact-text"
                                .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))),
                        1,
                        null)
                .tags();

        // Assert
        assertEquals(1, tags.size());
        assertEquals("latest", tags.get(0));
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldListTagsWithConfig(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {

        String registryAsString = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // language=toml
        String config = """
            [[registry]]
            location = "%s"
            insecure = true
            """.formatted(registryAsString);
        TestUtils.createRegistriesConfFile(homeDir1, config);

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text-with-confg/tags/list"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest", "0.1.1"))))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text-with-confg/tags/list?n=1"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest"))))
                        .withHeader(
                                "Link",
                                "</v2/library/artifact-text-with-confg/tags/list?n=1&last=latest>; rel=\"next\"")));
        wireMock.register(
                WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text-with-confg/tags/list?n=1&last=latest"))
                        .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("0.1.1"))))));

        TestUtils.withHome(homeDir1, () -> {
            // Don't see insecure flag
            Registry registry =
                    Registry.Builder.builder().withAuthProvider(authProvider).build();
            List<String> tags = registry.getTags(
                            ContainerRef.parse("%s/library/artifact-text-with-confg".formatted(registryAsString)))
                    .tags();
            assertEquals(2, tags.size());
            assertEquals("latest", tags.get(0));
            assertEquals("0.1.1", tags.get(1));

            // With limit, n and last must be kept when switching to the insecure transport
            Tags page = registry.getTags(
                    ContainerRef.parse("%s/library/artifact-text-with-confg".formatted(registryAsString)), 1, null);
            assertEquals(List.of("latest"), page.tags());
            assertEquals("latest", page.last());
            assertEquals(1, page.n());

            page = registry.getTags(
                    ContainerRef.parse("%s/library/artifact-text-with-confg".formatted(registryAsString)),
                    1,
                    page.last());
            assertEquals(List.of("0.1.1"), page.tags());
            assertNull(page.last());

            // n <= 0 means no limit, so n is not sent
            page = registry.getTags(
                    ContainerRef.parse("%s/library/artifact-text-with-confg".formatted(registryAsString)), 0, null);
            assertEquals(List.of("latest", "0.1.1"), page.tags());
        });
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldListTagsWithSecureConfig() throws Exception {

        // HTTPS-only server with a certificate signed by a test CA
        KeyPair caKeyPair = TlsUtils.generateKeyPair();
        X509Certificate caCert = TlsUtils.generateCaCertificate("test-wiremock-ca", caKeyPair);
        KeyPair serverKeyPair = TlsUtils.generateKeyPair();
        X509Certificate serverCert =
                TlsUtils.generateSignedCertificate("localhost", serverKeyPair, caCert, caKeyPair.getPrivate());
        Path keyStore = configDir.resolve("wiremock.p12");
        TlsUtils.writeKeyStore(keyStore, "password", serverKeyPair.getPrivate(), serverCert, caCert);
        WireMockServer secureServer = new WireMockServer(WireMockConfiguration.options()
                .httpDisabled(true)
                .dynamicHttpsPort()
                .keystorePath(keyStore.toString())
                .keystoreType("PKCS12")
                .keystorePassword("password")
                .keyManagerPassword("password"));
        secureServer.start();

        try {
            String registryAsString = "localhost:%d".formatted(secureServer.httpsPort());

            // language=toml
            String config = """
                [[registry]]
                location = "%s"
                insecure = false
                """.formatted(registryAsString);
            TestUtils.createRegistriesConfFile(homeDir5, config);

            String tagsPath = "/v2/library/artifact-text-with-secure-config/tags/list";
            secureServer.stubFor(WireMock.get(WireMock.urlEqualTo(tagsPath))
                    .willReturn(
                            WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest", "0.1.1"))))));
            secureServer.stubFor(WireMock.get(WireMock.urlEqualTo(tagsPath + "?n=1"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("latest"))))
                            .withHeader("Link", "<%s?n=1&last=latest>; rel=\"next\"".formatted(tagsPath))));
            secureServer.stubFor(WireMock.get(WireMock.urlEqualTo(tagsPath + "?n=1&last=latest"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("0.1.1"))))));
            secureServer.stubFor(WireMock.get(WireMock.urlEqualTo(tagsPath + "?last=latest"))
                    .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text", List.of("0.1.1"))))));

            TestUtils.withHome(homeDir5, () -> {
                // Insecure registry, but the configuration requires the secure transport
                Registry registry = Registry.Builder.builder()
                        .withAuthProvider(authProvider)
                        .withInsecure(true)
                        .withCaContent(TlsUtils.toPem(caCert))
                        .build();
                ContainerRef ref =
                        ContainerRef.parse("%s/library/artifact-text-with-secure-config".formatted(registryAsString));

                // n and last must be kept when switching to the secure transport
                Tags page = registry.getTags(ref, 1, null);
                assertEquals(List.of("latest"), page.tags());
                assertEquals("latest", page.last());
                assertEquals(1, page.n());

                page = registry.getTags(ref, 1, page.last());
                assertEquals(List.of("0.1.1"), page.tags());
                assertNull(page.last());

                // n <= 0 means no limit, so n is not sent
                assertEquals(
                        List.of("latest", "0.1.1"),
                        registry.getTags(ref, 0, null).tags());
                assertEquals(
                        List.of("0.1.1"), registry.getTags(ref, -1, "latest").tags());
            });
        } finally {
            secureServer.stop();
        }
    }

    @Test
    void shouldListRepositories(WireMockRuntimeInfo wmRuntimeInfo) {

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(
                        WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo", "bar", "library/alpine"))))));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withRegistry(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))
                .build();

        // Test
        List<String> repositories = registry.getRepositories().repositories();

        // Assert
        assertEquals(3, repositories.size());
        assertEquals("foo", repositories.get(0));
        assertEquals("bar", repositories.get(1));
        assertEquals("library/alpine", repositories.get(2));
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldListRepositoryWithLocationConfig(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {

        String registryAsString = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // language=toml
        String config = """
            [[registry]]
            location = "%s"
            insecure = true
            """.formatted(registryAsString);
        TestUtils.createRegistriesConfFile(homeDir2, config);

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(
                        WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo", "bar", "library/alpine"))))));

        TestUtils.withHome(homeDir2, () -> {
            // Don't see insecure flag
            Registry registry = Registry.Builder.builder()
                    .withRegistry(registryAsString)
                    .withAuthProvider(authProvider)
                    .build();
            List<String> repositories = registry.getRepositories().repositories();
            assertEquals(3, repositories.size());
            assertEquals("foo", repositories.get(0));
            assertEquals("bar", repositories.get(1));
            assertEquals("library/alpine", repositories.get(2));
        });
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldListRepositoryWithPrefixConfig(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {

        String registryAsString = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // language=toml
        String config = """
            [[registry]]
            prefix = "%s"
            insecure = true
            """.formatted(registryAsString);
        TestUtils.createRegistriesConfFile(homeDir3, config);

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(
                        WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo", "bar", "library/alpine"))))));

        TestUtils.withHome(homeDir3, () -> {
            // Don't see insecure flag
            Registry registry = Registry.Builder.builder()
                    .withRegistry(registryAsString)
                    .withAuthProvider(authProvider)
                    .build();
            List<String> repositories = registry.getRepositories().repositories();
            assertEquals(3, repositories.size());
            assertEquals("foo", repositories.get(0));
            assertEquals("bar", repositories.get(1));
            assertEquals("library/alpine", repositories.get(2));
        });
    }

    @Test
    void shouldListTagsWithFileStoreAuth(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {

        // Auth file for current registry
        String authFile = """
                {
                        "auths": {
                                "localhost:%d": {
                                        "auth": "bXl1c2VyOm15cGFzcw=="
                                }
                        }
                }
                """.formatted(wmRuntimeInfo.getHttpPort());

        Files.writeString(configDir.resolve("config.json"), authFile, StandardCharsets.UTF_8);

        AuthStoreAuthenticationProvider authProvider =
                new AuthStoreAuthenticationProvider(AuthStore.newStore(List.of(configDir.resolve("config.json"))));

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/artifact-text-store/tags/list"))
                .willReturn(WireMock.okJson(
                        JsonUtils.toJson(new Tags("artifact-text-store", List.of("latest", "0.1.1"))))));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        // Test
        List<String> tags = registry.getTags(ContainerRef.parse("%s/library/artifact-text-store"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))))
                .tags();

        // Assert
        assertEquals(2, tags.size());
        assertEquals("latest", tags.get(0));
        assertEquals("0.1.1", tags.get(1));
    }

    // Errors from registry
    @Test
    void shouldHandle500Error(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Register the wiremock
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/error-artifact/tags/list"))
                .willReturn(WireMock.serverError().withBody("Internal Server Error")));
        wireMock.register(head(WireMock.urlEqualTo("/v2/library/error-artifact/blobs/sha256:1234"))
                .willReturn(WireMock.serverError().withBody("Internal Server Error")));
        Registry registry = Registry.Builder.builder().withInsecure(true).build();

        // Now we should have a reference to container
        ContainerRef ref = ContainerRef.parse("%s/library/error-artifact".formatted(registryUrl));

        OrasException exception = assertThrows(OrasException.class, () -> registry.getTags(ref));
        assertEquals(500, exception.getStatusCode());

        ContainerRef ref2 = ContainerRef.parse("%s/library/error-artifact@sha256:1234".formatted(registryUrl));
        OrasException exception2 = assertThrows(OrasException.class, () -> registry.fetchBlobDescriptor(ref2));
        assertEquals(500, exception2.getStatusCode());
    }

    // Timeout with similar structure as previous test and request 408 with different artifact name
    @Test
    void shouldHandleTimeout(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Using here a unique container reference to avoid conflicts when running in parallel
        ContainerRef ref = ContainerRef.parse("%s/library/timeout-artifact".formatted(registryUrl));

        // We Set up the stub for the timeout scenario
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/timeout-artifact/tags/list"))
                .willReturn(WireMock.aResponse().withStatus(408).withBody("Request timed out")));

        Registry registry = Registry.Builder.builder().withInsecure(true).build();

        OrasException exception = assertThrows(OrasException.class, () -> registry.getTags(ref));
        assertEquals(408, exception.getStatusCode());
    }

    @Test
    void shouldRetryBlobUpload(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String uploadPath = "/v2/library/artifact-text/blobs/uploads/";

        // HEAD: blob does not exist yet
        wireMock.register(WireMock.head(WireMock.urlPathMatching("/v2/library/artifact-text/blobs/.*"))
                .willReturn(WireMock.status(404)));

        // POST: first attempt fails with 500; second succeeds with 202 + Location
        wireMock.register(WireMock.post(WireMock.urlPathMatching(uploadPath + ".*"))
                .inScenario("upload retry scenario")
                .whenScenarioStateIs(Scenario.STARTED)
                .willReturn(WireMock.serverError())
                .willSetStateTo("retry"));

        wireMock.register(WireMock.post(WireMock.urlPathMatching(uploadPath + ".*"))
                .inScenario("upload retry scenario")
                .whenScenarioStateIs("retry")
                .willReturn(WireMock.aResponse().withStatus(202).withHeader("Location", uploadPath + "12345")));

        wireMock.register(
                WireMock.put(WireMock.urlPathMatching(uploadPath + "12345.*")).willReturn(WireMock.created()));

        Registry registry =
                Registry.Builder.builder().withInsecure(true).withRetryDelay(0).build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text".formatted(registryUrl));

        Path testFile = configDir.resolve("test-data.temp");
        Files.writeString(testFile, "Test Content");

        try (InputStream inputStream = Files.newInputStream(testFile)) {
            Layer layer = registry.pushBlob(ref, inputStream);
            assertNotNull(layer);
            assertNotNull(layer.getDigest());
        }
    }

    @Test
    void shouldGetToken(WireMockRuntimeInfo wmRuntimeInfo) {
        byte[] blob = tokenScenario(wmRuntimeInfo, "get-token", "token", null);
        assertEquals("blob-data", new String(blob));
    }

    @Test
    void shouldGetAuthToken(WireMockRuntimeInfo wmRuntimeInfo) {
        byte[] blob = tokenScenario(wmRuntimeInfo, "get-auth-token", null, "access-token");
        assertEquals("blob-data", new String(blob));
        blob = tokenScenario(wmRuntimeInfo, "get-auth-token", null, "access-token");
        assertEquals("blob-data", new String(blob));
        blob = tokenScenario(wmRuntimeInfo, "get-auth-token", null, "access-token");
        assertEquals("blob-data", new String(blob));

        // Ensure only one request on token endpoint du to caching
        WireMock.verify(
                1,
                WireMock.getRequestedFor(
                        WireMock.urlEqualTo("/token?scope=repository:library/get-auth-token:pull&service=localhost")));
    }

    @Test
    void shouldRefreshExpiredToken(WireMockRuntimeInfo wmRuntimeInfo) {

        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        Metrics.addRegistry(meterRegistry);

        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/refresh-token/blobs/%s".formatted(digest)))
                .inScenario("get token")
                .willReturn(WireMock.forbidden()
                        .withHeader(
                                Const.WWW_AUTHENTICATE_HEADER,
                                "Bearer realm=\"http://localhost:%d/token\",service=\"localhost\",scope=\"repository:library/refresh-token:pull\""
                                        .formatted(wmRuntimeInfo.getHttpPort()))));

        // Return token
        wireMock.register(WireMock.any(
                        WireMock.urlEqualTo("/token?scope=repository:library/refresh-token:pull&service=localhost"))
                .inScenario("get token")
                .willSetStateTo("get")
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse("fake-token", "access-token", null, 300, ZonedDateTime.now())))));

        // On the second call we return ok
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/refresh-token/blobs/%s".formatted(digest)))
                .inScenario("get token")
                .whenScenarioStateIs("get")
                .willReturn(
                        WireMock.ok().withBody("blob-data").withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

        // Insecure registry with a custom meter registry to track metrics
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(new BearerTokenProvider()) // Already bearer token
                .withInsecure(true)
                .build();

        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/refresh-token".formatted(wmRuntimeInfo.getHttpPort()));
        byte[] blob = registry.getBlob(containerRef.withDigest(digest));
        assertEquals("blob-data", new String(blob));

        // Verify that exactly one token refresh was performed
        assertEquals(
                1.0,
                meterRegistry
                        .counter(
                                Const.METRIC_TOKEN_REFRESH,
                                Const.METRIC_TAG_SERVICE,
                                "localhost",
                                Const.METRIC_TAG_REALM,
                                "http://localhost:%d/token".formatted(wmRuntimeInfo.getHttpPort()))
                        .count(),
                "Token refresh counter should be 1 after one token refresh");
        assertEquals(
                1.0,
                meterRegistry.find(Const.METRIC_TOKEN_REFRESH).counters().stream()
                        .mapToDouble(Counter::count)
                        .sum());
        TestUtils.dumpMetrics(meterRegistry);
        TestUtils.dumpMetrics(Metrics.globalRegistry);
    }

    @Test
    void shouldNotLeakCachedPushTokenToTokenEndpointOnPutRefresh(WireMockRuntimeInfo wmRuntimeInfo) {
        // Regression test for https://github.com/oras-project/oras-java/issues/846
        // Ensure we don't send a cached token during token refresh
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String repo = "token-leak";
        byte[] data = "token-leak-payload".getBytes(StandardCharsets.UTF_8);
        String tokenPath = "/token?scope=repository:library/%s:pull,push&service=localhost".formatted(repo);
        String wwwAuthenticate =
                "Bearer realm=\"http://%s/token\",service=\"localhost\",scope=\"repository:library/%s:pull,push\""
                        .formatted(registryUrl, repo);

        // Blob does not exist yet
        wireMock.register(WireMock.head(WireMock.urlPathMatching("/v2/library/%s/blobs/.*".formatted(repo)))
                .willReturn(WireMock.status(404)));

        // POST upload init: the API endpoint only accepts the issued bearer, never Basic
        wireMock.register(WireMock.post(WireMock.urlPathMatching("/v2/library/%s/blobs/uploads/.*".formatted(repo)))
                .atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo("Bearer post-token"))
                .willReturn(WireMock.aResponse().withStatus(202).withHeader(Const.LOCATION_HEADER, "/upload")));
        wireMock.register(WireMock.post(WireMock.urlPathMatching("/v2/library/%s/blobs/uploads/.*".formatted(repo)))
                .atPriority(2)
                .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, wwwAuthenticate)));

        // PUT completing the upload: same deal - only the correctly-scoped bearer is accepted
        wireMock.register(WireMock.put(WireMock.urlPathMatching("/upload.*"))
                .atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo("Bearer post-token"))
                .willReturn(WireMock.created()));
        wireMock.register(WireMock.put(WireMock.urlPathMatching("/upload.*"))
                .atPriority(2)
                .willReturn(WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, wwwAuthenticate)));

        // Token endpoint: issues a token for the Basic credential, but returns 200 with an empty bodyqmvn
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tokenPath))
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.containing("Basic"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse("post-token", null, "localhost", 300, ZonedDateTime.now())))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tokenPath))
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.containing("Bearer"))
                .willReturn(WireMock.ok()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/%s".formatted(registryUrl, repo));

        assertDoesNotThrow(
                () -> registry.pushBlob(containerRef, data),
                "Completing the upload must use the configured credentials, not a cached bearer, "
                        + "when refreshing the token (see issue #846)");

        // The token endpoint must never be presented the cached registry bearer as its own credential
        wireMock.verifyThat(
                0,
                WireMock.getRequestedFor(WireMock.urlEqualTo(tokenPath))
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.containing("Bearer")));
    }

    @Test
    void shouldFailWithClearErrorWhenTokenEndpointReturnsBlankBody(WireMockRuntimeInfo wmRuntimeInfo) {
        // A token endpoint that returns a blank body
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repo = "blank-token-body";
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());
        String realm = "http://localhost:%d/token".formatted(wmRuntimeInfo.getHttpPort());

        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/%s/blobs/%s".formatted(repo, digest)))
                .willReturn(WireMock.unauthorized()
                        .withHeader(
                                Const.WWW_AUTHENTICATE_HEADER,
                                "Bearer realm=\"%s\",service=\"localhost\",scope=\"repository:library/%s:pull\""
                                        .formatted(realm, repo))));

        wireMock.register(WireMock.get(WireMock.urlEqualTo(
                        "/token?scope=repository:library/%s:pull&service=localhost".formatted(repo)))
                .willReturn(WireMock.aResponse().withStatus(200).withBody(" ")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/%s".formatted(wmRuntimeInfo.getHttpPort(), repo));

        OrasException thrown =
                assertThrows(OrasException.class, () -> registry.getBlob(containerRef.withDigest(digest)));
        assertTrue(thrown.getMessage().contains("Token endpoint returned no JSON body"));
        assertTrue(thrown.getMessage().contains("status=200"));
        assertTrue(thrown.getMessage().contains(realm));
        assertTrue(thrown.getMessage().contains("service=localhost"));
    }

    @Test
    void shouldExecutePatchRequestWithHeaders(WireMockRuntimeInfo wMockRuntimeInfo) {
        WireMock wireMock = wMockRuntimeInfo.getWireMock();
        String registryUrl = wMockRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        HttpClient client = HttpClient.Builder.builder().withSkipTlsVerify(true).build();

        // Setup Mock to craete a PATCH request with Headers
        wireMock.register(patch(urlEqualTo("/v2/test/blobs/uploads/session1"))
                .withHeader(Const.CONTENT_TYPE_HEADER, equalTo(Const.APPLICATION_OCTET_STREAM_HEADER_VALUE))
                .withHeader(Const.CONTENT_RANGE_HEADER, equalTo("0-1023"))
                .willReturn(aResponse()
                        .withStatus(202)
                        .withHeader(Const.LOCATION_HEADER, "/v2/test/blobs/uploads/session2")
                        .withHeader(Const.RANGE_HEADER, "0-1023")
                        .withHeader(Const.OCI_CHUNK_MIN_LENGTH_HEADER, "4096")));

        // Create sample data with headers
        byte[] data = "test patch".getBytes();
        Map<String, String> headers = new HashMap<>();
        headers.put(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE);
        headers.put(Const.CONTENT_RANGE_HEADER, "0-1023");

        // Execute Patch
        URI uri = URI.create("http://" + registryUrl + "/v2/test/blobs/uploads/session1");
        HttpClient.ResponseWrapper<String> response =
                client.patch(uri, data, headers, Scopes.of(ContainerRef.parse("foo")), new NoAuthProvider());

        // Verify response uses all our constants
        assertEquals(202, response.statusCode());
        assertEquals("/v2/test/blobs/uploads/session2", response.headers().get(Const.LOCATION_HEADER.toLowerCase()));
        assertEquals("0-1023", response.headers().get(Const.RANGE_HEADER.toLowerCase()));
        assertEquals("4096", response.headers().get(Const.OCI_CHUNK_MIN_LENGTH_HEADER.toLowerCase()));

        // Verify the PATCH request was made with correct headers
        wireMock.verifyThat(patchRequestedFor(urlEqualTo("/v2/test/blobs/uploads/session1"))
                .withHeader(Const.CONTENT_TYPE_HEADER, equalTo(Const.APPLICATION_OCTET_STREAM_HEADER_VALUE))
                .withHeader(Const.CONTENT_RANGE_HEADER, equalTo("0-1023")));
    }

    @Test
    void shouldHandleRateLimitingResponse(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Setup WireMock to return 429 Too Many Requests
        wireMock.register(get(urlEqualTo("/v2/library/rate-limited/tags/list"))
                .willReturn(aResponse()
                        .withStatus(429)
                        .withHeader("Retry-After", "5")
                        .withBody("Rate limit exceeded")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/rate-limited".formatted(registryUrl));

        // Verify that a 429 status code is thrown as an OrasException
        OrasException exception = assertThrows(OrasException.class, () -> registry.getTags(ref));
        assertEquals(429, exception.getStatusCode());
        assertEquals("Response code: 429", exception.getMessage());
    }

    @Test
    void shouldFollowRedirectOnBlobFetch(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Setup WireMock to redirect to a new location
        String redirectUrl = "http://%s/v2/library/redirect-blob/blobs/redirected/%s".formatted(registryUrl, digest);
        wireMock.register(get(urlEqualTo("/v2/library/redirect-blob/blobs/%s".formatted(digest)))
                .willReturn(aResponse().withStatus(307).withHeader("Location", redirectUrl)));

        // Setup WireMock to serve blob at redirected location
        wireMock.register(get(urlEqualTo("/v2/library/redirect-blob/blobs/redirected/%s".formatted(digest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)
                        .withBody("blob-data")));

        // Setup HEAD request for validation
        wireMock.register(head(urlEqualTo("/v2/library/redirect-blob/blobs/%s".formatted(digest)))
                .willReturn(aResponse().withStatus(200)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse("%s/library/redirect-blob".formatted(registryUrl));
        byte[] blob = registry.getBlob(containerRef.withDigest(digest));
        assertEquals("blob-data", new String(blob));
    }

    @Test
    void shouldComputeSizeWhenGettingDescriptorIfNull(WireMockRuntimeInfo wmRuntimeInfo) {

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        wireMock.register(any(urlEqualTo("/v2/library/null-size/manifests/latest"))
                .willReturn(
                        aResponse().withStatus(200).withBody("{}") // Empty JSON, no test on index
                        ));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/null-size".formatted(registryUrl));

        Descriptor descriptor = registry.getDescriptor(containerRef);
        assertNotNull(descriptor, "Descriptor should not be null");
        assertEquals(2, descriptor.getSize(), "Size should be 0 when not provided by registry");
    }

    @Test
    void shouldGetSizeFromHeaderWhenGettingDescriptor(WireMockRuntimeInfo wmRuntimeInfo) {

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        wireMock.register(any(urlEqualTo("/v2/library/header-size-size/manifests/latest"))
                .willReturn(
                        aResponse()
                                .withStatus(200)
                                .withHeader("Content-Length", "42")
                                .withBody("{}") // Empty JSON, no test on index
                        ));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/header-size-size".formatted(registryUrl));

        Descriptor descriptor = registry.getDescriptor(containerRef);
        assertNotNull(descriptor, "Descriptor should not be null");
        assertEquals(42, descriptor.getSize(), "Size should be 0 when not provided by registry");
    }

    @Test
    void shouldValidateDockerContentDigestForUnknownAlgorithm(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());
        wireMock.register(any(urlEqualTo("/v2/library/validate-digest/blobs/%s".formatted(digest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withBody("blob-data")
                        .withHeader("Docker-Content-Digest", "fake:12345")));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/validate-digest".formatted(registryUrl));
        OrasException e = assertThrows(
                OrasException.class,
                () -> registry.getBlob(containerRef.withDigest(digest)),
                "Expected OrasException to be thrown");
        assertEquals("Unsupported digest: fake:12345", e.getMessage());
    }

    @Test
    void shouldValidateDockerContentDigestMismatch(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());
        wireMock.register(any(urlEqualTo("/v2/library/validate-digest/blobs/%s".formatted(digest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withBody("blob-data")
                        .withHeader("Docker-Content-Digest", "sha256:12345")));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/validate-digest".formatted(registryUrl));
        OrasException e = assertThrows(
                OrasException.class,
                () -> registry.getBlob(containerRef.withDigest(digest)),
                "Expected OrasException to be thrown");
        assertEquals(
                "Digest mismatch: sha256:12345 != sha256:c2752ad96ee652e4d37fd3852de632c50f193490d132f27a1794c986e1f112ef",
                e.getMessage());
    }

    @Test
    void shouldNotValidateDockerContentDigestWhenProbingDescriptor(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        wireMock.register(head(urlEqualTo("/v2/library/validate-digest/manifests/latest"))
                .willReturn(aResponse().withStatus(200).withBody("blob-data")));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef = ContainerRef.parse("%s/library/validate-digest".formatted(registryUrl));
        Descriptor descriptor = registry.probeDescriptor(containerRef);
        assertNotNull(descriptor, "Descriptor should not be null");
    }

    @Test
    void shouldFollowRedirectAfterRequestingToken(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Redirect to a fake other storage
        String redirectUrl = "http://%s/storage/%s".formatted(registryUrl, digest);

        WireMock wireMock = wmRuntimeInfo.getWireMock();

        // First we need to authenticate
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/get-first-token/blobs/%s".formatted(digest)))
                .inScenario("redirect after token")
                .willSetStateTo("auth requested")
                .willReturn(WireMock.unauthorized()
                        .withHeader(
                                Const.WWW_AUTHENTICATE_HEADER,
                                "Bearer realm=\"http://localhost:%d/token\",service=\"localhost\",scope=\"repository:library/get-first-token:pull\""
                                        .formatted(wmRuntimeInfo.getHttpPort()))));

        // Token is returned
        wireMock.register(WireMock.any(
                        WireMock.urlEqualTo("/token?scope=repository:library/get-first-token:pull&service=localhost"))
                .inScenario("redirect after token")
                .whenScenarioStateIs("auth requested")
                .willSetStateTo("got token")
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse("fake-token", "access-token", null, 300, ZonedDateTime.now())))));

        // After getting token we get a redirect
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/get-first-token/blobs/%s".formatted(digest)))
                .inScenario("redirect after token")
                .whenScenarioStateIs("got token")
                .willSetStateTo("redirect")
                .willReturn(WireMock.temporaryRedirect(redirectUrl)));

        // We finally get the blob
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/storage/%s".formatted(digest)))
                .inScenario("redirect after token")
                .whenScenarioStateIs("redirect")
                .willSetStateTo("done")
                .willReturn(WireMock.ok("blob-data").withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

        // Test
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/get-first-token".formatted(wmRuntimeInfo.getHttpPort()));
        byte[] blob = registry.getBlob(containerRef.withDigest(digest));
        assertEquals("blob-data", new String(blob));
    }

    @Test
    void shouldHandleConcurrentBlobPushes(WireMockRuntimeInfo wmRuntimeInfo) throws IOException, InterruptedException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("concurrent-data".getBytes());

        // Setup WireMock for blob push
        wireMock.register(head(urlPathMatching("/v2/library/concurrent-blob/blobs/.*"))
                .willReturn(aResponse().withStatus(404)));
        wireMock.register(post(urlPathMatching("/v2/library/concurrent-blob/blobs/uploads/.*"))
                .willReturn(aResponse().withStatus(202).withHeader("Location", "/upload")));
        wireMock.register(
                put(urlPathMatching("/upload.*")).willReturn(aResponse().withStatus(201)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse("%s/library/concurrent-blob@%s".formatted(registryUrl, digest));

        // Create a temporary file for pushing
        Path testFile = configDir.resolve("concurrent-data.temp");
        Files.writeString(testFile, "concurrent-data");

        // Execute concurrent blob pushes
        ExecutorService executor = Executors.newFixedThreadPool(3);
        for (int i = 0; i < 3; i++) {
            executor.submit(() -> {
                try {
                    registry.pushBlob(containerRef, testFile);
                } catch (OrasException e) {
                    throw new RuntimeException(e);
                }
            });
        }

        executor.shutdown();
        boolean completed = executor.awaitTermination(10, TimeUnit.SECONDS);
        assertEquals(true, completed, "Concurrent blob pushes did not complete within timeout");
    }

    @Test
    void shouldHandleNetworkConnectivityLoss(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Setup WireMock to simulate a connection reset
        wireMock.register(get(urlEqualTo("/v2/library/network-loss/tags/list"))
                .willReturn(aResponse().withStatus(503).withBody("Service Unavailable")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/network-loss".formatted(registryUrl));

        // Verify that a network connectivity loss results in an OrasException
        OrasException exception = assertThrows(OrasException.class, () -> registry.getTags(ref));
        assertEquals("Response code: 503", exception.getMessage());
    }

    @Test
    void shouldHandleCorruptedResponse(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Setup WireMock to return a corrupted blob response
        wireMock.register(head(urlEqualTo("/v2/library/corrupted-blob/blobs/%s".formatted(digest)))
                .willReturn(aResponse().withStatus(200)));
        wireMock.register(get(urlEqualTo("/v2/library/corrupted-blob/blobs/%s".formatted(digest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)
                        .withBody("corrupted-data")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse("%s/library/corrupted-blob".formatted(registryUrl));

        // Expect digest mismatch exception
        OrasException exception =
                assertThrows(OrasException.class, () -> registry.getBlob(containerRef.withDigest(digest)));
        assertEquals(
                "Digest mismatch: sha256:c2752ad96ee652e4d37fd3852de632c50f193490d132f27a1794c986e1f112ef != sha256:2be4e14a6587ab9b637afb553f0654c70e80fa14bd0b8fbf9fa09079f55a2ace",
                exception.getMessage());
    }

    private byte[] tokenScenario(
            WireMockRuntimeInfo wmRuntimeInfo, String registryName, String token, String accessToken) {
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Return data from wiremock
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/%s/blobs/%s".formatted(registryName, digest)))
                .inScenario(registryName)
                .willReturn(WireMock.unauthorized()
                        .withHeader(
                                Const.WWW_AUTHENTICATE_HEADER,
                                "Bearer realm=\"http://localhost:%d/token\",service=\"localhost\",scope=\"repository:library/%s:pull\""
                                        .formatted(wmRuntimeInfo.getHttpPort(), registryName))));

        // Return token
        wireMock.register(WireMock.any(WireMock.urlEqualTo(
                        "/token?scope=repository:library/%s:pull&service=localhost".formatted(registryName)))
                .inScenario(registryName)
                .willSetStateTo("get")
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                        new HttpClient.TokenResponse(token, accessToken, null, 300, ZonedDateTime.now())))));

        // On the second call we return ok
        wireMock.register(WireMock.any(WireMock.urlEqualTo("/v2/library/%s/blobs/%s".formatted(registryName, digest)))
                .inScenario(registryName)
                .whenScenarioStateIs("get")
                .willReturn(
                        WireMock.ok().withBody("blob-data").withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

        // Insecure registry
        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef =
                ContainerRef.parse("localhost:%d/library/%s".formatted(wmRuntimeInfo.getHttpPort(), registryName));
        return registry.getBlob(containerRef.withDigest(digest));
    }

    @Test
    void pullArtifactShouldRejectInvalidTitleAnnotation(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Craft a blob and build a manifest whose layer title contains a invalid sequence
        byte[] blobContent = "malicious content".getBytes(StandardCharsets.UTF_8);
        String blobDigest = SupportedAlgorithm.SHA256.digest(blobContent);

        Layer maliciousLayer = Layer.fromDigest(blobDigest, blobContent.length)
                .withAnnotations(Map.of(Const.ANNOTATION_TITLE, "../traversed-file.txt"));

        Manifest manifest = Manifest.empty().withLayers(List.of(maliciousLayer));
        String manifestJson = JsonUtils.toJson(manifest);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        // Stub HEAD manifest
        wireMock.register(head(urlEqualTo("/v2/library/malicious-artifact/manifests/latest"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, manifestDigest)));

        // Stub GET manifest
        wireMock.register(get(urlEqualTo("/v2/library/malicious-artifact/manifests/latest"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, manifestDigest)
                        .withBody(manifestJson)));

        // Stub GET blob
        wireMock.register(get(urlEqualTo("/v2/library/malicious-artifact/blobs/%s".formatted(blobDigest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withBody(blobContent)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, blobDigest)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef containerRef = ContainerRef.parse("%s/library/malicious-artifact:latest".formatted(registryUrl));

        Path outputDir = configDir.resolve("pull-output");
        Files.createDirectories(outputDir);

        // Check exception
        Throwable cause = assertThrows(
                Exception.class,
                () -> registry.pullArtifact(containerRef, outputDir, true),
                "Expected an exception for title annotation");
        while (cause.getCause() != null && !(cause instanceof OrasException)) {
            cause = cause.getCause();
        }
        assertInstanceOf(
                OrasException.class,
                cause,
                "Root cause should be OrasException but was: "
                        + cause.getClass().getName());
        assertTrue(
                cause.getMessage().contains("is not withing folder"),
                "Exception message should mention is not withing folder but was: " + cause.getMessage());

        // The file must NOT have been written outside the output directory
        assertFalse(
                Files.exists(outputDir.getParent().resolve("traversed-file.txt")),
                "Blob must not be written outside the output directory");
    }

    @Test
    void pullArtifactShouldRejectDecompressionBomb(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        long uncompressedSize = 16L * 1024 * 1024;
        long limit = 1024L * 1024;

        Path tar = configDir.resolve("bomb.tar");
        try (TarArchiveOutputStream tout = new TarArchiveOutputStream(Files.newOutputStream(tar))) {
            TarArchiveEntry entry = new TarArchiveEntry("zeros.bin");
            entry.setSize(uncompressedSize);
            tout.putArchiveEntry(entry);
            byte[] buffer = new byte[64 * 1024];
            for (long written = 0; written < uncompressedSize; written += buffer.length) {
                tout.write(buffer);
            }
            tout.closeArchiveEntry();
        }
        Path tarGz = configDir.resolve("bomb.tar.gz");
        try (OutputStream os = new GzipCompressorOutputStream(Files.newOutputStream(tarGz))) {
            Files.copy(tar, os);
        }
        byte[] blobContent = Files.readAllBytes(tarGz);
        String blobDigest = SupportedAlgorithm.SHA256.digest(blobContent);
        // Valid digests so only the extraction limit can stop the pull
        String contentDigest = SupportedAlgorithm.SHA256.digest(tar);

        Layer bombLayer = Layer.fromDigest(blobDigest, blobContent.length)
                .withMediaType(Const.DEFAULT_BLOB_DIR_MEDIA_TYPE)
                .withAnnotations(Map.of(
                        Const.ANNOTATION_TITLE, "bomb",
                        Const.ANNOTATION_ORAS_UNPACK, "true",
                        Const.ANNOTATION_ORAS_CONTENT_DIGEST, contentDigest));
        Manifest manifest = Manifest.empty().withLayers(List.of(bombLayer));
        String manifestJson = JsonUtils.toJson(manifest);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        wireMock.register(head(urlEqualTo("/v2/library/bomb/manifests/latest"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, manifestDigest)));
        wireMock.register(get(urlEqualTo("/v2/library/bomb/manifests/latest"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, manifestDigest)
                        .withBody(manifestJson)));
        wireMock.register(get(urlEqualTo("/v2/library/bomb/blobs/%s".formatted(blobDigest)))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withBody(blobContent)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, blobDigest)));

        ContainerRef containerRef = ContainerRef.parse("%s/library/bomb:latest".formatted(registryUrl));

        Registry unlimited = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withExtractionLimits(ExtractionLimits.UNLIMITED)
                .build();
        Path okDir = configDir.resolve("pull-ok");
        Files.createDirectories(okDir);
        unlimited.pullArtifact(containerRef, okDir, true);
        assertEquals(uncompressedSize, Files.size(okDir.resolve("zeros.bin")));

        Registry registry = Registry.Builder.builder()
                .from(unlimited)
                .withExtractionLimits(ExtractionLimits.DEFAULT.withMaxBytes(limit))
                .build();
        Path outputDir = configDir.resolve("pull-bomb");
        Files.createDirectories(outputDir);
        Throwable cause = assertThrows(Exception.class, () -> registry.pullArtifact(containerRef, outputDir, true));
        while (cause.getCause() != null && !cause.getMessage().contains("maximum uncompressed size")) {
            cause = cause.getCause();
        }
        assertTrue(
                cause.getMessage().contains("maximum uncompressed size"),
                "Expected extraction limit error but was: " + cause.getMessage());
        assertFalse(Files.exists(outputDir.resolve("zeros.bin")), "Bomb payload must not be extracted");
    }

    @Test
    void shouldRetryOn429WithRetryAfterHeader(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // First call: 429 with Retry-After: 0 (immediate retry in tests)
        wireMock.register(get(urlEqualTo("/v2/library/rate-limited-retry/tags/list"))
                .inScenario("rate-limit-retry")
                .whenScenarioStateIs(Scenario.STARTED)
                .willReturn(aResponse()
                        .withStatus(429)
                        .withHeader("Retry-After", "0")
                        .withBody("Rate limited"))
                .willSetStateTo("retry"));

        // Second call: success
        wireMock.register(get(urlEqualTo("/v2/library/rate-limited-retry/tags/list"))
                .inScenario("rate-limit-retry")
                .whenScenarioStateIs("retry")
                .willReturn(okJson(JsonUtils.toJson(new Tags("rate-limited-retry", List.of("latest"))))));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(2)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/rate-limited-retry".formatted(registryUrl));
        Tags tags = registry.getTags(ref);
        assertEquals(List.of("latest"), tags.tags());

        // Verify the server was called exactly twice (one failure + one retry)
        WireMock.verify(2, getRequestedFor(urlEqualTo("/v2/library/rate-limited-retry/tags/list")));
    }

    @Test
    void shouldRetryOn429WithExponentialBackoff(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Two 429 responses without Retry-After, then success
        wireMock.register(get(urlEqualTo("/v2/library/rate-limited-backoff/tags/list"))
                .inScenario("backoff-retry")
                .whenScenarioStateIs(Scenario.STARTED)
                .willReturn(aResponse().withStatus(429).withBody("Rate limited"))
                .willSetStateTo("retry-1"));

        wireMock.register(get(urlEqualTo("/v2/library/rate-limited-backoff/tags/list"))
                .inScenario("backoff-retry")
                .whenScenarioStateIs("retry-1")
                .willReturn(aResponse().withStatus(429).withBody("Rate limited"))
                .willSetStateTo("retry-2"));

        wireMock.register(get(urlEqualTo("/v2/library/rate-limited-backoff/tags/list"))
                .inScenario("backoff-retry")
                .whenScenarioStateIs("retry-2")
                .willReturn(okJson(JsonUtils.toJson(new Tags("rate-limited-backoff", List.of("v1"))))));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(3)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/rate-limited-backoff".formatted(registryUrl));
        Tags tags = registry.getTags(ref);
        assertEquals(List.of("v1"), tags.tags());

        WireMock.verify(3, getRequestedFor(urlEqualTo("/v2/library/rate-limited-backoff/tags/list")));
    }

    @Test
    void shouldRetryOnNetworkError(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // First call: connection reset (IOException); second: success
        wireMock.register(get(urlEqualTo("/v2/library/network-error-retry/tags/list"))
                .inScenario("network-error-retry")
                .whenScenarioStateIs(Scenario.STARTED)
                .willReturn(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER))
                .willSetStateTo("retry"));

        wireMock.register(get(urlEqualTo("/v2/library/network-error-retry/tags/list"))
                .inScenario("network-error-retry")
                .whenScenarioStateIs("retry")
                .willReturn(okJson(JsonUtils.toJson(new Tags("network-error-retry", List.of("latest"))))));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(2)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/network-error-retry".formatted(registryUrl));
        Tags tags = registry.getTags(ref);
        assertEquals(List.of("latest"), tags.tags());

        WireMock.verify(2, getRequestedFor(urlEqualTo("/v2/library/network-error-retry/tags/list")));
    }

    @Test
    void shouldNotRetryOnClientError(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        wireMock.register(get(urlEqualTo("/v2/library/not-found/tags/list"))
                .willReturn(aResponse().withStatus(404).withBody("Not found")));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(3)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/not-found".formatted(registryUrl));
        OrasException exception = assertThrows(OrasException.class, () -> registry.getTags(ref));
        assertEquals(404, exception.getStatusCode());

        // Must be called exactly once — no retry on 4xx
        WireMock.verify(1, getRequestedFor(urlEqualTo("/v2/library/not-found/tags/list")));
    }

    @Test
    void shouldExhaustRetriesAndThrow(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // Always return 500
        wireMock.register(get(urlEqualTo("/v2/library/always-fails/tags/list"))
                .willReturn(aResponse().withStatus(500).withBody("Server error")));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(3)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/always-fails".formatted(registryUrl));
        assertThrows(OrasException.class, () -> registry.getTags(ref));

        // 3 attempts total (initial + 2 retries)
        WireMock.verify(3, getRequestedFor(urlEqualTo("/v2/library/always-fails/tags/list")));
    }

    @Test
    void shouldNotRetryTokenRefreshRequest(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        String digest = SupportedAlgorithm.SHA256.digest("blob-data".getBytes());

        // Registry returns 401 to trigger token refresh
        wireMock.register(get(urlPathEqualTo("/v2/library/no-retry-token/blobs/%s".formatted(digest)))
                .willReturn(forbidden()
                        .withHeader(
                                Const.WWW_AUTHENTICATE_HEADER,
                                "Bearer realm=\"http://localhost:%d/token\",service=\"localhost\",scope=\"repository:library/no-retry-token:pull\""
                                        .formatted(wmRuntimeInfo.getHttpPort()))));

        // Token endpoint always fails with 500
        wireMock.register(get(urlPathEqualTo("/token"))
                .willReturn(aResponse().withStatus(500).withBody("Token service unavailable")));

        Registry registry = Registry.Builder.builder()
                .withInsecure(true)
                .withRetryDelay(0)
                .withMaxRetries(3)
                .build();

        ContainerRef ref =
                ContainerRef.parse("localhost:%d/library/no-retry-token".formatted(wmRuntimeInfo.getHttpPort()));
        assertThrows(OrasException.class, () -> registry.getBlob(ref.withDigest(digest)));

        // Token endpoint must be called exactly once — no retry on token refresh
        WireMock.verify(1, getRequestedFor(urlPathEqualTo("/token")));
    }

    @Test
    void shouldFailChunkedUploadWhenInitiationReturnsNon202(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String registryUrl = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");

        // The POST that opens a chunked-upload session returns 500 instead of 202.
        wireMock.register(post(urlPathMatching("/v2/library/chunked-init-error/blobs/uploads/"))
                .willReturn(aResponse().withStatus(500).withBody("Internal Server Error")));

        // HEAD for the prior-existence check returns 404 (blob does not exist yet).
        wireMock.register(head(urlPathMatching("/v2/library/chunked-init-error/blobs/.*"))
                .willReturn(aResponse().withStatus(404)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        byte[] content = "hello".getBytes(StandardCharsets.UTF_8);
        String digest = SupportedAlgorithm.SHA256.digest(content);

        // Path overload
        Path blobFile = configDir.resolve("chunked-init-error.txt");
        Files.write(blobFile, content);
        ContainerRef refPath = ContainerRef.parse("%s/library/chunked-init-error".formatted(registryUrl));

        OrasException exPath = assertThrows(OrasException.class, () -> registry.pushBlobChunked(refPath, blobFile, 4L));
        assertEquals(
                "Failed to initiate chunked blob upload: status 500",
                exPath.getMessage(),
                "Exception message should include the unexpected status code");

        // InputStream overload
        ContainerRef refStream = ContainerRef.parse("%s/library/chunked-init-error".formatted(registryUrl))
                .withDigest(digest);

        OrasException exStream = assertThrows(
                OrasException.class,
                () -> registry.pushBlobChunked(refStream, new ByteArrayInputStream(content), content.length, 4L));
        assertEquals(
                "Failed to initiate chunked blob upload: status 500",
                exStream.getMessage(),
                "Exception message should include the unexpected status code");
    }

    @Test
    void shouldFailCopyWhenIndexNestingExceedsMaxDepth(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repo = "library/deep-chain";

        // A malicious source serves an unbounded chain of nested indexes
        int levels = 40;
        String[] digests = new String[levels + 2];
        digests[levels + 1] = SupportedAlgorithm.SHA256.digest("deep-chain-leaf".getBytes(StandardCharsets.UTF_8));
        for (int i = levels; i >= 0; i--) {
            digests[i] = SupportedAlgorithm.SHA256.digest(
                    nestedIndexJson(digests[i + 1]).getBytes(StandardCharsets.UTF_8));
        }

        // Deeper levels
        stubNestedSourceIndex(wireMock, repo, "chain", digests[0], digests[1]);
        for (int i = 1; i <= levels; i++) {
            stubNestedSourceIndex(wireMock, repo, digests[i], digests[i], digests[i + 1]);
        }

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef source = ContainerRef.parse("localhost:%d/%s:chain".formatted(wmRuntimeInfo.getHttpPort(), repo));
        ContainerRef target = ContainerRef.parse(
                "localhost:%d/library/deep-chain-target:copy".formatted(wmRuntimeInfo.getHttpPort()));

        OrasException e = assertThrows(
                OrasException.class,
                () -> CopyUtils.copy(registry, source, registry, target, CopyUtils.CopyOptions.deep()));
        assertTrue(
                e.getMessage().contains("recursion depth"),
                "Expected a recursion depth error but got: " + e.getMessage());
    }

    @Test
    void shouldCopyWithoutLoopingOnCyclicIndexGraph(WireMockRuntimeInfo wmRuntimeInfo) {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String srcRepo = "library/cyclic-src";
        String dstRepo = "library/cyclic-dst";

        // A malicious source serves an index whose child, when probed (HEAD has no body to verify), claims to be the
        // index itself. A GET would be verified against its digest, so the cycle can only come from HEAD.
        String digestA = SupportedAlgorithm.SHA256.digest("cyclic-self".getBytes(StandardCharsets.UTF_8));
        String rootDigest =
                SupportedAlgorithm.SHA256.digest(nestedIndexJson(digestA).getBytes(StandardCharsets.UTF_8));

        stubNestedSourceIndex(wireMock, srcRepo, "self", rootDigest, digestA);
        wireMock.register(WireMock.head(WireMock.urlEqualTo("/v2/%s/manifests/%s".formatted(srcRepo, digestA)))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, rootDigest)));

        // Generic target: accept any manifest push and return an empty index on the follow-up read.
        String emptyIndex = """
                {
                  "schemaVersion": 2,
                  "mediaType": "%s",
                  "manifests": []
                }""".formatted(Const.DEFAULT_INDEX_MEDIA_TYPE);
        String emptyIndexDigest = SupportedAlgorithm.SHA256.digest(emptyIndex.getBytes(StandardCharsets.UTF_8));
        wireMock.register(WireMock.put(WireMock.urlMatching("/v2/%s/manifests/.*".formatted(dstRepo)))
                .willReturn(WireMock.created().withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digestA)));
        wireMock.register(WireMock.head(WireMock.urlMatching("/v2/%s/manifests/.*".formatted(dstRepo)))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, emptyIndexDigest)));
        wireMock.register(WireMock.get(WireMock.urlMatching("/v2/%s/manifests/.*".formatted(dstRepo)))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, emptyIndexDigest)
                        .withBody(emptyIndex)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef source =
                ContainerRef.parse("localhost:%d/%s:self".formatted(wmRuntimeInfo.getHttpPort(), srcRepo));
        ContainerRef target =
                ContainerRef.parse("localhost:%d/%s:copy".formatted(wmRuntimeInfo.getHttpPort(), dstRepo));

        // Terminates rather than looping / overflowing.
        CopyUtils.copy(registry, source, registry, target, CopyUtils.CopyOptions.deep());

        // The cycle guard returned before getIndex
        wireMock.verifyThat(
                0, WireMock.getRequestedFor(WireMock.urlEqualTo("/v2/%s/manifests/%s".formatted(srcRepo, digestA))));
        wireMock.verifyThat(
                WireMock.headRequestedFor(WireMock.urlEqualTo("/v2/%s/manifests/%s".formatted(srcRepo, digestA))));
    }

    /**
     * Build the JSON of an index whose single entry is another index (the child).
     */
    private static String nestedIndexJson(String childDigest) {
        return """
                {
                  "schemaVersion": 2,
                  "mediaType": "%s",
                  "manifests": [
                    {
                      "mediaType": "%s",
                      "digest": "%s",
                      "size": 100
                    }
                  ]
                }""".formatted(Const.DEFAULT_INDEX_MEDIA_TYPE, Const.DEFAULT_INDEX_MEDIA_TYPE, childDigest);
    }

    /**
     * Stub HEAD + GET on a source index that references a single nested (child) index.
     */
    private static void stubNestedSourceIndex(
            WireMock wireMock, String repo, String ref, String selfDigest, String childDigest) {
        String url = "/v2/%s/manifests/%s".formatted(repo, ref);
        wireMock.register(WireMock.head(WireMock.urlEqualTo(url))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, selfDigest)));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(url))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, selfDigest)
                        .withBody(nestedIndexJson(childDigest))));
    }

    @Test
    void shouldRejectBlobWhenContentDoesNotMatchPinnedDigest(WireMockRuntimeInfo wmRuntimeInfo) {
        String pinnedDigest = SupportedAlgorithm.SHA256.digest("good-data".getBytes(StandardCharsets.UTF_8));
        String evil = "evil-data";
        String selfConsistentHeader = SupportedAlgorithm.SHA256.digest(evil.getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/evil-blob/blobs/%s".formatted(pinnedDigest)))
                .willReturn(WireMock.ok()
                        .withBody(evil)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, selfConsistentHeader)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("localhost:%d/library/evil-blob".formatted(wmRuntimeInfo.getHttpPort()))
                .withDigest(pinnedDigest);

        OrasException ex = assertThrows(OrasException.class, () -> registry.getBlob(ref));
        assertTrue(ex.getMessage().contains("Digest mismatch"), "Unexpected: " + ex.getMessage());
    }

    @Test
    void shouldReturnBinaryBlobWithoutCorruption(WireMockRuntimeInfo wmRuntimeInfo) {
        byte[] binary = new byte[] {0x00, (byte) 0xC3, 0x28, (byte) 0xFF, (byte) 0x80, 0x7F, (byte) 0xFE};
        String digest = SupportedAlgorithm.SHA256.digest(binary);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/bin-blob/blobs/%s".formatted(digest)))
                .willReturn(WireMock.ok().withBody(binary).withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("localhost:%d/library/bin-blob".formatted(wmRuntimeInfo.getHttpPort()))
                .withDigest(digest);

        assertArrayEquals(binary, registry.getBlob(ref));
    }

    @Test
    void shouldRejectFetchBlobToPathOnDigestMismatch(WireMockRuntimeInfo wmRuntimeInfo) {
        String pinnedDigest = SupportedAlgorithm.SHA256.digest("good".getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/evil-file/blobs/%s".formatted(pinnedDigest)))
                .willReturn(WireMock.ok().withBody("tampered")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("localhost:%d/library/evil-file".formatted(wmRuntimeInfo.getHttpPort()))
                .withDigest(pinnedDigest);
        Path out = configDir.resolve("blob-out.bin");

        OrasException ex = assertThrows(OrasException.class, () -> registry.fetchBlob(ref, out));
        assertTrue(ex.getMessage().contains("Digest mismatch"), "Unexpected: " + ex.getMessage());
    }

    @Test
    void shouldRejectBlobStreamOnDigestMismatch(WireMockRuntimeInfo wmRuntimeInfo) {
        String pinnedDigest = SupportedAlgorithm.SHA256.digest("good".getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/library/evil-stream/blobs/%s".formatted(pinnedDigest)))
                .willReturn(WireMock.ok().withBody("tampered")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("localhost:%d/library/evil-stream".formatted(wmRuntimeInfo.getHttpPort()))
                .withDigest(pinnedDigest);

        // The digest is verified incrementally, so the mismatch surfaces when the stream is read to EOF.
        OrasException ex = assertThrows(OrasException.class, () -> {
            try (InputStream is = registry.getBlobStream(ref)) {
                is.readAllBytes();
            }
        });
        assertTrue(ex.getMessage().contains("Digest mismatch"), "Unexpected: " + ex.getMessage());
    }

    @Test
    void shouldRejectManifestWhoseContentDoesNotMatchPinnedDigest(WireMockRuntimeInfo wmRuntimeInfo) {
        String realManifest = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
                "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
                "layers":[]}""";
        String evilManifest = realManifest.replace("\"layers\":[]", "\"layers\":[],\"annotations\":{\"x\":\"y\"}");
        String pinnedDigest = SupportedAlgorithm.SHA256.digest(realManifest.getBytes(StandardCharsets.UTF_8));
        String selfConsistentHeader = SupportedAlgorithm.SHA256.digest(evilManifest.getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String manifestPath = "/v2/library/evil-manifest/manifests/%s".formatted(pinnedDigest);
        wireMock.register(WireMock.head(WireMock.urlEqualTo(manifestPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, selfConsistentHeader)));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(manifestPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, selfConsistentHeader)
                        .withBody(evilManifest)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse(
                        "localhost:%d/library/evil-manifest".formatted(wmRuntimeInfo.getHttpPort()))
                .withDigest(pinnedDigest);

        OrasException ex = assertThrows(OrasException.class, () -> registry.getManifest(ref));
        assertTrue(ex.getMessage().contains("Digest mismatch"), "Unexpected: " + ex.getMessage());
    }

    @Test
    void shouldFollowRepositoryListPagination(WireMockRuntimeInfo wmRuntimeInfo) {

        // Four pages, the cursor is URL encoded in the Link header like CNCF Distribution does. The page size is
        // taken from each Link header: the second one changes it and the third one omits it
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(WireMock.okJson(
                                JsonUtils.toJson(new Repositories(List.of("library/alpine", "library/busybox"))))
                        .withHeader("Link", "</v2/_catalog?last=library%2Fbusybox&n=2>; rel=\"next\"")));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog?n=2&last=library%2Fbusybox"))
                .willReturn(
                        WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("library/nginx", "library/redis"))))
                                .withHeader("Link", "</v2/_catalog?last=library%2Fredis&n=3>; rel=\"next\"")));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog?n=3&last=library%2Fredis"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(
                                new Repositories(List.of("library/traefik", "library/ubuntu", "library/vault"))))
                        .withHeader("Link", "</v2/_catalog?last=library%2Fvault>; rel=\"next\"")));
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog?last=library%2Fvault"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("library/zookeeper"))))));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withRegistry(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))
                .build();

        assertEquals(
                List.of(
                        "library/alpine",
                        "library/busybox",
                        "library/nginx",
                        "library/redis",
                        "library/traefik",
                        "library/ubuntu",
                        "library/vault",
                        "library/zookeeper"),
                registry.getRepositories().repositories());
    }

    @Test
    void shouldFailOnRepositoryListPaginationExceedingMaxPages(WireMockRuntimeInfo wmRuntimeInfo) {

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/v2/_catalog"))
                .withQueryParam("last", WireMock.absent())
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo"))))
                        .withHeader("Link", "</v2/_catalog?last=foo>; rel=\"next\"")));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/v2/_catalog"))
                .withQueryParam("last", WireMock.matching(".+"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("bar"))))
                        .withHeader("Link", "</v2/_catalog?last=bar>; rel=\"next\"")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withRegistry(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))
                .withRepositoryListMaxPages(2)
                .build();

        OrasException exception = assertThrows(OrasException.class, registry::getRepositories);
        assertTrue(
                exception.getMessage().contains("Repository listing exceeded 2 pages"),
                "Unexpected message: " + exception.getMessage());
    }

    @Test
    void shouldFailOnInvalidLinkHeaderCursor(WireMockRuntimeInfo wmRuntimeInfo) {

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo"))))
                        .withHeader("Link", "</v2/_catalog?last=foo%zz>; rel=\"next\"")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withRegistry(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))
                .build();

        OrasException exception = assertThrows(OrasException.class, registry::getRepositories);
        assertTrue(
                exception.getMessage().contains("Invalid 'last' parameter in Link header"),
                "Unexpected message: " + exception.getMessage());
    }

    @Test
    void shouldFailOnInvalidLinkHeaderPageSize(WireMockRuntimeInfo wmRuntimeInfo) {

        String linkHeader = "</v2/_catalog?last=foo&n=abc>; rel=\"next\"";
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo("/v2/_catalog"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Repositories(List.of("foo"))))
                        .withHeader("Link", linkHeader)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withRegistry(wmRuntimeInfo.getHttpBaseUrl().replace("http://", ""))
                .build();

        OrasException exception = assertThrows(OrasException.class, registry::getRepositories);
        assertEquals("Invalid 'n' parameter in Link header: " + linkHeader, exception.getMessage());
    }

    @Test
    void shouldFollowTagListPaginationWithoutLimit(WireMockRuntimeInfo wmRuntimeInfo) {

        // Three pages of two tags: n is left out of the first request, then taken from the Link header
        String tagsPath = "/v2/library/artifact-text-paginated/tags/list";
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tagsPath))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text-paginated", List.of("v1", "v2"))))
                        .withHeader("Link", "<%s?n=2&last=v2>; rel=\"next\"".formatted(tagsPath))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tagsPath + "?last=v2"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text-paginated", List.of("v3", "v4"))))
                        .withHeader("Link", "<%s?n=2&last=v4>; rel=\"next\"".formatted(tagsPath))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tagsPath + "?n=2&last=v2"))
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text-paginated", List.of("v3", "v4"))))
                        .withHeader("Link", "<%s?n=2&last=v4>; rel=\"next\"".formatted(tagsPath))));
        wireMock.register(WireMock.get(WireMock.urlEqualTo(tagsPath + "?n=2&last=v4"))
                .willReturn(
                        WireMock.okJson(JsonUtils.toJson(new Tags("artifact-text-paginated", List.of("v5", "v6"))))));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text-paginated"
                .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")));

        // n <= 0 means no limit, so every page is fetched and no continuation is returned
        Tags tags = registry.getTags(ref, 0, null);
        assertEquals(List.of("v1", "v2", "v3", "v4", "v5", "v6"), tags.tags());
        assertNull(tags.last());
        assertNull(tags.n());
        assertEquals(tags, registry.getTags(ref));

        // Starting after last
        tags = registry.getTags(ref, -1, "v2");
        assertEquals(List.of("v3", "v4", "v5", "v6"), tags.tags());
        assertNull(tags.last());
        assertNull(tags.n());
    }

    @Test
    void shouldFailOnTagListPaginationExceedingMaxPages(WireMockRuntimeInfo wmRuntimeInfo) {

        // Returns one tag and a Link header pointing back to the same URL (self-referential)
        String page1 = JsonUtils.toJson(new Tags("artifact-text", List.of("v1.0")));

        // Returns a different tag but still loops
        String page2 = JsonUtils.toJson(new Tags("artifact-text", List.of("v2.0")));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/tags/list"))
                .withQueryParam("last", WireMock.absent())
                .willReturn(WireMock.okJson(page1)
                        .withHeader("Link", "</v2/library/artifact-text/tags/list?last=v1.0>; rel=\"next\"")));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/tags/list"))
                .withQueryParam("last", WireMock.matching(".+"))
                .willReturn(WireMock.okJson(page2)
                        .withHeader("Link", "</v2/library/artifact-text/tags/list?last=v2.0>; rel=\"next\"")));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withTagListMaxPages(2)
                .build();

        OrasException exception = assertThrows(
                OrasException.class,
                () -> registry.getTags(ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))));
        assertTrue(
                exception.getMessage().contains("Tag listing exceeded 2 pages"),
                "Unexpected message: " + exception.getMessage());
    }

    @Test
    void shouldFailOnReferrerListPaginationExceedingMaxPages(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        String referrersPath = "/v2/library/artifact-text/referrers/" + digest;

        // Minimal referrers index JSON with one manifest entry per page
        String page1 = """
                {"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}""";
        String page2 = """
                {"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath))
                .withQueryParam("last", WireMock.absent())
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withHeader("Link", "<" + referrersPath + "?last=sha256:aaaa>; rel=\"next\"")
                        .withBody(page1)));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath))
                .withQueryParam("last", WireMock.matching(".+"))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withHeader("Link", "<" + referrersPath + "?last=sha256:bbbb>; rel=\"next\"")
                        .withBody(page2)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .withReferrerListMaxPages(2)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(digest);

        OrasException exception = assertThrows(OrasException.class, () -> registry.getReferrers(ref, null));
        assertTrue(
                exception.getMessage().contains("Referrer listing exceeded 2 pages"),
                "Unexpected message: " + exception.getMessage());
    }

    @Test
    void shouldRejectCrossOriginReferrerLink(WireMockRuntimeInfo wmRuntimeInfo) {
        String digest = "sha256:" + "a".repeat(64);
        String path = "/v2/library/test/referrers/" + digest;
        wmRuntimeInfo
                .getWireMock()
                .register(WireMock.get(WireMock.urlEqualTo(path))
                        .willReturn(WireMock.okJson("{\"manifests\":[]}")
                                .withHeader("Link", "<//localhost:1" + path + "?cursor=next>; rel=\"next\"")));
        Registry registry = Registry.Builder.builder().withInsecure(true).build();
        ContainerRef ref = ContainerRef.parse("localhost:" + wmRuntimeInfo.getHttpPort() + "/library/test")
                .withDigest(digest);
        OrasException error = assertThrows(OrasException.class, () -> registry.getReferrers(ref, null));
        assertTrue(error.getMessage().contains("different origin"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldFollowOpaqueReferrerCursor(boolean queryOnly, WireMockRuntimeInfo wmRuntimeInfo) {
        String digest = "sha256:" + "a".repeat(64);
        String path = "/v2/library/test/referrers/" + digest;
        String query = "?cursor=next%2Bpage%3D&n=1";
        String next = queryOnly ? query : path + query;
        String page = """
                {"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":1}]}""";
        String first = "sha256:" + "b".repeat(64);
        String second = "sha256:" + "c".repeat(64);
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlEqualTo(path))
                .willReturn(WireMock.okJson(page.formatted(first)).withHeader("Link", "<" + next + ">; rel=\"next\"")));
        wireMock.register(
                WireMock.get(WireMock.urlEqualTo(path + query)).willReturn(WireMock.okJson(page.formatted(second))));

        Registry registry = Registry.Builder.builder().withInsecure(true).build();
        ContainerRef ref = ContainerRef.parse("localhost:" + wmRuntimeInfo.getHttpPort() + "/library/test")
                .withDigest(digest);
        assertEquals(
                List.of(first, second),
                registry.getReferrers(ref, null).getManifests().stream()
                        .map(ManifestDescriptor::getDigest)
                        .toList());
    }

    @Test
    void shouldFollowReferrerListPagination(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        String referrersPath = "/v2/library/artifact-text/referrers/" + digest;
        String digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        String digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        String page = """
                {"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":1}]}""";

        // Three pages: the first two link to the next one, the last one has no Link header
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath))
                .withQueryParam("last", WireMock.absent())
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withHeader("Link", "<" + referrersPath + "?last=" + digestA + ">; rel=\"next\"")
                        .withBody(page.formatted(digestA))));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath))
                .withQueryParam("last", WireMock.equalTo(digestA))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withHeader("Link", "<" + referrersPath + "?last=" + digestB + ">; rel=\"next\"")
                        .withBody(page.formatted(digestB))));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath))
                .withQueryParam("last", WireMock.equalTo(digestB))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withBody(page.formatted(digestC))));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(digest);

        Referrers referrers = registry.getReferrers(ref, null);
        assertEquals(
                List.of(digestA, digestB, digestC),
                referrers.getManifests().stream()
                        .map(ManifestDescriptor::getDigest)
                        .toList());
        wireMock.verifyThat(
                1,
                WireMock.getRequestedFor(WireMock.urlPathEqualTo(referrersPath))
                        .withQueryParam("last", WireMock.equalTo(digestA)));
        wireMock.verifyThat(
                1,
                WireMock.getRequestedFor(WireMock.urlPathEqualTo(referrersPath))
                        .withQueryParam("last", WireMock.equalTo(digestB)));
    }

    @Test
    void shouldFallbackToReferrersTagSchemaWhenReferrersApiUnavailable(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        String referrersPath = "/v2/library/artifact-text/referrers/" + digest;
        String fallbackTagPath = "/v2/library/artifact-text/manifests/"
                + "sha256-44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

        String fallbackIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1,\
                "artifactType":"application/vnd.example+json"}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        // Registry does not implement the Referrers API (e.g. GHCR)
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath)).willReturn(WireMock.notFound()));
        // Fallback to the referrers tag schema:
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(fallbackTagPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withBody(fallbackIndex)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(digest);

        Referrers referrers = registry.getReferrers(ref, null);
        assertEquals(1, referrers.getManifests().size());
        assertEquals(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                referrers.getManifests().get(0).getDigest());
    }

    @Test
    void shouldFilterFallbackReferrersByArtifactType(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        String referrersPath = "/v2/library/artifact-text/referrers/" + digest;
        String fallbackTagPath = "/v2/library/artifact-text/manifests/"
                + "sha256-44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

        String fallbackIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1,\
                "artifactType":"application/vnd.example+json"},\
                {"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1,\
                "artifactType":"application/vnd.other+json"}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath)).willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(fallbackTagPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/vnd.oci.image.index.v1+json")
                        .withBody(fallbackIndex)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(digest);

        Referrers referrers = registry.getReferrers(ref, ArtifactType.from("application/vnd.example+json"));
        assertEquals(1, referrers.getManifests().size());
        assertEquals(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                referrers.getManifests().get(0).getDigest());
    }

    @Test
    void shouldReturnEmptyReferrersWhenFallbackTagDoesNotExist(WireMockRuntimeInfo wmRuntimeInfo) {

        String digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        String referrersPath = "/v2/library/artifact-text/referrers/" + digest;
        String fallbackTagPath = "/v2/library/artifact-text/manifests/"
                + "sha256-44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersPath)).willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(fallbackTagPath)).willReturn(WireMock.notFound()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();

        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(digest);

        Referrers referrers = registry.getReferrers(ref, null);
        assertTrue(referrers.getManifests().isEmpty());
    }

    @Test
    void shouldCreateReferrersTagWhenPushingManifestWithSubjectWithoutReferrersApi(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withAnnotations(Map.of("foo", "bar"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        // Registry does not implement the Referrers API: no OCI-Subject header and no referrers tag yet
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        Manifest pushed = registry.pushManifest(ref, manifest);
        assertEquals(manifestDigest, pushed.getDescriptor().getDigest());

        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d,\
                "annotations":{"foo":"bar"}}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withHeader(Const.CONTENT_TYPE_HEADER, WireMock.equalTo(Const.DEFAULT_INDEX_MEDIA_TYPE))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldAppendToExistingReferrersTagUsingConfigMediaTypeAsArtifactType(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withConfig(Config.empty().withMediaType("application/vnd.example.config+json"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",\
                "annotations":{"com.example.key":"value"},"manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.other+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        // The annotations of the existing index are kept
        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",\
                "annotations":{"com.example.key":"value"},"manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.other+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1},\
                {"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.config+json","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldNotDuplicateReferrerAlreadyListedInReferrersTag(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldRemoveReferrerFromReferrersTagOnDeleteWithoutReferrersApi(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        // The referrers tag lists the referrer being deleted plus an unrelated one
        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d},\
                {"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.other+json",\
                "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1}]}""".formatted(manifestDigest, manifestBytes.length);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.deleteManifest(ref);

        // The deleted referrer is removed from the tag, the unrelated one is kept
        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.other+json",\
                "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1}]}""";
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldNotTouchReferrersTagWhenReferrersApiAvailable(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        // A leftover fallback tag that still lists the referrer (e.g. left behind by a registry upgrade)
        String leftoverIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(
                                WireMock.aResponse()
                                        .withStatus(200)
                                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                                        .withBody(
                                                "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[]}")));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(leftoverIndex)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.deleteManifest(ref);

        wireMock.verifyThat(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldNotTouchReferrersTagOnDeleteByTag(WireMockRuntimeInfo wmRuntimeInfo) {

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String tagPath = "/v2/library/artifact-text/manifests/sig";
        wireMock.register(WireMock.delete(WireMock.urlPathEqualTo(tagPath))
                .willReturn(WireMock.aResponse().withStatus(202)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text:sig"
                .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")));

        registry.deleteManifest(ref);

        // A delete by tag is an untag on common registries: the manifest and its referrers survive, so the manifest
        // is not read and the referrers tag is left untouched.
        wireMock.verifyThat(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagPath)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @ParameterizedTest
    @CsvSource({
        "referrers, 500", "referrers, 403",
        "tag GET, 500", "tag GET, 403",
        "tag PUT, 500", "tag PUT, 403"
    })
    void shouldStillDeleteWhenReferrersTagUpdateFails(String failing, int status, WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);
        String manifestPath = "/v2/library/artifact-text/manifests/" + manifestDigest;

        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.delete(WireMock.urlPathEqualTo(manifestPath))
                .willReturn(WireMock.aResponse().withStatus(202)));
        ResponseDefinitionBuilder failure = WireMock.aResponse().withStatus(status);
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(failing.equals("referrers") ? failure : WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(
                        failing.equals("tag GET")
                                ? failure
                                : WireMock.ok(existingIndex)
                                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(failing.equals("tag PUT") ? failure : WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        assertDoesNotThrow(() -> registry.deleteManifest(ref));
        wireMock.verifyThat(1, WireMock.deleteRequestedFor(WireMock.urlPathEqualTo(manifestPath)));
        if (!failing.equals("tag PUT")) {
            wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
        }
    }

    @Test
    void shouldNotTouchReferrersTagWhenDeleteFails(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        // distribution returns 405 unless storage.delete.enabled is set
        wireMock.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(405)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        assertThrows(OrasException.class, () -> registry.deleteManifest(ref));
        wireMock.verifyThat(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldRemoveReferrerForDeletedIndexWithSubject(WireMockRuntimeInfo wmRuntimeInfo) {

        String indexJson = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",\
                "artifactType":"application/vnd.example.signature","manifests":[],\
                "subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":2}}""".formatted(REFERRERS_SUBJECT_DIGEST);
        byte[] indexBytes = indexJson.getBytes(StandardCharsets.UTF_8);
        String indexDigest = SupportedAlgorithm.SHA256.digest(indexBytes);

        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.index.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(indexDigest, indexBytes.length);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, indexDigest, Const.DEFAULT_INDEX_MEDIA_TYPE, indexJson, false);
        wireMock.register(WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + indexDigest))
                .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(indexDigest);

        registry.deleteManifest(ref);

        String expectedIndex =
                "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[]}";
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldStillDeleteWhenManifestCannotBeRead(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestDigest = "sha256:ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String manifestPath = "/v2/library/artifact-text/manifests/" + manifestDigest;
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(manifestPath)).willReturn(WireMock.serverError()));
        wireMock.register(WireMock.delete(WireMock.urlPathEqualTo(manifestPath))
                .willReturn(WireMock.aResponse().withStatus(202)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        assertDoesNotThrow(() -> registry.deleteManifest(ref));
        wireMock.verifyThat(1, WireMock.deleteRequestedFor(WireMock.urlPathEqualTo(manifestPath)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldNotTouchReferrersTagWhenManifestDoesNotMatchDigest(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        String otherManifest = Manifest.empty()
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2))
                .toJson();
        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":2}]}""".formatted(manifestDigest);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String manifestPath = "/v2/library/artifact-text/manifests/" + manifestDigest;
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, otherManifest, false);
        wireMock.register(WireMock.delete(WireMock.urlPathEqualTo(manifestPath))
                .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        assertDoesNotThrow(() -> registry.deleteManifest(ref));
        wireMock.verifyThat(1, WireMock.deleteRequestedFor(WireMock.urlPathEqualTo(manifestPath)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldLeaveReferrersTagUntouchedWhenNotAReferrersList(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        // The tag name collides with an ordinary manifest, not a referrers index
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                        .withBody(manifestJson)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.deleteManifest(ref);

        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldNotRewriteReferrersTagWhenReferrerNotListed(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        String otherOnly = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.other+json",\
                "digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        wireMock.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(otherOnly)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.deleteManifest(ref);

        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    @ResourceLock(EnvironmentLock.SYSTEM_ENVIRONMENT)
    void shouldNotContactMirrorWhenDeletingManifest(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        WireMock origin = wmRuntimeInfo.getWireMock();
        String originHost = wmRuntimeInfo.getHttpBaseUrl().replace("http://", "");
        stubPushedManifest(origin, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        origin.register(
                WireMock.delete(WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                        .willReturn(WireMock.aResponse().withStatus(202)));
        origin.register(
                WireMock.get(WireMock.urlPathEqualTo("/v2/library/artifact-text/referrers/" + REFERRERS_SUBJECT_DIGEST))
                        .willReturn(WireMock.notFound()));
        origin.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));

        WireMockServer mirror =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        mirror.start();
        try {
            // language=toml
            String config = """
                    [[registry]]
                    prefix = "%s"
                    location = "%s"
                    insecure = true

                    [[registry.mirror]]
                    location = "localhost:%d"
                    insecure = true
                    """.formatted(originHost, originHost, mirror.port());
            TestUtils.createRegistriesConfFile(homeDir6, config);
            TestUtils.withHome(homeDir6, () -> {
                Registry registry = Registry.Builder.builder()
                        .withAuthProvider(authProvider)
                        .withInsecure(true)
                        .build();
                ContainerRef ref = ContainerRef.parse(originHost + "/library/artifact-text")
                        .withDigest(manifestDigest);
                registry.deleteManifest(ref);
            });

            assertEquals(0, mirror.getAllServeEvents().size(), "the configured mirror must not be contacted on delete");
        } finally {
            mirror.stop();
        }
    }

    @Test
    void shouldFailWhenReferrersTagIsNotAnIndex(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_MANIFEST_MEDIA_TYPE,
                Manifest.empty().toJson(),
                "is not an OCI image index");
    }

    @Test
    void shouldFailWhenReferrersTagIsDockerManifestList(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DOCKER_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json",\
                "manifests":[]}""",
                "is not an OCI image index");
    }

    @Test
    void shouldFailWhenReferrersTagPointsToSubject(WireMockRuntimeInfo wmRuntimeInfo) {
        // The subject is an index that was itself tagged with its referrers tag
        String subjectJson = Index.fromManifests(List.of()).toJson();
        String subjectDigest = SupportedAlgorithm.SHA256.digest(subjectJson.getBytes(StandardCharsets.UTF_8));
        assertReferrersTagNotUpdated(
                wmRuntimeInfo, subjectDigest, Const.DEFAULT_INDEX_MEDIA_TYPE, subjectJson, "points to the subject");
    }

    @Test
    void shouldFailWhenReferrersTagIsIndexWithSubject(WireMockRuntimeInfo wmRuntimeInfo) {
        String existingIndex = Index.fromManifests(List.of())
                .withSubject(Subject.of(
                        Const.DEFAULT_MANIFEST_MEDIA_TYPE,
                        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        2))
                .toJson();
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                existingIndex,
                "index has a subject");
    }

    @Test
    void shouldFailWhenReferrersTagIsMultiPlatformIndex(WireMockRuntimeInfo wmRuntimeInfo) {
        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1,\
                "platform":{"architecture":"amd64","os":"linux"}}]}""";
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                existingIndex,
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa has no artifactType");
    }

    @Test
    void shouldFailWhenReferrersTagIndexHasNoManifests(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo, REFERRERS_SUBJECT_DIGEST, Const.DEFAULT_INDEX_MEDIA_TYPE, """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}""", "index has no manifests");
    }

    @Test
    void shouldFailWhenReferrersTagIndexHasManifestMediaType(WireMockRuntimeInfo wmRuntimeInfo) {
        // The registry returns an index content type, but the body declares an image manifest
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","manifests":[]}""",
                "is not an OCI image index: schemaVersion 2, mediaType application/vnd.oci.image.manifest.v1+json");
    }

    @Test
    void shouldFailWhenReferrersTagIndexHasNoMediaType(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":2,"manifests":[]}""",
                "is not an OCI image index: schemaVersion 2, mediaType null");
    }

    @Test
    void shouldFailWhenReferrersTagIndexHasUnsupportedSchemaVersion(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":1,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}""",
                "is not an OCI image index: schemaVersion 1");
    }

    @Test
    void shouldFailWhenReferrersTagListsDescriptorWithoutDigest(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.index.v1+json","size":1}]}""",
                "a descriptor has no mediaType or digest");
    }

    @Test
    void shouldFailWhenReferrersTagListsDescriptorWithoutMediaType(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"artifactType":"application/vnd.other+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}""",
                "a descriptor has no mediaType or digest");
    }

    @Test
    void shouldFailWhenReferrersTagIsNotJson(WireMockRuntimeInfo wmRuntimeInfo) {
        assertReferrersTagNotUpdated(
                wmRuntimeInfo,
                REFERRERS_SUBJECT_DIGEST,
                Const.DEFAULT_INDEX_MEDIA_TYPE,
                "{\"schemaVersion\":2,",
                "Unable to parse JSON string");
    }

    @Test
    void shouldNotUseReferrersTagWhenRegistryReturnsOciSubjectHeader(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, true);

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        wireMock.verifyThat(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldDescribePushedJsonWhenManifestWasModifiedAfterParsing(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestJson = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withAnnotations(Map.of("foo", "bar"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2))
                .toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);
        String otherSubjectDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // The modified copies keep the original JSON, which is what gets pushed
        Manifest manifest = Manifest.fromJson(manifestJson)
                .withArtifactType(ArtifactType.from("application/vnd.example.other"))
                .withAnnotations(Map.of("other", "value"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, otherSubjectDigest, 2));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        wireMock.verifyThat(WireMock.putRequestedFor(
                        WireMock.urlPathEqualTo("/v2/library/artifact-text/manifests/" + manifestDigest))
                .withRequestBody(WireMock.equalTo(manifestJson)));
        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d,\
                "annotations":{"foo":"bar"}}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
        wireMock.verifyThat(
                0,
                WireMock.anyRequestedFor(WireMock.urlPathEqualTo(
                        "/v2/library/artifact-text/manifests/" + otherSubjectDigest.replace(':', '-'))));
    }

    @Test
    void shouldNotUseReferrersTagWhenSubjectIsNotInPushedJson(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestJson = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));

        // The subject is only set on the copy, the pushed JSON has none
        Manifest manifest = Manifest.fromJson(manifestJson)
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        wireMock.verifyThat(0, WireMock.getRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH)));
    }

    @Test
    void shouldCreateReferrersTagWhenPushingIndexWithSubjectWithoutReferrersApi(WireMockRuntimeInfo wmRuntimeInfo) {

        Index index = Index.fromManifests(List.of())
                .withArtifactType(ArtifactType.from("application/vnd.example.sbom"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String indexJson = index.toJson();
        byte[] indexBytes = indexJson.getBytes(StandardCharsets.UTF_8);
        String indexDigest = SupportedAlgorithm.SHA256.digest(indexBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, indexDigest, Const.DEFAULT_INDEX_MEDIA_TYPE, indexJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(indexDigest);

        registry.pushIndex(ref, index);

        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.index.v1+json",\
                "artifactType":"application/vnd.example.sbom","digest":"%s","size":%d}]}""".formatted(indexDigest, indexBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldUseMediaTypeOfPushedDockerManifestInReferrersTag(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestJson = """
                {"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json",\
                "config":{"mediaType":"application/vnd.docker.container.image.v1+json",\
                "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
                "subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":2},\
                "layers":[]}""".formatted(REFERRERS_SUBJECT_DIGEST);
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DOCKER_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, Manifest.fromJson(manifestJson));

        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.docker.distribution.manifest.v2+json",\
                "artifactType":"application/vnd.docker.container.image.v1+json","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldUseOciManifestMediaTypeInReferrersTagWhenPushedJsonHasNone(WireMockRuntimeInfo wmRuntimeInfo) {

        String manifestJson = """
                {"schemaVersion":2,"artifactType":"application/vnd.example.signature",\
                "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
                "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
                "subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":2},\
                "layers":[]}""".formatted(REFERRERS_SUBJECT_DIGEST);
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, Manifest.fromJson(manifestJson));

        // Same media type as the content type of the manifest push
        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldUseMediaTypeOfPushedDockerManifestListInReferrersTag(WireMockRuntimeInfo wmRuntimeInfo) {

        Index index = Index.fromJson("""
                        {"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json",\
                        "manifests":[]}""")
                .withArtifactType(ArtifactType.from("application/vnd.example.sbom"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String indexJson = index.toJson();
        byte[] indexBytes = indexJson.getBytes(StandardCharsets.UTF_8);
        String indexDigest = SupportedAlgorithm.SHA256.digest(indexBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, indexDigest, Const.DOCKER_INDEX_MEDIA_TYPE, indexJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(indexDigest);

        registry.pushIndex(ref, index);

        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json",\
                "artifactType":"application/vnd.example.sbom","digest":"%s","size":%d}]}""".formatted(indexDigest, indexBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldUseOciIndexMediaTypeInReferrersTagWhenPushedIndexHasNone(WireMockRuntimeInfo wmRuntimeInfo) {

        Index index = Index.fromJson("""
                        {"schemaVersion":2,"manifests":[]}""")
                .withArtifactType(ArtifactType.from("application/vnd.example.sbom"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String indexJson = index.toJson();
        byte[] indexBytes = indexJson.getBytes(StandardCharsets.UTF_8);
        String indexDigest = SupportedAlgorithm.SHA256.digest(indexBytes);

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, indexDigest, Const.DEFAULT_INDEX_MEDIA_TYPE, indexJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.notFound()));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(indexDigest);

        registry.pushIndex(ref, index);

        // Same media type as the content type of the index push
        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.oci.image.index.v1+json",\
                "artifactType":"application/vnd.example.sbom","digest":"%s","size":%d}]}""".formatted(indexDigest, indexBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    @Test
    void shouldAppendToReferrersTagListingDockerManifestListWithoutArtifactType(WireMockRuntimeInfo wmRuntimeInfo) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, REFERRERS_SUBJECT_DIGEST, 2));
        String manifestJson = manifest.toJson();
        byte[] manifestBytes = manifestJson.getBytes(StandardCharsets.UTF_8);
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestBytes);

        // Index referrers may have no artifactType, whether they are OCI image indexes or Docker manifest lists
        String existingIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1}]}""";

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE)
                        .withBody(existingIndex)));
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .willReturn(WireMock.created()));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        registry.pushManifest(ref, manifest);

        String expectedIndex = """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":\
                [{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json",\
                "digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1},\
                {"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "artifactType":"application/vnd.example.signature","digest":"%s","size":%d}]}""".formatted(manifestDigest, manifestBytes.length);
        wireMock.verifyThat(WireMock.putRequestedFor(WireMock.urlPathEqualTo(REFERRERS_FALLBACK_TAG_PATH))
                .withRequestBody(WireMock.equalToJson(expectedIndex)));
    }

    /**
     * Push a manifest with a subject to a registry without the Referrers API, whose referrers tag already holds the
     * given content, and check that the push fails without updating the tag
     */
    private void assertReferrersTagNotUpdated(
            WireMockRuntimeInfo wmRuntimeInfo,
            String subjectDigest,
            String contentType,
            String referrersTagContent,
            String expectedMessage) {

        Manifest manifest = Manifest.empty()
                .withArtifactType(ArtifactType.from("application/vnd.example.signature"))
                .withSubject(Subject.of(Const.DEFAULT_MANIFEST_MEDIA_TYPE, subjectDigest, 2));
        String manifestJson = manifest.toJson();
        String manifestDigest = SupportedAlgorithm.SHA256.digest(manifestJson.getBytes(StandardCharsets.UTF_8));
        String referrersTagPath = "/v2/library/artifact-text/manifests/" + subjectDigest.replace(':', '-');

        WireMock wireMock = wmRuntimeInfo.getWireMock();
        stubPushedManifest(wireMock, manifestDigest, Const.DEFAULT_MANIFEST_MEDIA_TYPE, manifestJson, false);
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(referrersTagPath))
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withHeader(Const.CONTENT_TYPE_HEADER, contentType)
                        .withBody(referrersTagContent)));

        Registry registry = Registry.Builder.builder()
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
        ContainerRef ref = ContainerRef.parse("%s/library/artifact-text"
                        .formatted(wmRuntimeInfo.getHttpBaseUrl().replace("http://", "")))
                .withDigest(manifestDigest);

        OrasException exception = assertThrows(OrasException.class, () -> registry.pushManifest(ref, manifest));
        assertTrue(exception.getMessage().contains(expectedMessage), "Unexpected message: " + exception.getMessage());
        wireMock.verifyThat(0, WireMock.putRequestedFor(WireMock.urlPathEqualTo(referrersTagPath)));
    }

    /**
     * Stub the push of a manifest or index by digest, and its retrieval once pushed
     */
    private static void stubPushedManifest(
            WireMock wireMock, String digest, String mediaType, String json, boolean ociSubject) {
        String manifestPath = "/v2/library/artifact-text/manifests/" + digest;
        ResponseDefinitionBuilder pushResponse = WireMock.created();
        if (ociSubject) {
            pushResponse = pushResponse.withHeader(Const.OCI_SUBJECT_HEADER, REFERRERS_SUBJECT_DIGEST);
        }
        wireMock.register(WireMock.put(WireMock.urlPathEqualTo(manifestPath)).willReturn(pushResponse));
        wireMock.register(WireMock.head(WireMock.urlPathEqualTo(manifestPath))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, mediaType)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(manifestPath))
                .willReturn(WireMock.ok()
                        .withHeader(Const.CONTENT_TYPE_HEADER, mediaType)
                        .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)
                        .withBody(json)));
    }
}
