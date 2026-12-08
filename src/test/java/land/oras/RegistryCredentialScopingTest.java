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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.MappingBuilder;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import land.oras.auth.AuthProvider;
import land.oras.auth.AuthStore;
import land.oras.auth.AuthStoreAuthenticationProvider;
import land.oras.auth.RegistriesConf;
import land.oras.auth.UsernamePasswordProvider;
import land.oras.exception.OrasException;
import land.oras.policy.ContainersPolicy;
import land.oras.policy.PolicyRequirement;
import land.oras.utils.Const;
import land.oras.utils.JsonUtils;
import land.oras.utils.SupportedAlgorithm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

/**
 * Which host receives a credential once registries.conf has resolved the reference (prefix rewrite, alias,
 * unqualified search). Behaviour follows containers/image: a caller-supplied static credential is not sent to a
 * different domain than the one the caller referenced, while credentials looked up per host (auth store) follow the
 * host actually contacted.
 */
@WireMockTest
@Execution(ExecutionMode.SAME_THREAD)
class RegistryCredentialScopingTest {

    /**
     * A host that is never contacted: the prefix rewrite always sends requests elsewhere.
     */
    private static final String ORIGINAL_HOST = "localhost:59997";

    private static final String STATIC_USER = "static-user";
    private static final String STATIC_PASSWORD = "static-pass";

    @TempDir
    private Path dir;

    @Test
    void shouldNotSendStaticCredentialToPrefixRewrittenHost(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        String rewrittenHost = host(wmRuntimeInfo);
        // language=toml
        String config = """
                [[registry]]
                prefix = "%s/team"
                location = "%s/team"
                insecure = true
                """.formatted(ORIGINAL_HOST, rewrittenHost);
        String tagsPath = stubTags(wmRuntimeInfo.getWireMock(), "team/rewritten-static", "nobody", "never");

        Registry registry = registry(config, new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD));
        ContainerRef ref = ContainerRef.parse("%s/team/rewritten-static".formatted(ORIGINAL_HOST));

        // The rewritten host challenges; the caller's static credential was given for another domain
        assertThrows(OrasException.class, () -> registry.getTags(ref));
        wmRuntimeInfo
                .getWireMock()
                .verifyThat(
                        0,
                        WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagsPath))
                                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+")));
    }

    @Test
    void shouldSendAuthStoreCredentialOfThePrefixRewrittenHost(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        String rewrittenHost = host(wmRuntimeInfo);
        // language=toml
        String config = """
                [[registry]]
                prefix = "%s/team"
                location = "%s/team"
                insecure = true
                """.formatted(ORIGINAL_HOST, rewrittenHost);
        String tagsPath = stubTags(wmRuntimeInfo.getWireMock(), "team/rewritten-store", "store-user", "store-pass");

        Registry registry = registry(config, authStoreFor(rewrittenHost, "store-user", "store-pass"));
        List<String> tags = registry.getTags(ContainerRef.parse("%s/team/rewritten-store".formatted(ORIGINAL_HOST)))
                .tags();

        assertEquals(List.of("latest"), tags);
        wmRuntimeInfo
                .getWireMock()
                .verifyThat(WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagsPath))
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic("store-user", "store-pass"))));
    }

    @Test
    void shouldKeepStaticCredentialWhenRewriteKeepsTheHost(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        String host = host(wmRuntimeInfo);
        // language=toml
        String config = """
                [[registry]]
                prefix = "%s/old"
                location = "%s/new"
                insecure = true
                """.formatted(host, host);
        String tagsPath = stubTags(wmRuntimeInfo.getWireMock(), "new/same-host", STATIC_USER, STATIC_PASSWORD);

        Registry registry = registry(config, new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD));
        List<String> tags = registry.getTags(ContainerRef.parse("%s/old/same-host".formatted(host)))
                .tags();

        assertEquals(List.of("latest"), tags);
        wmRuntimeInfo
                .getWireMock()
                .verifyThat(WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagsPath))
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic(STATIC_USER, STATIC_PASSWORD))));
    }

    /**
     * An alias resolves a short name, which carries no host, so there is no other domain the credential could be
     * meant for. containers/image and oras-go both send the static credential to the alias target.
     */
    @Test
    void shouldSendStaticCredentialToAliasTarget(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        String host = host(wmRuntimeInfo);
        // language=toml
        String config = """
                [[registry]]
                location = "%s"
                insecure = true

                [aliases]
                "alias-static" = "%s/team/alias-static"
                """.formatted(host, host);
        String tagsPath = stubTags(wmRuntimeInfo.getWireMock(), "team/alias-static", STATIC_USER, STATIC_PASSWORD);

        Registry registry = registry(config, new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD));
        List<String> tags = registry.getTags(ContainerRef.parse("alias-static")).tags();

        assertEquals(List.of("latest"), tags);
        wmRuntimeInfo
                .getWireMock()
                .verifyThat(WireMock.getRequestedFor(WireMock.urlPathEqualTo(tagsPath))
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic(STATIC_USER, STATIC_PASSWORD))));
    }

    /**
     * Current behaviour, same as containers/image (which pulls each candidate in turn with the caller's static
     * credential): every unqualified-search candidate that is probed receives the static credential. Only reachable
     * with short-name-mode = "disabled", since the default (enforcing) rejects more than one search registry.
     */
    @Test
    void shouldSendStaticCredentialToEachProbedSearchRegistry(WireMockRuntimeInfo wmRuntimeInfo) throws IOException {
        WireMockServer first =
                new WireMockServer(WireMockConfiguration.options().dynamicPort());
        first.start();
        try {
            String firstHost = "localhost:%d".formatted(first.port());
            String secondHost = host(wmRuntimeInfo);
            // language=toml
            String config = """
                    short-name-mode = "disabled"
                    unqualified-search-registries = ["%s", "%s"]
                    """.formatted(firstHost, secondHost);
            String manifestPath = "/v2/team/searched/manifests/latest";
            first.stubFor(challenge(WireMock.head(WireMock.urlPathEqualTo(manifestPath))));
            first.stubFor(
                    authenticated(WireMock.head(WireMock.urlPathEqualTo(manifestPath)), STATIC_USER, STATIC_PASSWORD)
                            .willReturn(WireMock.notFound()));
            wmRuntimeInfo.getWireMock().register(challenge(WireMock.head(WireMock.urlPathEqualTo(manifestPath))));
            wmRuntimeInfo
                    .getWireMock()
                    .register(authenticated(
                                    WireMock.head(WireMock.urlPathEqualTo(manifestPath)), STATIC_USER, STATIC_PASSWORD)
                            .willReturn(WireMock.ok()
                                    .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)));
            stubTags(wmRuntimeInfo.getWireMock(), "team/searched", STATIC_USER, STATIC_PASSWORD);

            Registry registry = registry(config, new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD));
            List<String> tags =
                    registry.getTags(ContainerRef.parse("team/searched")).tags();

            assertEquals(List.of("latest"), tags);
            first.verify(WireMock.headRequestedFor(WireMock.urlPathEqualTo(manifestPath))
                    .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic(STATIC_USER, STATIC_PASSWORD))));
        } finally {
            first.stop();
        }
    }

    /**
     * {@link CopyUtils} resolves the source reference up front and fetches blobs with the resolved reference
     */
    @Test
    void shouldNotSendStaticCredentialWhenCopyingFromPrefixRewrittenHost(
            WireMockRuntimeInfo wmRuntimeInfo, @TempDir Path layoutDir) throws IOException {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repository = "team/copied";
        byte[] layer = "layer".getBytes(StandardCharsets.UTF_8);
        String layerDigest = SupportedAlgorithm.SHA256.digest(layer);
        String manifest = manifestWithLayer(layerDigest, layer.length);
        stubManifest(wireMock, repository, "latest", manifest);
        String blobPath = "/v2/%s/blobs/%s".formatted(repository, layerDigest);
        wireMock.register(challenge(WireMock.get(WireMock.urlPathEqualTo(blobPath))));
        wireMock.register(authenticated(WireMock.get(WireMock.urlPathEqualTo(blobPath)), STATIC_USER, STATIC_PASSWORD)
                .willReturn(WireMock.ok().withBody(layer)));

        Registry registry = registry(
                rewriteConfig(host(wmRuntimeInfo)), new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD));
        OCILayout layout = OCILayout.Builder.builder().defaults(layoutDir).build();
        ContainerRef ref = ContainerRef.parse("%s/%s".formatted(ORIGINAL_HOST, repository));

        // The blob is challenged and no credential is available for the rewritten host (layers are copied in parallel)
        assertThrows(
                RuntimeException.class,
                () -> CopyUtils.copy(registry, ref, layout, LayoutRef.of(layout), CopyUtils.CopyOptions.shallow()));
        wireMock.verifyThat(WireMock.moreThanOrExactly(1), WireMock.getRequestedFor(WireMock.urlPathEqualTo(blobPath)));
        wireMock.verifyThat(
                0,
                WireMock.anyRequestedFor(WireMock.anyUrl())
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+")));
    }

    /**
     * The signature policy looks up sigstore bundles (referrers) after the manifest was fetched
     */
    @Test
    void shouldNotSendStaticCredentialWhenLookingUpSignaturesOnPrefixRewrittenHost(WireMockRuntimeInfo wmRuntimeInfo)
            throws Exception {
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        String repository = "team/signed";
        String manifest = manifestWithLayer(SupportedAlgorithm.SHA256.digest(new byte[0]), 0);
        String manifestDigest = stubManifest(wireMock, repository, "latest", manifest);
        String referrersPath = "/v2/%s/referrers/%s".formatted(repository, manifestDigest);
        wireMock.register(challenge(WireMock.get(WireMock.urlPathEqualTo(referrersPath))));
        wireMock.register(
                authenticated(WireMock.get(WireMock.urlPathEqualTo(referrersPath)), STATIC_USER, STATIC_PASSWORD)
                        .willReturn(WireMock.okJson(JsonUtils.toJson(Referrers.from(List.of())))));

        Path conf = dir.resolve("registries.conf");
        Files.writeString(conf, rewriteConfig(host(wmRuntimeInfo)), StandardCharsets.UTF_8);
        Registry registry = Registry.Builder.builder()
                .withRegistriesConf(RegistriesConf.newConf(List.of(conf)))
                .withAuthProvider(new UsernamePasswordProvider(STATIC_USER, STATIC_PASSWORD))
                .withInsecure(true)
                .withPolicy(ContainersPolicy.of(List.of(new PolicyRequirement.SigstoreSigned(null, publicKeyData()))))
                .build();
        ContainerRef ref = ContainerRef.parse("%s/%s".formatted(ORIGINAL_HOST, repository));

        assertThrows(OrasException.class, () -> registry.getManifest(ref), "No signature, so the policy rejects");
        wireMock.verifyThat(
                WireMock.moreThanOrExactly(1), WireMock.getRequestedFor(WireMock.urlPathEqualTo(referrersPath)));
        wireMock.verifyThat(
                0,
                WireMock.anyRequestedFor(WireMock.anyUrl())
                        .withHeader(Const.AUTHORIZATION_HEADER, WireMock.matching(".+")));
    }

    private static String rewriteConfig(String rewrittenHost) {
        // language=toml
        return """
                [[registry]]
                prefix = "%s/team"
                location = "%s/team"
                insecure = true
                """.formatted(ORIGINAL_HOST, rewrittenHost);
    }

    private static String manifestWithLayer(String layerDigest, long layerSize) {
        // language=json
        return """
                {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",\
                "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
                "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
                "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"%s","size":%d,\
                "annotations":{"org.opencontainers.image.title":"layer.txt"}}]}""".formatted(layerDigest, layerSize);
    }

    /**
     * Serve a manifest anonymously, so that only the requests under test are challenged
     * @return The manifest digest
     */
    private static String stubManifest(WireMock wireMock, String repository, String tag, String manifest) {
        String digest = SupportedAlgorithm.SHA256.digest(manifest.getBytes(StandardCharsets.UTF_8));
        for (String reference : List.of(tag, digest)) {
            String path = "/v2/%s/manifests/%s".formatted(repository, reference);
            wireMock.register(WireMock.head(WireMock.urlPathEqualTo(path))
                    .willReturn(WireMock.ok()
                            .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                            .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)));
            wireMock.register(WireMock.get(WireMock.urlPathEqualTo(path))
                    .willReturn(WireMock.ok()
                            .withHeader(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_MANIFEST_MEDIA_TYPE)
                            .withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digest)
                            .withBody(manifest)));
        }
        return digest;
    }

    private static String publicKeyData() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                        .encodeToString(generator.generateKeyPair().getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        return Base64.getEncoder().encodeToString(pem.getBytes(StandardCharsets.UTF_8));
    }

    private Registry registry(String config, AuthProvider authProvider) throws IOException {
        Path conf = dir.resolve("registries.conf");
        Files.writeString(conf, config, StandardCharsets.UTF_8);
        return Registry.Builder.builder()
                .withRegistriesConf(RegistriesConf.newConf(List.of(conf)))
                .withAuthProvider(authProvider)
                .withInsecure(true)
                .build();
    }

    private AuthProvider authStoreFor(String host, String username, String password) throws IOException {
        // language=json
        String authFile = """
                {"auths": {"%s": {"auth": "%s"}}}
                """.formatted(
                host, Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8)));
        Path file = dir.resolve("config.json");
        Files.writeString(file, authFile, StandardCharsets.UTF_8);
        return new AuthStoreAuthenticationProvider(AuthStore.newStore(List.of(file)));
    }

    /**
     * Stub a tag listing that, like a real registry, challenges unauthenticated requests and only answers to the
     * given credential.
     */
    private static String stubTags(WireMock wireMock, String repository, String username, String password) {
        String path = "/v2/%s/tags/list".formatted(repository);
        wireMock.register(challenge(WireMock.get(WireMock.urlPathEqualTo(path))));
        wireMock.register(authenticated(WireMock.get(WireMock.urlPathEqualTo(path)), username, password)
                .willReturn(WireMock.okJson(JsonUtils.toJson(new Tags(repository, List.of("latest"))))));
        return path;
    }

    private static MappingBuilder challenge(MappingBuilder request) {
        return request.atPriority(5)
                .willReturn(
                        WireMock.unauthorized().withHeader(Const.WWW_AUTHENTICATE_HEADER, "Basic realm=\"registry\""));
    }

    private static MappingBuilder authenticated(MappingBuilder request, String username, String password) {
        return request.atPriority(1)
                .withHeader(Const.AUTHORIZATION_HEADER, WireMock.equalTo(basic(username, password)));
    }

    private static String host(WireMockRuntimeInfo wmRuntimeInfo) {
        return "localhost:%d".formatted(wmRuntimeInfo.getHttpPort());
    }

    private static String basic(String username, String password) {
        return "Basic "
                + Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }
}
