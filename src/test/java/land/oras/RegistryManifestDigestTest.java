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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import java.nio.charset.StandardCharsets;
import land.oras.exception.OrasException;
import land.oras.utils.Const;
import land.oras.utils.SupportedAlgorithm;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

/**
 * A manifest pulled by tag must match the {@code Docker-Content-Digest} the registry returns for it, since that digest
 * identifies the manifest afterwards (descriptor, policy verification).
 */
@WireMockTest
@Execution(ExecutionMode.SAME_THREAD)
class RegistryManifestDigestTest {

    // language=json
    private static final String MANIFEST = """
            {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",\
            "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
            "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
            "layers":[]}""";

    // language=json
    private static final String OTHER_MANIFEST = """
            {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",\
            "config":{"mediaType":"application/vnd.oci.empty.v1+json",\
            "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},\
            "layers":[],"annotations":{"other":"true"}}""";

    // language=json
    private static final String INDEX = """
            {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}""";

    // language=json
    private static final String OTHER_INDEX = """
            {"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],\
            "annotations":{"other":"true"}}""";

    @Test
    void shouldRejectManifestPulledByTagWhenBodyDoesNotMatchDigestHeader(WireMockRuntimeInfo wmRuntimeInfo) {
        stub(
                wmRuntimeInfo,
                "tag-mismatch",
                "latest",
                OTHER_MANIFEST,
                digest(MANIFEST),
                Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        OrasException e = assertThrows(
                OrasException.class, () -> registry().getManifest(ref(wmRuntimeInfo, "tag-mismatch", "latest")));
        assertTrue(e.getMessage().contains("Digest mismatch"), e.getMessage());
    }

    @Test
    void shouldRejectIndexPulledByTagWhenBodyDoesNotMatchDigestHeader(WireMockRuntimeInfo wmRuntimeInfo) {
        stub(wmRuntimeInfo, "index-mismatch", "latest", OTHER_INDEX, digest(INDEX), Const.DEFAULT_INDEX_MEDIA_TYPE);

        OrasException e = assertThrows(
                OrasException.class, () -> registry().getIndex(ref(wmRuntimeInfo, "index-mismatch", "latest")));
        assertTrue(e.getMessage().contains("Digest mismatch"), e.getMessage());
    }

    @Test
    void shouldRejectDescriptorWhenBodyDoesNotMatchDigestHeader(WireMockRuntimeInfo wmRuntimeInfo) {
        stub(
                wmRuntimeInfo,
                "descriptor-mismatch",
                "latest",
                OTHER_MANIFEST,
                digest(MANIFEST),
                Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        assertThrows(
                OrasException.class,
                () -> registry().getDescriptor(ref(wmRuntimeInfo, "descriptor-mismatch", "latest")));
    }

    @Test
    void shouldAcceptManifestPulledByTagWhenBodyMatchesDigestHeader(WireMockRuntimeInfo wmRuntimeInfo) {
        stub(wmRuntimeInfo, "tag-match", "latest", MANIFEST, digest(MANIFEST), Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        Manifest manifest = registry().getManifest(ref(wmRuntimeInfo, "tag-match", "latest"));

        assertEquals(digest(MANIFEST), manifest.getDescriptor().getDigest());
        assertEquals(
                MANIFEST.getBytes(StandardCharsets.UTF_8).length,
                manifest.getDescriptor().getSize());
    }

    @Test
    void shouldComputeDigestWhenDigestHeaderIsMissing(WireMockRuntimeInfo wmRuntimeInfo) {
        stub(wmRuntimeInfo, "no-header", "latest", MANIFEST, null, Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        Manifest manifest = registry().getManifest(ref(wmRuntimeInfo, "no-header", "latest"));

        assertEquals(digest(MANIFEST), manifest.getDescriptor().getDigest());
    }

    @Test
    void shouldAcceptManifestPulledByDigestWhenBodyMatches(WireMockRuntimeInfo wmRuntimeInfo) {
        String digest = digest(MANIFEST);
        stub(wmRuntimeInfo, "by-digest", digest, MANIFEST, digest, Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        Manifest manifest =
                registry().getManifest(ref(wmRuntimeInfo, "by-digest", "latest").withDigest(digest));

        assertEquals(digest, manifest.getDescriptor().getDigest());
    }

    @Test
    void shouldRejectManifestPulledByDigestWhenBodyDoesNotMatch(WireMockRuntimeInfo wmRuntimeInfo) {
        String digest = digest(MANIFEST);
        stub(wmRuntimeInfo, "by-digest-mismatch", digest, OTHER_MANIFEST, null, Const.DEFAULT_MANIFEST_MEDIA_TYPE);

        assertThrows(
                OrasException.class,
                () -> registry()
                        .getManifest(ref(wmRuntimeInfo, "by-digest-mismatch", "latest")
                                .withDigest(digest)));
    }

    private static void stub(
            WireMockRuntimeInfo wmRuntimeInfo,
            String repository,
            String reference,
            String body,
            @Nullable String digestHeader,
            String mediaType) {
        String path = "/v2/library/%s/manifests/%s".formatted(repository, reference);
        var head = WireMock.ok().withHeader(Const.CONTENT_TYPE_HEADER, mediaType);
        var get = WireMock.ok().withHeader(Const.CONTENT_TYPE_HEADER, mediaType).withBody(body);
        if (digestHeader != null) {
            head = head.withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digestHeader);
            get = get.withHeader(Const.DOCKER_CONTENT_DIGEST_HEADER, digestHeader);
        }
        WireMock wireMock = wmRuntimeInfo.getWireMock();
        wireMock.register(WireMock.head(WireMock.urlPathEqualTo(path)).willReturn(head));
        wireMock.register(WireMock.get(WireMock.urlPathEqualTo(path)).willReturn(get));
    }

    private static Registry registry() {
        return Registry.Builder.builder().withInsecure(true).build();
    }

    private static ContainerRef ref(WireMockRuntimeInfo wmRuntimeInfo, String repository, String tag) {
        return ContainerRef.parse("localhost:%d/library/%s:%s".formatted(wmRuntimeInfo.getHttpPort(), repository, tag));
    }

    private static String digest(String content) {
        return SupportedAlgorithm.SHA256.digest(content.getBytes(StandardCharsets.UTF_8));
    }
}
