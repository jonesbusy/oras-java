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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import land.oras.exception.OrasException;
import land.oras.utils.Const;
import land.oras.utils.JsonUtils;
import land.oras.utils.SupportedAlgorithm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

@Execution(ExecutionMode.CONCURRENT)
class OCILayoutNestedIndexTest {

    @TempDir
    private Path temp;

    private Path source;
    private OCILayout layout;
    private Manifest amd64;
    private Manifest arm64;
    private String imageDigest;

    @BeforeEach
    void createImage() {
        source = temp.resolve("source");
        layout = OCILayout.Builder.builder().defaults(source).build();
        amd64 = pushPlatform("amd64");
        arm64 = pushPlatform("arm64");
        Index image = Index.fromManifests(List.of(
                amd64.getDescriptor().withPlatform(Platform.of("linux", "amd64")),
                arm64.getDescriptor().withPlatform(Platform.of("linux", "arm64"))));
        imageDigest = layout.pushIndex(ref("multi"), image).getDescriptor().getDigest();
    }

    @Test
    void shouldCopyImageOutOfLayout() {
        assertCopiesImage();
    }

    @Test
    void shouldCopyImageOutOfLayoutListingOnlyItsIndex() throws Exception {
        keepOnlyImageIndex();
        assertCopiesImage();
    }

    @Test
    void shouldFindPlatformListedOnlyInNestedIndex() throws Exception {
        keepOnlyImageIndex();
        assertEquals(
                arm64.getDescriptor().getDigest(),
                layout.getManifest(digestRef(arm64.getDescriptor().getDigest()))
                        .getDescriptor()
                        .getDigest());
        assertThrows(
                OrasException.class,
                () -> layout.getManifest(digestRef(SupportedAlgorithm.SHA256.digest(new byte[] {1}))));
    }

    @Test
    void shouldReturnIndexNamedByReference() {
        assertEquals(2, layout.getIndex(ref("multi")).getManifests().size());
        assertEquals(2, layout.getIndex(digestRef(imageDigest)).getManifests().size());
        assertEquals(
                3,
                layout.getIndex(LayoutRef.parse(source.toString()))
                        .getManifests()
                        .size());
        assertThrows(OrasException.class, () -> layout.getIndex(ref("missing")));
    }

    private void assertCopiesImage() {
        Path path = temp.resolve("target");
        OCILayout target = OCILayout.Builder.builder().defaults(path).build();
        LayoutRef targetRef = LayoutRef.parse("%s:multi".formatted(path));
        CopyUtils.copy(layout, ref("multi"), target, targetRef, CopyUtils.CopyOptions.shallow());
        assertEquals(imageDigest, target.getDescriptor(targetRef).getDigest());
        for (Manifest platform : List.of(amd64, arm64)) {
            String digest = platform.getDescriptor().getDigest();
            assertDoesNotThrow(() -> target.getManifest(targetRef.withDigest(digest)));
        }
    }

    private Manifest pushPlatform(String arch) {
        byte[] content = arch.getBytes(StandardCharsets.UTF_8);
        Layer layer = layout.pushBlob(digestRef(SupportedAlgorithm.SHA256.digest(content)), content);
        Config config = layout.pushConfig(digestRef(Config.empty().getDigest()), Config.empty());
        Manifest manifest = Manifest.empty().withConfig(config).withLayers(List.of(layer));
        return layout.pushManifest(LayoutRef.parse(source.toString()), manifest);
    }

    private void keepOnlyImageIndex() throws Exception {
        Path indexPath = source.resolve(Const.OCI_LAYOUT_INDEX);
        Index root = Index.fromPath(indexPath);
        List<ManifestDescriptor> image = root.getManifests().stream()
                .filter(m -> imageDigest.equals(m.getDigest()))
                .toList();
        Files.writeString(indexPath, JsonUtils.toJson(Index.fromManifests(image)));
    }

    private LayoutRef ref(String tag) {
        return LayoutRef.parse("%s:%s".formatted(source, tag));
    }

    private LayoutRef digestRef(String digest) {
        return LayoutRef.parse("%s@%s".formatted(source, digest));
    }
}
