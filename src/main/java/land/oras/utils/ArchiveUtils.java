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

package land.oras.utils;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;
import java.util.stream.Stream;
import land.oras.LocalPath;
import land.oras.exception.OrasException;
import org.apache.commons.compress.archivers.ArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.zip.AsiExtraField;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveInputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.apache.commons.compress.compressors.zstandard.ZstdCompressorInputStream;
import org.apache.commons.compress.compressors.zstandard.ZstdCompressorOutputStream;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Archive utilities
 */
@NullMarked
public final class ArchiveUtils {

    /**
     * Logger
     */
    private static final Logger LOG = LoggerFactory.getLogger(ArchiveUtils.class);

    // PATH_MAX on Linux
    private static final int MAX_SYMLINK_TARGET_LENGTH = 4096;

    /**
     * Hidden constructor
     */
    private ArchiveUtils() {}

    /**
     * Create a temporary archive when uploading directory layers
     * @return The path to the archive
     */
    public static Path createTempTar() {
        try {
            return Files.createTempFile("oras", ".tar");
        } catch (IOException e) {
            throw new OrasException("Failed to create temporary archive", e);
        }
    }

    /**
     * Create a temporary zip file when uploading directory layers with zip media type
     * @return The path to the zip file
     */
    public static Path createTempZip() {
        try {
            return Files.createTempFile("oras", ".zip");
        } catch (IOException e) {
            throw new OrasException("Failed to create temporary zip file", e);
        }
    }

    /**
     * Create a temporary directory
     * @return The path to the temporary directory
     */
    public static Path createTempDir() {
        try {
            return Files.createTempDirectory("oras");
        } catch (IOException e) {
            throw new OrasException("Failed to create temporary directory", e);
        }
    }

    /**
     * Zip a local source dire and return a temporary zip file as a local path
     * @param sourceDir The source directory
     * @return The local path to the zip file
     */
    public static LocalPath zip(LocalPath sourceDir) {
        Path zipFile = createTempZip();
        boolean isAbsolute = sourceDir.getPath().isAbsolute();
        try (OutputStream fos = Files.newOutputStream(zipFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos);
                ZipArchiveOutputStream zaos = new ZipArchiveOutputStream(bos)) {
            try (Stream<Path> paths = Files.walk(sourceDir.getPath())) {
                paths.forEach(path -> {
                    LOG.trace("Visiting path: {}", path);
                    try {
                        Path baseName = isAbsolute ? sourceDir.getPath().getFileName() : sourceDir.getPath();
                        Path relativePath = baseName.resolve(sourceDir.getPath().relativize(path));
                        if (relativePath.toString().isEmpty()) {
                            LOG.trace("Skipping root directory: {}", path);
                            return;
                        }
                        String entryName = relativePath.toString();
                        if (Files.isSymbolicLink(path)) {
                            LOG.trace("Adding symlink entry to zip: {}", entryName);
                            Path linkTarget = Files.readSymbolicLink(path);
                            ZipArchiveEntry entry = new ZipArchiveEntry(entryName);
                            AsiExtraField asiField = new AsiExtraField();
                            asiField.setLinkedFile(linkTarget.toString());
                            // 0120000 = S_IFLNK (symlink file type), 0755 = permissions
                            asiField.setMode(0120755);
                            entry.addExtraField(asiField);
                            entry.setSize(0);
                            zaos.putArchiveEntry(entry);
                        } else if (Files.isDirectory(path)) {
                            LOG.trace("Adding directory entry to zip: {}", entryName + "/");
                            ZipArchiveEntry entry = new ZipArchiveEntry(entryName + "/");
                            zaos.putArchiveEntry(entry);
                        } else {
                            LOG.trace("Adding file entry to zip: {}", entryName);
                            ZipArchiveEntry entry = new ZipArchiveEntry(entryName);
                            entry.setSize(Files.size(path));
                            zaos.putArchiveEntry(entry);
                            try (InputStream fis = Files.newInputStream(path)) {
                                fis.transferTo(zaos);
                            }
                        }
                        zaos.closeArchiveEntry();
                    } catch (IOException e) {
                        throw new OrasException("Failed to create zip file", e);
                    }
                });
            }
        } catch (IOException e) {
            throw new OrasException("Failed to create zip file", e);
        }
        return LocalPath.of(zipFile, Const.ZIP_MEDIA_TYPE);
    }

    /**
     * Create a tar file from a directory, prefixing every entry with the source directory's own name.
     * <p>Equivalent to calling {@link #tar(LocalPath, boolean) tar(sourceDir, true)}.</p>
     * @param sourceDir The source directory
     * @return The local path to the temporary tar file
     */
    public static LocalPath tar(LocalPath sourceDir) {
        return tar(sourceDir, true);
    }

    /**
     * Create a tar file from a directory.
     * <p>When {@code includeDirectoryName} is {@code true} (the default behaviour) every entry
     * is prefixed with the source directory's own name, e.g. {@code mydir/blobs/sha256/...}.
     * When {@code false}, entries are stored relative to the source directory itself, e.g.
     * {@code blobs/sha256/...} — which is the format required by the OCI Image Layout
     * specification when packaging a layout as a plain tar archive.</p>
     * @param sourceDir The source directory
     * @param includeDirectoryName {@code true} to prefix entries with the directory name,
     *                             {@code false} for root-relative entry names
     * @return The local path to the temporary tar file
     */
    public static LocalPath tar(LocalPath sourceDir, boolean includeDirectoryName) {
        Path tarFile = createTempTar();
        boolean isAbsolute = sourceDir.getPath().isAbsolute();
        try (OutputStream fos = Files.newOutputStream(tarFile);

                // Output stream chain
                BufferedOutputStream bos = new BufferedOutputStream(fos);
                TarArchiveOutputStream taos = new TarArchiveOutputStream(bos)) {

            taos.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
            try (Stream<Path> paths = Files.walk(sourceDir.getPath())) {
                paths.forEach(path -> {
                    LOG.trace("Visiting path: {}", path);
                    try {
                        Path relativePath;
                        if (includeDirectoryName) {
                            Path baseName = isAbsolute ? sourceDir.getPath().getFileName() : sourceDir.getPath();
                            relativePath = baseName.resolve(sourceDir.getPath().relativize(path));
                        } else {
                            relativePath = sourceDir.getPath().relativize(path);
                        }
                        if (relativePath.toString().isEmpty()) {
                            LOG.trace("Skipping root directory: {}", path);
                            return;
                        }
                        String entryName = relativePath.toString();

                        TarArchiveEntry entry = null;
                        BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class);

                        if (Files.isSymbolicLink(path)) {
                            LOG.trace("Adding symlink entry: {}", entryName);
                            Path linkTarget = Files.readSymbolicLink(path);
                            entry = new TarArchiveEntry(entryName, TarArchiveEntry.LF_SYMLINK);
                            entry.setLinkName(linkTarget.toString());
                            entry.setSize(0);
                        } else {
                            LOG.trace("Adding entry: {}", entryName);
                            entry = new TarArchiveEntry(path.toFile(), entryName);
                            entry.setSize(attrs.isRegularFile() ? Files.size(path) : 0);
                        }

                        // Get posix permissions
                        int mode;
                        if (OsUtils.isPosixFileSystemSupported()) {
                            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
                            mode = permissionsToMode(permissions);
                            LOG.trace("Permissions: {}", permissions);
                        } else {
                            mode = Files.isDirectory(path) || Files.isExecutable(path) ? 0755 : 0644;
                        }
                        LOG.trace("Mode: {}", mode);

                        // Set UID, GID, Uname, Gname to zero or empty
                        entry.setUserId(0);
                        entry.setGroupId(0);
                        entry.setUserName("");
                        entry.setGroupName("");
                        entry.setMode(mode);
                        taos.putArchiveEntry(entry);
                        // If it's a regular file, write the file data
                        if (attrs.isRegularFile() && !entry.isSymbolicLink()) {
                            try (InputStream fis = Files.newInputStream(path)) {
                                fis.transferTo(taos); // Write file contents to tar
                            }
                        }
                        taos.closeArchiveEntry();
                    } catch (IOException e) {
                        throw new OrasException("Failed to create tar.gz file", e);
                    }
                });
            } catch (IOException e) {
                throw new OrasException("Failed to create tar.gz file", e);
            }
        } catch (IOException e) {
            throw new OrasException("Failed to create tar.gz file", e);
        }
        return LocalPath.of(tarFile, Const.DEFAULT_BLOB_MEDIA_TYPE);
    }

    /**
     * Create a tar compressed file from a directory
     * @param sourceDir The source directory
     * @param mediaType The media type
     * @return The path to the tar compressed file
     */
    public static LocalPath tarcompress(LocalPath sourceDir, String mediaType) {
        return compress(tar(sourceDir), mediaType);
    }

    /**
     * Ensure that the entry is safe to extract
     * @param entry The tar entry
     * @param target The target directory
     * @throws IOException
     */
    static void ensureSafeEntry(ArchiveEntry entry, Path target) throws IOException {
        // Prevent path traversal attacks
        Path outputPath = target.resolve(entry.getName()).normalize();
        Path normalizedTarget = target.toAbsolutePath().normalize();
        if (!outputPath.startsWith(normalizedTarget)) {
            throw new IOException("Entry is outside of the target dir: " + target);
        }
    }

    /**
     * Ensure that a symlink entry's link target resolves inside the extraction directory.
     * Stops an archive from planting a symlink that points outside the target tree, which
     * would otherwise let subsequent regular-file entries write outside the target dir.
     * <p>The link target is resolved against the <em>real</em> (symlink-following) location of
     * its parent directory rather than its lexical parent: an earlier entry in the same archive
     * may have already planted a symlink there, so an in-bounds-looking relative target (e.g.
     * {@code ..}) can still climb outside the extraction root once that parent is followed.</p>
     * @param outputPath The on-disk path where the symlink will be created
     * @param linkTarget The raw link target string from the archive entry
     * @param target The extraction root
     * @throws IOException if the link target escapes the extraction root
     */
    static void ensureSafeSymlinkTarget(Path outputPath, Path linkTarget, Path target) throws IOException {
        Path realTarget = target.toRealPath();
        Path parent = outputPath.getParent();
        Path realParent = Files.exists(parent)
                ? parent.toRealPath()
                : parent.toAbsolutePath().normalize();
        Path resolved = (linkTarget.isAbsolute() ? linkTarget : realParent.resolve(linkTarget)).normalize();
        if (!resolved.startsWith(realTarget)) {
            throw new IOException(
                    "Refusing to create symlink that escapes target dir: " + outputPath + " -> " + linkTarget);
        }
    }

    /**
     * Ensure that, once any symlink already materialized by an earlier entry in the same
     * archive is followed, this entry's output path cannot resolve outside the extraction root.
     * <p>Lexical containment ({@link #ensureSafeEntry}) is not enough: an entry name can stay
     * syntactically under {@code target} while a previously created intermediate symlink makes
     * its real on-disk location land elsewhere. Only path components that already exist are
     * resolved; components not yet created cannot be symlinks and will be created fresh under
     * an already-verified, contained parent.</p>
     * @param target The extraction root
     * @param outputPath The lexical output path computed for the current entry
     * @throws IOException if an existing intermediate component resolves outside the extraction root
     */
    static void ensureContainedThroughExistingSymlinks(Path target, Path outputPath) throws IOException {
        Path realTargetRoot = target.toRealPath();
        Path relative = target.toAbsolutePath().normalize().relativize(outputPath);
        Path probe = target;
        for (Path component : relative) {
            probe = probe.resolve(component);
            if (Files.exists(probe, LinkOption.NOFOLLOW_LINKS)
                    && !probe.toRealPath().startsWith(realTargetRoot)) {
                throw new IOException(
                        "Refusing to extract entry that resolves outside target dir through an existing symlink: "
                                + outputPath);
            }
        }
    }

    /**
     * Extract a tar file to a target directory
     * @param path The tar file
     * @param target The target directory
     */
    public static void untar(Path path, Path target) {
        untar(path, target, ExtractionLimits.DEFAULT);
    }

    /**
     * Extract a tar file to a target directory
     * @param path The tar file
     * @param target The target directory
     * @param limits The extraction limits
     */
    public static void untar(Path path, Path target, ExtractionLimits limits) {
        try (InputStream fis = Files.newInputStream(path)) {
            untar(fis, target, limits);
        } catch (IOException e) {
            throw new OrasException("Failed to extract tar file", e);
        }
    }

    /**
     * Uncompress a compressed file and untar it to the target directory
     * @param path The compressed file
     * @param target The target directory
     * @param mediaType The media type of the compressed file
     */
    public static void uncompressuntar(Path path, Path target, String mediaType) {
        uncompressuntar(path, target, mediaType, ExtractionLimits.DEFAULT);
    }

    /**
     * Uncompress a compressed file and untar it to the target directory
     * @param path The compressed file
     * @param target The target directory
     * @param mediaType The media type of the compressed file
     * @param limits The extraction limits, applied to both the uncompress and the extract step
     */
    public static void uncompressuntar(Path path, Path target, String mediaType, ExtractionLimits limits) {
        LocalPath tar = null;
        try {
            tar = uncompress(Files.newInputStream(path), mediaType, limits);
            untar(tar.getPath(), target, limits);
        } catch (IOException e) {
            throw new OrasException("Failed to extract tar.gz file", e);
        } finally {
            if (tar != null) {
                deleteQuietly(tar.getPath());
            }
        }
    }

    /**
     * Uncompress a compressed file and untar to a temporary directory
     * @param path The compressed file
     * @param mediaType The media type of the compressed file
     * @return The path to the temporary directory
     */
    public static Path uncompressuntar(Path path, String mediaType) {
        Path tempDir = createTempDir();
        uncompressuntar(path, tempDir, mediaType);
        return tempDir;
    }

    /**
     * Convienience method to extract a tar file to a temporary directory
     * @param path The tar file
     * @return The path to the temporary directory
     */
    public static Path untar(Path path) {
        Path tempDir = createTempDir();
        untar(path, tempDir);
        return tempDir;
    }

    /**
     * Extract a zip file to a target directory
     * @param path The zip file
     * @param target The target directory
     */
    public static void unzip(Path path, Path target) {
        unzip(path, target, ExtractionLimits.DEFAULT);
    }

    /**
     * Extract a zip file to a target directory
     * @param path The zip file
     * @param target The target directory
     * @param limits The extraction limits
     */
    public static void unzip(Path path, Path target, ExtractionLimits limits) {
        try {
            unzip(Files.newInputStream(path), target, limits);
        } catch (IOException e) {
            throw new OrasException("Failed to extract zip file", e);
        }
    }

    /**
     * Unzip a file to a temporary directory and return the local path to the temporary directory
     * @param fis The zip file input stream
     * @return The local path to the temporary directory
     */
    static LocalPath unzip(InputStream fis) {
        return unzip(fis, ExtractionLimits.DEFAULT);
    }

    static LocalPath unzip(InputStream fis, ExtractionLimits limits) {
        Path tempDir = createTempDir();
        unzip(fis, tempDir, limits);
        return LocalPath.of(tempDir);
    }

    /**
     * Extract a zip file to a target directory
     * @param fis The zip file input stream
     * @param target The target directory
     */
    static void unzip(InputStream fis, Path target) {
        unzip(fis, target, ExtractionLimits.DEFAULT);
    }

    static void unzip(InputStream fis, Path target, ExtractionLimits limits) {
        ExtractionLimits.Budget budget = limits.newBudget();
        // Open the zip file for reading
        try {
            Files.createDirectories(target);
            try (BufferedInputStream bis = new BufferedInputStream(fis);
                    ZipArchiveInputStream zais = new ZipArchiveInputStream(bis)) {
                ZipArchiveEntry entry;

                // Iterate through zip entries
                while ((entry = zais.getNextEntry()) != null) {
                    budget.addEntry();

                    // Check if the entry is outside the target directory
                    ensureSafeEntry(entry, target);

                    // Prevent path traversal attacks
                    Path outputPath = target.resolve(entry.getName()).normalize();

                    // Prevent an earlier entry's symlink from being used to escape target
                    ensureContainedThroughExistingSymlinks(target, outputPath);

                    if (entry.isDirectory()) {
                        LOG.debug("Extracting directory: {}", entry.getName());
                        Files.createDirectories(outputPath);
                    }
                    // Check symlink from AsiExtraField
                    else {
                        AsiExtraField asiField = (AsiExtraField) entry.getExtraField(new AsiExtraField().getHeaderId());
                        if (entry.isUnixSymlink() || (asiField != null && asiField.isLink())) {
                            LOG.debug("Extracting symlink: {}", entry.getName());
                            Files.createDirectories(outputPath.getParent());
                            String linkStr =
                                    asiField != null ? asiField.getLinkedFile() : readSymlinkTarget(zais, budget);
                            Path linkPath = Paths.get(linkStr);
                            ensureSafeSymlinkTarget(outputPath, linkPath, target);
                            createSymbolicLink(outputPath, linkPath);
                        } else {
                            LOG.debug("Extracting file: {}", entry.getName());
                            Files.createDirectories(outputPath.getParent());
                            try (OutputStream out = Files.newOutputStream(
                                    outputPath,
                                    StandardOpenOption.CREATE,
                                    StandardOpenOption.TRUNCATE_EXISTING,
                                    StandardOpenOption.WRITE,
                                    LinkOption.NOFOLLOW_LINKS)) {
                                copyBounded(zais, out, budget);
                            }
                        }
                    }
                }
            }
        } catch (ExtractionLimits.ExtractionLimitException e) {
            throw new OrasException("Failed to extract zip file: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new OrasException("Failed to extract zip file", e);
        }
    }

    /**
     * Extract a tar file to a target directory
     * @param fis The archive stream
     * @param target The target directory
     */
    public static void untar(InputStream fis, Path target) {
        untar(fis, target, ExtractionLimits.DEFAULT);
    }

    /**
     * Extract a tar file to a target directory
     * @param fis The archive stream
     * @param target The target directory
     * @param limits The extraction limits
     */
    public static void untar(InputStream fis, Path target, ExtractionLimits limits) {
        ExtractionLimits.Budget budget = limits.newBudget();
        // Open the tar.gz file for reading
        try {
            Files.createDirectories(target);
            try (BufferedInputStream bis = new BufferedInputStream(fis);
                    TarArchiveInputStream tais = new TarArchiveInputStream(bis)) {

                TarArchiveEntry entry;
                // Iterate through tar entries
                while ((entry = tais.getNextEntry()) != null) {
                    budget.addEntry();

                    // Check if the entry is outside the target directory
                    ensureSafeEntry(entry, target);

                    // Prevent path traversal attacks
                    Path outputPath = target.resolve(entry.getName()).normalize();

                    // Prevent an earlier entry's symlink from being used to escape target
                    ensureContainedThroughExistingSymlinks(target, outputPath);

                    LOG.trace("Extracting entry: {}", entry.getName());

                    if (entry.isDirectory()) {
                        LOG.debug("Extracting directory: {}", entry.getName());
                        Files.createDirectories(outputPath);
                    } else {
                        LOG.trace("Creating directories for file: {}", outputPath.getParent());
                        Files.createDirectories(outputPath.getParent());

                        // Restore file permissions (optional, based on your need)
                        if (entry.isSymbolicLink()) {
                            Path linkPath = Paths.get(entry.getLinkName());
                            ensureSafeSymlinkTarget(outputPath, linkPath, target);
                            createSymbolicLink(outputPath, linkPath);
                        } else {
                            try (OutputStream out = Files.newOutputStream(
                                    outputPath,
                                    StandardOpenOption.CREATE,
                                    StandardOpenOption.TRUNCATE_EXISTING,
                                    StandardOpenOption.WRITE,
                                    LinkOption.NOFOLLOW_LINKS)) {
                                copyBounded(tais, out, budget);
                            }
                            if (OsUtils.isPosixFileSystemSupported()) {
                                Files.setPosixFilePermissions(outputPath, convertToPosixPermissions(entry.getMode()));
                            }
                        }
                    }
                }
            }
        } catch (ExtractionLimits.ExtractionLimitException e) {
            throw new OrasException("Failed to extract tar file: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new OrasException("Failed to extract tar file", e);
        }
    }

    /**
     * Compress a tar file to a tar.gz or tar.zstd file depending on the requested media type
     * @param path The tar file
     * @param mediaType The target media type
     * @return The path to the tar.gz file or the tar.zstd file
     */
    public static LocalPath compress(LocalPath path, String mediaType) {
        return SupportedCompression.fromMediaType(mediaType).compress(path);
    }

    /**
     * Extract a compressed file from a tar.gz or tar.zstd file depending on the requested media type
     * @param is The compressed input stream
     * @param mediaType The media type of the stream to select the uncompression method
     * @return The path to the tar.gz file or the tar.zstd file
     */
    public static LocalPath uncompress(InputStream is, String mediaType) {
        return uncompress(is, mediaType, ExtractionLimits.DEFAULT);
    }

    /**
     * Extract a compressed file from a tar.gz or tar.zstd file depending on the requested media type
     * @param is The compressed input stream
     * @param mediaType The media type of the stream to select the uncompression method
     * @param limits The extraction limits
     * @return The uncompressed content in a temporary location
     */
    public static LocalPath uncompress(InputStream is, String mediaType, ExtractionLimits limits) {
        return SupportedCompression.fromMediaType(mediaType).uncompress(is, limits);
    }

    static LocalPath compressZstd(LocalPath tarFile) {
        LOG.trace("Compressing tar file to zstd archive");
        Path tarGzFile = Paths.get(tarFile + ".gz");
        try (InputStream fis = Files.newInputStream(tarFile.getPath());
                BufferedInputStream bis = new BufferedInputStream(fis);
                OutputStream fos = Files.newOutputStream(tarGzFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos);
                ZstdCompressorOutputStream zstdos = new ZstdCompressorOutputStream(bos)) {

            bis.transferTo(zstdos);
        } catch (IOException e) {
            throw new OrasException("Failed to compress tar file to zstd archive", e);
        }
        return LocalPath.of(tarGzFile, Const.BLOB_DIR_ZSTD_MEDIA_TYPE);
    }

    static LocalPath compressGzip(LocalPath tarFile) {
        LOG.trace("Compressing tar file to gz archive");
        Path tarGzFile = Paths.get(tarFile.toString() + ".gz");
        try (InputStream fis = Files.newInputStream(tarFile.getPath());
                BufferedInputStream bis = new BufferedInputStream(fis);
                OutputStream fos = Files.newOutputStream(tarGzFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos);
                GzipCompressorOutputStream gzos = new GzipCompressorOutputStream(bos)) {

            bis.transferTo(gzos);
        } catch (IOException e) {
            throw new OrasException("Failed to compress tar file to gz archive", e);
        }
        return LocalPath.of(tarGzFile, Const.DEFAULT_BLOB_DIR_MEDIA_TYPE);
    }

    static LocalPath uncompressGzip(InputStream inputStream, ExtractionLimits limits) {
        LOG.trace("Uncompressing tar.gz file");
        Path tarFile = createTempTar();
        try (BufferedInputStream bis = new BufferedInputStream(inputStream);
                GzipCompressorInputStream cis = new GzipCompressorInputStream(bis);
                OutputStream fos = Files.newOutputStream(tarFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos)) {
            copyBounded(cis, bos, limits.newBudget());
        } catch (ExtractionLimits.ExtractionLimitException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to uncompress tar.gz file: " + e.getMessage(), e);
        } catch (IOException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to uncompress tar.gz file", e);
        }
        return LocalPath.of(tarFile, Const.DEFAULT_BLOB_MEDIA_TYPE);
    }

    static LocalPath uncompressZstd(InputStream inputStream, ExtractionLimits limits) {
        LOG.trace("Uncompressing tar.zstd file");
        Path tarFile = createTempTar();
        try (BufferedInputStream bis = new BufferedInputStream(inputStream);
                ZstdCompressorInputStream cis = new ZstdCompressorInputStream(bis);
                OutputStream fos = Files.newOutputStream(tarFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos)) {
            copyBounded(cis, bos, limits.newBudget());
        } catch (ExtractionLimits.ExtractionLimitException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to uncompress tar.zstd file: " + e.getMessage(), e);
        } catch (IOException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to uncompress tar.zstd file", e);
        }
        return LocalPath.of(tarFile, Const.DEFAULT_BLOB_MEDIA_TYPE);
    }

    static LocalPath copyTar(InputStream inputStream, ExtractionLimits limits) {
        Path tarFile = createTempTar();
        try (InputStream is = inputStream;
                OutputStream fos = Files.newOutputStream(tarFile);
                BufferedOutputStream bos = new BufferedOutputStream(fos)) {
            copyBounded(is, bos, limits.newBudget());
        } catch (ExtractionLimits.ExtractionLimitException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to copy stream to temporary file: " + e.getMessage(), e);
        } catch (IOException e) {
            deleteQuietly(tarFile);
            throw new OrasException("Failed to copy stream to temporary file", e);
        }
        return LocalPath.of(tarFile, Const.DEFAULT_BLOB_MEDIA_TYPE);
    }

    private static void copyBounded(InputStream in, OutputStream out, ExtractionLimits.Budget budget)
            throws IOException {
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            budget.addBytes(read);
            out.write(buffer, 0, read);
        }
    }

    private static String readSymlinkTarget(InputStream in, ExtractionLimits.Budget budget) throws IOException {
        byte[] link = in.readNBytes(MAX_SYMLINK_TARGET_LENGTH + 1);
        budget.addBytes(link.length);
        if (link.length > MAX_SYMLINK_TARGET_LENGTH) {
            throw new IOException("Symlink target exceeds %d bytes".formatted(MAX_SYMLINK_TARGET_LENGTH));
        }
        return new String(link, StandardCharsets.UTF_8);
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            LOG.warn("Failed to delete temporary file {}", path, e);
        }
    }

    /**
     * Create a symbolic link, logging a warning if the operation is not supported.
     * Symlink creation may fail on systems that do not support symbolic links (e.g. Windows
     * without Developer Mode enabled or without administrator privileges).
     * @param link The link to create
     * @param target The target of the link
     */
    private static void createSymbolicLink(Path link, Path target) {
        try {
            LOG.trace("Creating symlink {} -> {}", link, target);
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | SecurityException e) {
            LOG.warn("Cannot create symlink {}: {}", link.getFileName(), e.getMessage());
        } catch (IOException e) {
            throw new OrasException("Failed to create symlink: " + link.getFileName(), e);
        }
    }

    /**
     * Opposite of convertToPosixPermissions. Convert PosixFilePermissions to mode
     * @param permissions The permissions
     * @return The mode
     */
    private static int permissionsToMode(Set<PosixFilePermission> permissions) {
        int mode = 0;
        if (permissions.contains(PosixFilePermission.OWNER_READ)) mode |= 0400;
        if (permissions.contains(PosixFilePermission.OWNER_WRITE)) mode |= 0200;
        if (permissions.contains(PosixFilePermission.OWNER_EXECUTE)) mode |= 0100;
        if (permissions.contains(PosixFilePermission.GROUP_READ)) mode |= 0040;
        if (permissions.contains(PosixFilePermission.GROUP_WRITE)) mode |= 0020;
        if (permissions.contains(PosixFilePermission.GROUP_EXECUTE)) mode |= 0010;
        if (permissions.contains(PosixFilePermission.OTHERS_READ)) mode |= 0004;
        if (permissions.contains(PosixFilePermission.OTHERS_WRITE)) mode |= 0002;
        if (permissions.contains(PosixFilePermission.OTHERS_EXECUTE)) mode |= 0001;
        return mode;
    }

    /**
     * Convert the tar entry mode to PosixFilePermissions
     * @param mode The mode
     * @return The permissions
     */
    private static Set<PosixFilePermission> convertToPosixPermissions(int mode) {
        Set<PosixFilePermission> permissions = EnumSet.noneOf(PosixFilePermission.class);

        if ((mode & 0400) != 0) permissions.add(PosixFilePermission.OWNER_READ);
        if ((mode & 0200) != 0) permissions.add(PosixFilePermission.OWNER_WRITE);
        if ((mode & 0100) != 0) permissions.add(PosixFilePermission.OWNER_EXECUTE);

        if ((mode & 0040) != 0) permissions.add(PosixFilePermission.GROUP_READ);
        if ((mode & 0020) != 0) permissions.add(PosixFilePermission.GROUP_WRITE);
        if ((mode & 0010) != 0) permissions.add(PosixFilePermission.GROUP_EXECUTE);

        if ((mode & 0004) != 0) permissions.add(PosixFilePermission.OTHERS_READ);
        if ((mode & 0002) != 0) permissions.add(PosixFilePermission.OTHERS_WRITE);
        if ((mode & 0001) != 0) permissions.add(PosixFilePermission.OTHERS_EXECUTE);

        return permissions;
    }
}
