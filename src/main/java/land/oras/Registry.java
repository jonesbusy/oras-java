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

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.function.BiFunction;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import land.oras.auth.AuthProvider;
import land.oras.auth.AuthStoreAuthenticationProvider;
import land.oras.auth.BearerTokenProvider;
import land.oras.auth.HttpClient;
import land.oras.auth.NoAuthProvider;
import land.oras.auth.RegistriesConf;
import land.oras.auth.Scopes;
import land.oras.auth.UsernamePasswordProvider;
import land.oras.exception.OrasException;
import land.oras.policy.ContainersPolicy;
import land.oras.policy.PolicyContext;
import land.oras.policy.Transport;
import land.oras.utils.ArchiveUtils;
import land.oras.utils.Const;
import land.oras.utils.ExtractionLimits;
import land.oras.utils.JsonUtils;
import land.oras.utils.SupportedAlgorithm;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

/**
 * A registry is the main entry point for interacting with a container registry
 */
@NullMarked
public final class Registry extends OCI<ContainerRef> {

    /**
     * Max concurrent downloads and upload for blobs
     */
    private int maxConcurrentDownloads = 1;

    /**
     * The executor service for parallel operations
     */
    private ExecutorService executorService;

    /**
     * The registries configuration loaded from the environment
     */
    private @Nullable RegistriesConf registriesConf;

    /**
     * The HTTP client
     */
    private HttpClient client;

    /**
     * The auth provider
     */
    private AuthProvider authProvider;

    /**
     * Insecure. Use HTTP instead of HTTPS
     */
    private boolean insecure;

    /**
     * The default registry to use. If null will use registry from the container ref
     */
    private @Nullable String registry;

    /**
     * Skip TLS verification
     */
    private boolean skipTlsVerify;

    /**
     * Whether the transport (HTTP vs HTTPS) has been explicitly decided for this registry and must
     * not be re-resolved from registries.conf. Set when a registry is derived to contact a specific
     * mirror so that a registry-level {@code insecure} entry for the mirror host cannot silently
     * downgrade an explicitly-secure per-mirror connection to plaintext HTTP.
     */
    private boolean transportLocked;

    /**
     * Path to a PEM-encoded CA certificate or bundle for TLS verification
     */
    private @Nullable Path caFilePath;

    /**
     * PEM-encoded CA certificate or bundle content for TLS verification
     */
    private @Nullable String caContent;

    /**
     * The meter registry for metrics
     */
    private @Nullable MeterRegistry meterRegistry;

    /**
     * Maximum number of attempts for retryable requests (1 = no retry)
     */
    private int maxRetries = 3;

    /**
     * Initial delay between retries in milliseconds
     */
    private long retryDelayMs = 500L;

    /**
     * Upper bound on retry delay in milliseconds
     */
    private long maxRetryDelayMs = 30_000L;

    /**
     * Maximum number of pages to fetch during tag listing (0 = unlimited).
     */
    private int tagListMaxPages = 100;

    /**
     * Maximum number of pages to fetch during referrer listing (0 = unlimited).
     */
    private int referrerListMaxPages = 100;

    /**
     * Maximum number of pages to fetch during repository listing (0 = unlimited).
     */
    private int repositoryListMaxPages = 100;

    private ExtractionLimits extractionLimits = ExtractionLimits.DEFAULT;

    /**
     * The containers policy for trust verification
     */
    private @Nullable ContainersPolicy containersPolicy;

    /**
     * Constructor
     */
    private Registry() {
        this.authProvider = new NoAuthProvider();
        this.client = HttpClient.Builder.builder().build();
    }

    @Override
    public boolean canMount(OCI<?> other, ContainerRef sourceRef, ContainerRef targetRef) {
        if (!(other instanceof Registry otherRegistry)) {
            LOG.debug("Other OCI is not a registry, cannot mount");
            return false;
        }
        // Not the same registry
        String effectiveSourceRegistry = sourceRef.getEffectiveRegistry(this);
        String effectiveTargetRegistry = targetRef.getEffectiveRegistry(otherRegistry);
        if (!effectiveSourceRegistry.equals(effectiveTargetRegistry)) {
            LOG.debug(
                    "Cannot mount blob from registry {} to registry {}",
                    effectiveSourceRegistry,
                    effectiveTargetRegistry);
            return false;
        }
        // Not the same auth
        String authHeaderSource = authProvider.getAuthHeader(sourceRef);
        String authHeaderTarget = otherRegistry.authProvider.getAuthHeader(targetRef);
        if (!(authHeaderSource == authHeaderTarget
                || (authHeaderSource != null
                        && authHeaderTarget != null
                        && MessageDigest.isEqual(
                                authHeaderSource.getBytes(StandardCharsets.UTF_8),
                                authHeaderTarget.getBytes(StandardCharsets.UTF_8))))) {
            LOG.debug("Authentication is different between source and target registry, cannot mount");
            return false;
        }
        LOG.debug("Blob can be mounted from registry {} to registry {}", sourceRef, targetRef);
        return true;
    }

    @Override
    public boolean mountBlob(ContainerRef sourceRef, ContainerRef targetRef) {
        String digest = sourceRef.getDigest();
        if (digest == null) {
            throw new OrasException("Digest is required to mount blob");
        }
        ContainerRef ref = targetRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).mountBlob(sourceRef, ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).mountBlob(sourceRef, ref);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsMountPath(this, sourceRef)));
        HttpClient.ResponseWrapper<String> response = client.post(
                uri,
                new byte[0],
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(response);
        if (response.statusCode() == 201) {
            LOG.info("Blob mounted successfully from {}: {}", sourceRef.getFullRepository(), digest);
            return true;
        }
        if (response.statusCode() == 202) {
            LOG.info("Mount not supported by registry. Need to process with push {}", digest);
            return false;
        }
        handleError(response);
        return false;
    }

    /**
     * Get the registries configuration
     * @return The registries configuration
     */
    public RegistriesConf getRegistriesConf() {
        return Objects.requireNonNull(registriesConf, "registriesConf");
    }

    /**
     * Return a new builder for this registry
     * @return The builder
     */
    public static Builder builder() {
        return Builder.builder();
    }

    /**
     * Return this registry with insecure flag
     * @param insecure Insecure
     */
    private void setInsecure(boolean insecure) {
        this.insecure = insecure;
    }

    /**
     * Set the max concurrent downloads and uploads for blobs. Default to number of available processors
     * @param maxConcurrentDownloads Max concurrent downloads and uploads for blobs
     */
    private void setParallelism(int maxConcurrentDownloads) {
        this.maxConcurrentDownloads = maxConcurrentDownloads;
    }

    /**
     * Allow consumer to set custom executor service for parallel operations. If not set, a default one will be created with the given parallelism
     * @param executorService The executor service
     */
    private void setExecutorService(ExecutorService executorService) {
        this.executorService = executorService;
    }

    /**
     * Return if this registry is insecure
     * @return True if insecure
     */
    public boolean isInsecure() {
        return insecure;
    }

    /**
     * Return whether the transport has been explicitly decided and must not be re-resolved from
     * registries.conf. Used for mirror connections so a registry-level insecure entry cannot
     * downgrade an explicitly-secure mirror.
     * @return True if the transport is locked
     */
    boolean isTransportLocked() {
        return transportLocked;
    }

    /**
     * Return the containers policy used for trust verification.
     * @return the containers policy
     */
    public ContainersPolicy getContainersPolicy() {
        return Objects.requireNonNull(containersPolicy, "containersPolicy");
    }

    /**
     * Return this registry with the auth provider
     * @param authProvider The auth provider
     */
    private void setAuthProvider(AuthProvider authProvider) {
        this.authProvider = authProvider;
    }

    /**
     * Return this registry with the registry URL
     * @param registry The registry URL
     */
    private void setRegistry(String registry) {
        this.registry = registry;
    }

    /**
     * Return this registry with skip TLS verification
     * @param skipTlsVerify Skip TLS verification
     */
    private void setSkipTlsVerify(boolean skipTlsVerify) {
        this.skipTlsVerify = skipTlsVerify;
    }

    /**
     * Lock or unlock the transport decision for this registry
     * @param transportLocked Whether the transport is explicitly decided
     */
    private void setTransportLocked(boolean transportLocked) {
        this.transportLocked = transportLocked;
    }

    /**
     * Set the CA file path for TLS verification
     * @param caFilePath The path to a PEM-encoded CA certificate or bundle
     */
    private void setCaFilePath(Path caFilePath) {
        this.caFilePath = caFilePath;
    }

    /**
     * Set the CA certificate content for TLS verification
     * @param caContent The PEM-encoded CA certificate or bundle content
     */
    private void setCaContent(String caContent) {
        this.caContent = caContent;
    }

    /**
     * Set the meter registry for metrics
     * @param meterRegistry The meter registry
     */
    private void setMeterRegistry(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
    }

    private void setMaxRetries(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    private void setRetryDelayMs(long retryDelayMs) {
        this.retryDelayMs = retryDelayMs;
    }

    private void setMaxRetryDelayMs(long maxRetryDelayMs) {
        this.maxRetryDelayMs = maxRetryDelayMs;
    }

    private void setTagListMaxPages(int tagListMaxPages) {
        this.tagListMaxPages = tagListMaxPages;
    }

    private void setReferrerListMaxPages(int referrerListMaxPages) {
        this.referrerListMaxPages = referrerListMaxPages;
    }

    private void setRepositoryListMaxPages(int repositoryListMaxPages) {
        this.repositoryListMaxPages = repositoryListMaxPages;
    }

    private void setExtractionLimits(ExtractionLimits extractionLimits) {
        this.extractionLimits = extractionLimits;
    }

    private void setContainersPolicy(ContainersPolicy containersPolicy) {
        this.containersPolicy = containersPolicy;
    }

    private void setRegistriesConf(RegistriesConf registriesConf) {
        this.registriesConf = Objects.requireNonNull(registriesConf, "registriesConf");
    }

    /**
     * Build the provider
     * @return The provider
     */
    private Registry build() {
        if (containersPolicy == null) {
            containersPolicy = ContainersPolicy.newPolicy();
        }
        HttpClient.Builder clientBuilder = HttpClient.Builder.builder()
                .withSkipTlsVerify(skipTlsVerify)
                .withMaxRetries(maxRetries)
                .withRetryDelay(retryDelayMs)
                .withMaxRetryDelay(maxRetryDelayMs);
        if (caFilePath != null) {
            clientBuilder = clientBuilder.withCaFile(caFilePath);
        }
        if (caContent != null) {
            clientBuilder = clientBuilder.withCaContent(caContent);
        }
        if (meterRegistry != null) {
            clientBuilder = clientBuilder.withMeterRegistry(meterRegistry);
        }
        client = clientBuilder.build();
        if (registriesConf == null) {
            registriesConf = RegistriesConf.newConf();
        }
        if (executorService == null) {
            executorService = newTransferExecutor(maxConcurrentDownloads, "layer-transfer-worker");
        }
        return this;
    }

    /**
     * Get the HTTP scheme depending on the insecure flag
     * @return The scheme
     */
    public String getScheme() {
        return insecure ? "http" : "https";
    }

    /**
     * Return a new registry with the given registry URL but with same settings
     * @param newRegistry The new target registry URL to use in the new registry
     * @return The new registry
     */
    public Registry copy(String newRegistry) {
        return new Builder().from(this).withRegistry(newRegistry).build();
    }

    /**
     * Return a new registry with a new auth external token and same settings
     * @param authToken The new refreshed token
     * @return The new registry
     */
    public Registry withAuthToken(String authToken) {
        return new Builder().from(this).withAuthToken(authToken).build();
    }

    /**
     * Return a new registry as insecure but with same settings
     * @return The new registry
     */
    Registry asInsecure() {
        LOG.debug("Creating a new registry as insecure (HTTP)");
        return new Builder().from(this).withInsecure(true).build();
    }

    /**
     * Return a new registry as secure (HTTPS, TLS verified) but with same settings
     * @return The new registry
     */
    Registry asSecure() {
        LOG.debug("Creating a new registry as secure (HTTPS, TLS verified)");
        return new Builder()
                .from(this)
                .withInsecure(false)
                .withSkipTlsVerify(false)
                .build();
    }

    /**
     * Return a new registry scoped to a specific host with new transport (HTTP/HTTPS), with the same settings as this registry
     * except transport and credentials, which are taken from the mirror configuration:
     * @param mirrorHost The mirror host[:port] to contact
     * @param insecureMirror Whether the mirror connection is plaintext HTTP
     * @return The new registry scoped to the mirror
     */
    private Registry copyForNewTransport(String mirrorHost, boolean insecureMirror) {

        // Never send credentials over a plaintext connection to a mirror.
        AuthProvider mirrorAuthProvider = null;
        if (insecureMirror) {
            LOG.warn(
                    "Using no authentication due to downgrade to insecure mirror from '{}' to '{}'",
                    registry,
                    mirrorHost);
            mirrorAuthProvider = new NoAuthProvider();
        }

        // Same host as the parent registry: the credentials already belong to this host.
        if (mirrorHost.equalsIgnoreCase(registry)) {
            LOG.debug("Reusing same auth provider for mirror");
            mirrorAuthProvider = this.authProvider;
        }

        // Safe to reuse
        if (authProvider instanceof AuthStoreAuthenticationProvider) {
            LOG.debug("Using auth store authentication provider for mirror");
            mirrorAuthProvider = authProvider;
        }

        if (mirrorAuthProvider == null) {
            LOG.debug("Using no authentication provider for mirror");
            mirrorAuthProvider = new NoAuthProvider();
        }

        return new Builder()
                .from(this)
                .withRegistry(mirrorHost)
                .withInsecure(insecureMirror)
                .withSkipTlsVerify(insecureMirror && skipTlsVerify)
                .withTransportLocked(true)
                .withAuthProvider(mirrorAuthProvider)
                .build();
    }

    /**
     * Get the registry URL
     * @return The registry URL
     */
    public @Nullable String getRegistry() {
        return registry;
    }

    @Override
    public ExecutorService getExecutorService() {
        return executorService;
    }

    @Override
    public Tags getTags(ContainerRef containerRef) {
        return getTags(containerRef, 0, null);
    }

    @Override
    public Tags getTags(ContainerRef containerRef, int n, @Nullable String last) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).getTags(ref, n, last);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).getTags(ref, n, last);
        }
        if (n > 0) {
            return getTagsPage(ref, n, last);
        }
        // n <= 0 means no limit, so omit it (a registry must answer n=0 with an empty list) and follow the
        // pagination links from last, accumulating all tags, guarded against unbounded loops.
        Tags page = getTagsPage(ref, null, last);
        if (page.last() == null) {
            return page;
        }
        List<String> allTags = new ArrayList<>(page.tags());
        String nextLast = page.last();
        Integer nextN = page.n();
        for (int pageNum = 1; nextLast != null; pageNum++) {
            if (tagListMaxPages > 0 && pageNum >= tagListMaxPages) {
                throw new OrasException(
                        "Tag listing exceeded %d pages: possible self-referential Link header from a rogue registry"
                                .formatted(tagListMaxPages));
            }
            Tags nextPage = getTagsPage(ref, nextN, nextLast);
            allTags.addAll(nextPage.tags());
            nextLast = nextPage.last();
            nextN = nextPage.n();
        }
        return new Tags(page.name(), allTags);
    }

    private Tags getTagsPage(ContainerRef ref, @Nullable Integer n, @Nullable String last) {
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getTagsPath(this, n, last)));
        HttpClient.ResponseWrapper<String> response = client.get(
                uri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_JSON_MEDIA_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        return JsonUtils.fromJson(response.response(), Tags.class)
                .withLast(getLastParamFromLink(response))
                .withN(getNParamFromLink(response));
    }

    @Override
    public Repositories getRepositories() {
        if (registry != null
                && getRegistriesConf()
                        .isInsecure(this, ContainerRef.parse(registry).forRegistry(registry))
                && !this.isInsecure()) {
            return asInsecure().getRepositories();
        }
        if (registry != null
                && !getRegistriesConf()
                        .isInsecure(this, ContainerRef.parse(registry).forRegistry(registry))
                && this.isInsecure()) {
            return asSecure().getRepositories();
        }
        ContainerRef ref = ContainerRef.parse("default").forRegistry(this);
        HttpClient.ResponseWrapper<String> response = getRepositoriesResponse(ref, null, null);
        Repositories page = JsonUtils.fromJson(response.response(), Repositories.class);
        String last = getLastParamFromLink(response);
        if (last == null) {
            return page;
        }
        // Follow pagination links, accumulating all repositories, guarded against unbounded loops.
        List<String> allRepositories = new ArrayList<>(page.repositories());
        Integer n = getNParamFromLink(response);
        for (int pageNum = 1; last != null; pageNum++) {
            if (repositoryListMaxPages > 0 && pageNum >= repositoryListMaxPages) {
                throw new OrasException(
                        "Repository listing exceeded %d pages: possible self-referential Link header from a rogue registry"
                                .formatted(repositoryListMaxPages));
            }
            HttpClient.ResponseWrapper<String> nextResponse = getRepositoriesResponse(ref, n, last);
            allRepositories.addAll(JsonUtils.fromJson(nextResponse.response(), Repositories.class)
                    .repositories());
            last = getLastParamFromLink(nextResponse);
            n = getNParamFromLink(nextResponse);
        }
        return new Repositories(allRepositories);
    }

    private HttpClient.ResponseWrapper<String> getRepositoriesResponse(
            ContainerRef ref, @Nullable Integer n, @Nullable String last) {
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getRepositoriesPath(this, n, last)));
        HttpClient.ResponseWrapper<String> response = client.get(
                uri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_JSON_MEDIA_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        return response;
    }

    @Override
    public Referrers getReferrers(ContainerRef containerRef, @Nullable ArtifactType artifactType) {
        if (containerRef.getDigest() == null) {
            throw new OrasException("Digest is required to get referrers");
        }
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).getReferrers(ref, artifactType);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).getReferrers(ref, artifactType);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getReferrersPath(this, artifactType)));
        HttpClient.ResponseWrapper<String> response = client.get(
                uri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        if (response.statusCode() == 404) {
            return getReferrersFallback(ref, artifactType);
        }
        handleError(response);
        Referrers page = JsonUtils.fromJson(response.response(), Referrers.class);
        URI nextUri = nextReferrersUri(uri, response);
        if (nextUri == null) {
            return page;
        }
        // Follow pagination links, accumulating all referrers, guarded against unbounded loops.
        List<ManifestDescriptor> allManifests = new ArrayList<>(page.getManifests());
        for (int pageNum = 1; nextUri != null; pageNum++) {
            if (referrerListMaxPages > 0 && pageNum >= referrerListMaxPages) {
                throw new OrasException(
                        "Referrer listing exceeded %d pages: possible self-referential Link header from a rogue registry"
                                .formatted(referrerListMaxPages));
            }
            HttpClient.ResponseWrapper<String> nextResponse = client.get(
                    nextUri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE), Scopes.of(ref), authProvider);
            logResponse(nextResponse);
            handleError(nextResponse);
            Referrers nextPage = JsonUtils.fromJson(nextResponse.response(), Referrers.class);
            allManifests.addAll(nextPage.getManifests());
            nextUri = nextReferrersUri(nextUri, nextResponse);
        }
        return Referrers.from(allManifests);
    }

    /**
     * Fallback to the referrers tag schema when the Referrers API is unavailable (returns 404).
     * See <a href="https://github.com/opencontainers/distribution-spec/blob/main/spec.md#unavailable-referrers-api">Unavailable Referrers API</a>
     * @param ref The container reference (with digest) to find referrers of
     * @param artifactType The optional artifact type to filter on
     * @return The referrers, or an empty list if the fallback tag does not exist or is not a valid index
     */
    private Referrers getReferrersFallback(ContainerRef ref, @Nullable ArtifactType artifactType) {
        ContainerRef fallbackRef = ref.withReferrersFallbackTag();
        URI uri = URI.create("%s://%s".formatted(getScheme(), fallbackRef.getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response = client.get(
                uri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE), Scopes.of(fallbackRef), authProvider);
        logResponse(response);
        if (response.statusCode() >= 400) {
            // No referrers tag either: assume there are no referrers for this digest
            return Referrers.from(List.of());
        }
        String contentType = response.headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
        if (contentType == null || !isIndexMediaType(contentType)) {
            // Not a valid image index: assume there are no referrers for this digest
            return Referrers.from(List.of());
        }
        List<ManifestDescriptor> manifests = Index.fromJson(response.response()).getManifests();
        if (artifactType != null) {
            manifests = manifests.stream()
                    .filter(manifest -> artifactType.getMediaType().equals(manifest.getArtifactType()))
                    .toList();
        }
        return Referrers.from(manifests);
    }

    /**
     * Delete a manifest
     * @param containerRef The artifact
     */
    public void deleteManifest(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            asInsecure().deleteManifest(containerRef);
            return;
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            asSecure().deleteManifest(containerRef);
            return;
        }

        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getManifestsPath(this)));
        Subject subject = ref.getDigest() == null ? null : getSubjectBeforeDelete(ref, uri);

        HttpClient.ResponseWrapper<String> response = client.delete(uri, Map.of(), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);

        if (subject == null) {
            return;
        }
        try {
            removeReferrerFromFallbackTag(ref, subject);
        } catch (OrasException e) {
            LOG.warn(
                    "Deleted {} but could not remove it from the referrers tag of {}: {}",
                    ref.getDigest(),
                    subject.getDigest(),
                    e.getMessage());
        }
    }

    /**
     * Read the subject of a manifest that is about to be deleted, from the registry the delete goes to
     * @param ref The resolved reference, with its digest
     * @param uri The manifest URI
     * @return The subject, or null if there is none or the manifest cannot be read
     */
    private @Nullable Subject getSubjectBeforeDelete(ContainerRef ref, URI uri) {
        try {
            HttpClient.ResponseWrapper<String> response = client.get(
                    uri, Map.of(Const.ACCEPT_HEADER, Const.MANIFEST_ACCEPT_TYPE), Scopes.of(ref), authProvider);
            logResponse(response);
            handleError(response);
            verifyPinnedDigest(ref, response.response().getBytes(StandardCharsets.UTF_8));
            String contentType = response.headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
            return contentType != null && isIndexMediaType(contentType)
                    ? Index.fromJson(response.response()).getSubject()
                    : Manifest.fromJson(response.response()).getSubject();
        } catch (OrasException e) {
            LOG.warn("Could not read the subject of {} before deleting it: {}", ref.getDigest(), e.getMessage());
            return null;
        }
    }

    /**
     * Remove a deleted referrer from the referrers tag of its subject, if the registry has no Referrers API.
     * See <a href="https://github.com/opencontainers/distribution-spec/blob/main/spec.md#deleting-manifests">Deleting Manifests</a>
     * @param ref The resolved reference of the deleted referrer, with its digest
     * @param subject The subject of the deleted referrer
     */
    private void removeReferrerFromFallbackTag(ContainerRef ref, Subject subject) {
        ContainerRef subjectRef = ref.withDigest(subject.getDigest());
        ContainerRef fallbackRef = subjectRef.withReferrersFallbackTag();
        Map<String, String> headers = Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE);

        URI apiUri = URI.create("%s://%s".formatted(getScheme(), subjectRef.getReferrersPath(this, null)));
        HttpClient.ResponseWrapper<String> apiResponse =
                client.get(apiUri, headers, Scopes.of(subjectRef), authProvider);
        logResponse(apiResponse);
        if (apiResponse.statusCode() != 404) {
            handleError(apiResponse);
            return;
        }

        URI uri = URI.create("%s://%s".formatted(getScheme(), fallbackRef.getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response = client.get(uri, headers, Scopes.of(fallbackRef), authProvider);
        logResponse(response);
        if (response.statusCode() == 404) {
            return;
        }
        handleError(response);
        Index referrersIndex = parseReferrersIndex(subjectRef, fallbackRef, response);
        List<ManifestDescriptor> remaining = referrersIndex.getManifests().stream()
                .filter(existing -> !existing.getDigest().equals(ref.getDigest()))
                .toList();
        if (remaining.size() == referrersIndex.getManifests().size()) {
            return;
        }
        LOG.debug("Removing deleted referrer {} from tag {}", ref.getDigest(), fallbackRef.getTag());
        byte[] indexData = referrersIndex.withManifests(remaining).toJson().getBytes(StandardCharsets.UTF_8);
        HttpClient.ResponseWrapper<String> pushResponse = client.put(
                uri,
                indexData,
                Map.of(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE),
                Scopes.of(fallbackRef),
                authProvider);
        logResponse(pushResponse);
        handleError(pushResponse);
    }

    @Override
    public Manifest pushManifest(ContainerRef containerRef, Manifest manifest) {

        Map<String, String> annotations = manifest.getAnnotations();

        // Only add created annotation if not already present or from original JSON
        if (!annotations.containsKey(Const.ANNOTATION_CREATED)
                && containerRef.getDigest() == null
                && manifest.getJson() == null) {
            Map<String, String> manifestAnnotations = new HashMap<>(annotations);
            manifestAnnotations.put(Const.ANNOTATION_CREATED, Const.currentTimestamp());
            manifest = manifest.withAnnotations(manifestAnnotations);
        }
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushManifest(ref, manifest);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushManifest(ref, manifest);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getManifestsPath(this)));
        byte[] manifestData = manifest.getJson() != null
                ? manifest.getJson().getBytes()
                : manifest.toJson().getBytes();
        String mediaType =
                manifest.getMediaType() != null ? manifest.getMediaType() : Const.DEFAULT_MANIFEST_MEDIA_TYPE;
        LOG.debug("Manifest data to push: {}", new String(manifestData, StandardCharsets.UTF_8));
        HttpClient.ResponseWrapper<String> response = client.put(
                uri, manifestData, Map.of(Const.CONTENT_TYPE_HEADER, mediaType), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        if (!response.headers().containsKey(Const.OCI_SUBJECT_HEADER.toLowerCase())) {
            // Describe the pushed bytes: a manifest modified after parsing keeps and pushes its original JSON
            Manifest pushedManifest = manifest.getJson() != null ? Manifest.fromJson(manifest.getJson()) : manifest;
            if (pushedManifest.getSubject() != null) {
                Map<String, String> manifestAnnotations = pushedManifest.getAnnotations();
                ManifestDescriptor referrer = ManifestDescriptor.of(
                                mediaType, ref.getAlgorithm().digest(manifestData), manifestData.length)
                        .withArtifactType(pushedManifest.getArtifactType().getMediaType())
                        .withAnnotations(manifestAnnotations.isEmpty() ? null : manifestAnnotations);
                addReferrerToFallbackTag(ref, pushedManifest.getSubject(), referrer);
            }
        }
        return getManifest(ref);
    }

    @Override
    public Index pushIndex(ContainerRef containerRef, Index index) {

        Map<String, String> annotations = index.getAnnotations();

        // Only add created annotation if not already present or from original JSON
        if ((annotations == null || !annotations.containsKey(Const.ANNOTATION_CREATED))
                && containerRef.getDigest() == null
                && index.getJson() == null) {
            Map<String, String> indexAnnotations = new HashMap<>(annotations != null ? annotations : new HashMap<>());
            indexAnnotations.put(Const.ANNOTATION_CREATED, Const.currentTimestamp());
            index = index.withAnnotations(indexAnnotations);
        }

        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushIndex(ref, index);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushIndex(ref, index);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getManifestsPath(this)));
        String indexJson = index.toOriginalOrUpdatedJson();
        byte[] indexData = indexJson.getBytes(StandardCharsets.UTF_8);
        String mediaType = index.getMediaType() != null ? index.getMediaType() : Const.DEFAULT_INDEX_MEDIA_TYPE;
        LOG.debug("Index data to push: {}", indexJson);
        HttpClient.ResponseWrapper<String> response =
                client.put(uri, indexData, Map.of(Const.CONTENT_TYPE_HEADER, mediaType), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        if (index.getSubject() != null && !response.headers().containsKey(Const.OCI_SUBJECT_HEADER.toLowerCase())) {
            ManifestDescriptor referrer = ManifestDescriptor.of(
                            mediaType, ref.getAlgorithm().digest(indexData), indexData.length)
                    .withArtifactType(index.getArtifactTypeAsString())
                    .withAnnotations(index.getAnnotations());
            addReferrerToFallbackTag(ref, index.getSubject(), referrer);
        }
        return getIndex(ref);
    }

    /**
     * Add a referrer to the index tagged with the referrers tag schema of its subject. Used when the registry
     * did not return the {@code OCI-Subject} header on push, meaning it does not implement the Referrers API.
     * See <a href="https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pushing-manifests-with-subject">Pushing Manifests with Subject</a>
     * @param ref The resolved reference the referrer was pushed to
     * @param subject The subject of the referrer
     * @param referrer The descriptor of the pushed referrer
     */
    private void addReferrerToFallbackTag(ContainerRef ref, Subject subject, ManifestDescriptor referrer) {
        ContainerRef subjectRef = ref.withDigest(subject.getDigest());
        ContainerRef fallbackRef = subjectRef.withReferrersFallbackTag();
        LOG.debug(
                "Registry did not return the {} header, adding referrer {} to tag {}",
                Const.OCI_SUBJECT_HEADER,
                referrer.getDigest(),
                fallbackRef.getTag());
        URI uri = URI.create("%s://%s".formatted(getScheme(), fallbackRef.getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response = client.get(
                uri, Map.of(Const.ACCEPT_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE), Scopes.of(fallbackRef), authProvider);
        logResponse(response);
        Index referrersIndex = Index.fromManifests(List.of());
        if (response.statusCode() != 404) {
            handleError(response);
            referrersIndex = parseReferrersIndex(subjectRef, fallbackRef, response);
        }
        List<ManifestDescriptor> referrers = new ArrayList<>(referrersIndex.getManifests());
        if (referrers.stream().anyMatch(existing -> existing.getDigest().equals(referrer.getDigest()))) {
            LOG.debug("Referrer {} already listed in tag {}", referrer.getDigest(), fallbackRef.getTag());
            return;
        }
        referrers.add(referrer);
        byte[] indexData = referrersIndex.withManifests(referrers).toJson().getBytes(StandardCharsets.UTF_8);
        HttpClient.ResponseWrapper<String> pushResponse = client.put(
                uri,
                indexData,
                Map.of(Const.CONTENT_TYPE_HEADER, Const.DEFAULT_INDEX_MEDIA_TYPE),
                Scopes.of(fallbackRef),
                authProvider);
        logResponse(pushResponse);
        handleError(pushResponse);
    }

    /**
     * Parse the content of the referrers tag of a subject before updating it. The tag name is only derived from the
     * subject digest, so it can also hold an unrelated manifest or index, or even the subject itself. The content is
     * only accepted if it matches what the Referrers API would return: an OCI image index with schema version 2 that
     * is not the subject, has no subject of its own, and whose descriptors all have a media type and a digest, and an
     * {@code artifactType} unless they describe an OCI image index or a Docker manifest list.
     * @param subjectRef The reference to the subject, with its digest
     * @param fallbackRef The reference to the referrers tag of the subject
     * @param response The response of the referrers tag fetch
     * @return The referrers index
     */
    private Index parseReferrersIndex(
            ContainerRef subjectRef, ContainerRef fallbackRef, HttpClient.ResponseWrapper<String> response) {
        String tag = fallbackRef.getTag();
        String contentType = response.headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
        if (!Const.DEFAULT_INDEX_MEDIA_TYPE.equals(contentType)) {
            throw new OrasException("Referrers tag %s is not an OCI image index but %s".formatted(tag, contentType));
        }
        String json = response.response();
        String digest = subjectRef.getAlgorithm().digest(json.getBytes(StandardCharsets.UTF_8));
        if (digest.equals(subjectRef.getDigest())) {
            throw new OrasException("Referrers tag %s points to the subject %s itself".formatted(tag, digest));
        }
        Index index = Index.fromJson(json);
        if (index.getSchemaVersion() != 2 || !Const.DEFAULT_INDEX_MEDIA_TYPE.equals(index.getMediaType())) {
            throw new OrasException("Referrers tag %s is not an OCI image index: schemaVersion %d, mediaType %s"
                    .formatted(tag, index.getSchemaVersion(), index.getMediaType()));
        }
        if (index.getManifests() == null) {
            throw new OrasException("Referrers tag %s is not a referrers list: index has no manifests".formatted(tag));
        }
        if (index.getSubject() != null) {
            throw new OrasException("Referrers tag %s is not a referrers list: index has a subject".formatted(tag));
        }
        for (ManifestDescriptor descriptor : index.getManifests()) {
            if (descriptor.getMediaType() == null || descriptor.getDigest() == null) {
                throw new OrasException(
                        "Referrers tag %s is not a referrers list: a descriptor has no mediaType or digest"
                                .formatted(tag));
            }
            if (descriptor.getArtifactType() == null && !isIndexMediaType(descriptor.getMediaType())) {
                throw new OrasException("Referrers tag %s is not a referrers list: %s has no artifactType"
                        .formatted(tag, descriptor.getDigest()));
            }
        }
        return index;
    }

    /**
     * Delete a blob
     * @param containerRef The container
     */
    public void deleteBlob(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            asInsecure().deleteBlob(containerRef);
            return;
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            asSecure().deleteBlob(containerRef);
            return;
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsPath(this)));
        HttpClient.ResponseWrapper<String> response = client.delete(uri, Map.of(), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
    }

    @Override
    public void pullArtifact(ContainerRef containerRef, Path path, PullOptions options) {
        withMirrorFallback(containerRef, (reg, ref) -> {
            reg.pullArtifactDirect(ref, path, options);
            return null;
        });
    }

    private void pullArtifactDirect(ContainerRef containerRef, Path path, PullOptions options) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            asInsecure().pullArtifactDirect(containerRef, path, options);
            return;
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            asSecure().pullArtifactDirect(containerRef, path, options);
            return;
        }
        // Only collect layer that are files
        String contentType = getContentType(ref);
        List<Layer> layers = collectLayers(ref, contentType, false);
        if (layers.isEmpty()
                || layers.stream().noneMatch(layer -> layer.getAnnotations().containsKey(Const.ANNOTATION_TITLE))) {
            LOG.info("Skipped pulling layers without file name in '{}'", Const.ANNOTATION_TITLE);
            return;
        }
        if (layers.stream().noneMatch(layer -> layer.getAnnotations().containsKey(Const.ANNOTATION_TITLE))) {
            LOG.info("Skipped pulling artifact without file name in '{}'", Const.ANNOTATION_TITLE);
            return;
        }
        // Pull layers in parallel
        CompletableFuture.allOf(layers.stream()
                        .filter(layer -> layer.getAnnotations().containsKey(Const.ANNOTATION_TITLE))
                        .map(layer -> CompletableFuture.runAsync(
                                () -> pullLayer(ref, layer, path, options.isOverwrite()), getExecutorService()))
                        .toArray(CompletableFuture[]::new))
                .join();
    }

    @Override
    public Manifest pushArtifact(
            ContainerRef containerRef,
            ArtifactType artifactType,
            Annotations annotations,
            @Nullable Config config,
            PushOptions options,
            LocalPath... paths) {
        Manifest manifest = Manifest.empty().withArtifactType(artifactType);
        Map<String, String> manifestAnnotations = new HashMap<>(annotations.manifestAnnotations());
        if (!manifestAnnotations.containsKey(Const.ANNOTATION_CREATED) && containerRef.getDigest() == null) {
            manifestAnnotations.put(Const.ANNOTATION_CREATED, Const.currentTimestamp());
        }
        manifest = manifest.withAnnotations(manifestAnnotations);
        if (config != null) {
            config = config.withAnnotations(annotations);
            manifest = manifest.withConfig(config);
        }

        // Push the config like any other blob
        Config pushedConfig = pushConfig(containerRef, config != null ? config : Config.empty());
        String resolvedRegistry = pushedConfig.getRegistry();
        Objects.requireNonNull(resolvedRegistry, "Pushed config must have a registry resolved");

        // Build the resolved ref including rewrite
        ContainerRef resolvedRef = containerRef.forRegistry(this).forRegistry(resolvedRegistry);

        // Push layers
        List<Layer> layers = pushLayers(resolvedRef, annotations, false, options, paths);

        // Add layer and config
        manifest = manifest.withLayers(layers).withConfig(pushedConfig);

        // Push the manifest
        manifest = pushManifest(resolvedRef, manifest);
        LOG.debug(
                "Manifest pushed to: {}",
                resolvedRef.withDigest(manifest.getDescriptor().getDigest()));
        return manifest;
    }

    @Override
    protected Layer doPushBlob(ContainerRef ref, Path blob, PushOptions options) {
        if (options.isChunked()) {
            return pushBlobChunked(ref, blob, options.chunkSize());
        }
        return super.doPushBlob(ref, blob, options);
    }

    @Override
    public Layer pushBlob(ContainerRef containerRef, Path blob, Map<String, String> annotations) {
        String digest = containerRef.getAlgorithm().digest(blob);
        LOG.debug("Digest: {}", digest);
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushBlob(ref, blob, annotations);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushBlob(ref, blob, annotations);
        }
        // This might not works with registries performing HEAD request
        if (hasBlob(ref.withDigest(digest))) {
            LOG.info("Blob already exists: {}", digest);
            return Layer.fromFile(blob, ref.getAlgorithm()).withAnnotations(annotations);
        }
        URI uri = URI.create(
                "%s://%s".formatted(getScheme(), ref.withDigest(digest).getBlobsUploadDigestPath(this)));
        HttpClient.ResponseWrapper<String> response = client.upload(
                "POST",
                uri,
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                blob,
                Scopes.of(ref),
                authProvider);
        logResponse(response);

        // Accepted single POST push
        if (response.statusCode() == 201) {
            return Layer.fromFile(blob, ref.getAlgorithm()).withAnnotations(annotations);
        }

        // We need to push via PUT
        if (response.statusCode() == 202) {
            String location = response.headers().get(Const.LOCATION_HEADER.toLowerCase());
            URI uploadURI = createLocationWithDigest(
                    resolveUploadLocation(ref, uri, location).toString(), digest);
            LOG.debug("Location header: {}", uploadURI);

            response = client.upload(
                    "PUT",
                    uploadURI,
                    Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                    blob,
                    Scopes.of(ref),
                    authProvider);
            if (response.statusCode() == 201) {
                LOG.debug("Successful push: {}", response.response());
            } else {
                throw new OrasException("Failed to push layer: %s".formatted(response.response()));
            }
        }

        handleError(response);
        return Layer.fromFile(blob, containerRef.getAlgorithm()).withAnnotations(annotations);
    }

    @Override
    public Layer pushBlob(ContainerRef ref, long size, Supplier<InputStream> stream, Map<String, String> annotations) {
        String digest = ref.getDigest();
        if (digest == null) {
            throw new OrasException("Digest is required to push blob with stream");
        }
        ContainerRef containerRef = ref.forRegistry(this).checkBlocked(this);
        if (containerRef.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(containerRef.getRegistry(), true)
                    .pushBlob(containerRef, size, stream, annotations);
        }
        if (!containerRef.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(containerRef.getRegistry(), false)
                    .pushBlob(containerRef, size, stream, annotations);
        }
        if (hasBlob(containerRef)) {
            LOG.info("Blob already exists: {}", digest);
            return Layer.fromDigest(digest, size).withAnnotations(annotations);
        }
        // Empty post without digest
        URI uri = URI.create("%s://%s".formatted(getScheme(), containerRef.getBlobsUploadPath(this)));
        HttpClient.ResponseWrapper<String> response = client.post(
                uri,
                new byte[0],
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(containerRef),
                authProvider);
        logResponse(response);
        if (response.statusCode() != 202) {
            throw new OrasException("Failed to initiate blob upload: %s".formatted(response.response()));
        }
        String location = response.headers().get(Const.LOCATION_HEADER.toLowerCase());
        URI uploadURI = createLocationWithDigest(
                resolveUploadLocation(containerRef, uri, location).toString(), digest);
        LOG.debug("Location header: {}", uploadURI);

        response = client.upload(
                uploadURI,
                size,
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                stream,
                Scopes.of(containerRef),
                authProvider);
        logResponse(response);
        if (response.statusCode() == 201) {
            LOG.debug("Successful push: {}", response.response());
        } else {
            throw new OrasException("Failed to push layer: %s".formatted(response.response()));
        }
        handleError(response);
        return Layer.fromDigest(digest, size).withAnnotations(annotations);
    }

    @Override
    public Layer pushBlob(ContainerRef containerRef, byte[] data) {
        String digest = containerRef.getAlgorithm().digest(data);
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushBlob(ref, data);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushBlob(ref, data);
        }
        if (ref.getDigest() != null) {
            ensureDigest(ref, data);
        }
        if (hasBlob(ref.withDigest(digest))) {
            LOG.info("Blob already exists: {}", digest);
            return Layer.fromData(ref, data);
        }
        URI uri = URI.create(
                "%s://%s".formatted(getScheme(), ref.withDigest(digest).getBlobsUploadDigestPath(this)));
        HttpClient.ResponseWrapper<String> response = client.post(
                uri,
                data,
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(response);

        // Accepted single POST push
        if (response.statusCode() == 201) {
            return Layer.fromData(ref, data);
        }

        // We need to push via PUT
        if (response.statusCode() == 202) {
            String location = response.headers().get(Const.LOCATION_HEADER.toLowerCase());
            URI uploadURI = createLocationWithDigest(
                    resolveUploadLocation(ref, uri, location).toString(), digest);

            LOG.debug("Location header: {}", uploadURI);
            response = client.put(
                    uploadURI,
                    data,
                    Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                    Scopes.of(ref),
                    authProvider);
            if (response.statusCode() == 201) {
                LOG.debug("Successful push: {}", response.response());
            } else {
                throw new OrasException("Failed to push layer: %s".formatted(response.response()));
            }
        }

        handleError(response);
        return Layer.fromData(ref, data);
    }

    /**
     * Push a blob using chunked upload
     *
     * @param containerRef The container reference
     * @param blob The blob file to upload
     * @param chunkSize Maximum number of bytes per chunk. Must be &gt; 0.
     * @return The {@link Layer} descriptor for the uploaded blob.
     * @throws OrasException if the upload fails at any stage.
     */
    public Layer pushBlobChunked(ContainerRef containerRef, Path blob, long chunkSize) {
        if (chunkSize <= 0) {
            throw new OrasException("chunkSize must be greater than 0");
        }
        String digest = containerRef.getAlgorithm().digest(blob);
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushBlobChunked(ref, blob, chunkSize);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushBlobChunked(ref, blob, chunkSize);
        }
        if (hasBlob(ref.withDigest(digest))) {
            LOG.info("Blob already exists: {}", digest);
            return Layer.fromFile(blob, ref.getAlgorithm());
        }
        URI location = initiateChunkedUpload(ref);
        try (InputStream is = Files.newInputStream(blob)) {
            long totalSize = Files.size(blob);
            location = uploadChunks(ref, is, totalSize, chunkSize, location);
        } catch (IOException e) {
            throw new OrasException("Failed to read blob for chunked upload: %s".formatted(blob), e);
        }
        finalizeChunkedUpload(ref, location, digest);
        return Layer.fromFile(blob, ref.getAlgorithm());
    }

    /**
     * Push a blob using chunked upload
     *
     * @param containerRef The container reference
     * @param stream Input stream
     * @param totalSize Total size of the stream
     * @param chunkSize Maximum number of bytes per chunk. Must be &gt; 0.
     * @return The {@link Layer} descriptor for the uploaded blob.
     * @throws OrasException if the upload fails at any stage.
     */
    public Layer pushBlobChunked(ContainerRef containerRef, InputStream stream, long totalSize, long chunkSize) {
        String digest = containerRef.getDigest();
        if (digest == null) {
            throw new OrasException("Digest is required to push blob with chunked stream upload");
        }
        if (chunkSize <= 0) {
            throw new OrasException("chunkSize must be greater than 0");
        }
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).pushBlobChunked(ref, stream, totalSize, chunkSize);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).pushBlobChunked(ref, stream, totalSize, chunkSize);
        }
        if (hasBlob(ref)) {
            LOG.info("Blob already exists: {}", digest);
            return Layer.fromDigest(digest, totalSize);
        }
        URI location = initiateChunkedUpload(ref);
        location = uploadChunks(ref, stream, totalSize, chunkSize, location);
        finalizeChunkedUpload(ref, location, digest);
        return Layer.fromDigest(digest, totalSize);
    }

    private URI initiateChunkedUpload(ContainerRef ref) {
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsUploadPath(this)));
        HttpClient.ResponseWrapper<String> response = client.post(
                uri,
                new byte[0],
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(response);
        if (response.statusCode() != 202) {
            throw new OrasException(
                    "Failed to initiate chunked blob upload: status %d".formatted(response.statusCode()));
        }
        URI location = resolveUploadLocation(ref, uri, response.headers().get(Const.LOCATION_HEADER.toLowerCase()));
        LOG.debug("Chunked upload session location: {}", location);
        return location;
    }

    private URI uploadChunks(ContainerRef ref, InputStream stream, long totalSize, long chunkSize, URI location) {
        long offset = 0;
        byte[] buffer = new byte[(int) Math.min(chunkSize, Integer.MAX_VALUE)];
        try {
            while (offset < totalSize) {
                long remaining = totalSize - offset;
                int toRead = (int) Math.min(chunkSize, remaining);
                int read = stream.readNBytes(buffer, 0, toRead);
                if (read == 0) {
                    break;
                }
                long rangeEnd = offset + read - 1;
                String contentRange = "%d-%d".formatted(offset, rangeEnd);
                final byte[] chunk = Arrays.copyOf(buffer, read);
                HttpClient.ResponseWrapper<String> patchResponse = client.patch(
                        location,
                        read,
                        Map.of(
                                Const.CONTENT_TYPE_HEADER,
                                Const.APPLICATION_OCTET_STREAM_HEADER_VALUE,
                                Const.CONTENT_RANGE_HEADER,
                                contentRange),
                        () -> new ByteArrayInputStream(chunk),
                        Scopes.of(ref),
                        authProvider);
                logResponse(patchResponse);
                if (patchResponse.statusCode() != 202) {
                    throw new OrasException("Chunked upload PATCH failed for range %s: status %d"
                            .formatted(contentRange, patchResponse.statusCode()));
                }
                // The registry MAY return a new location after each PATCH
                String newLocation = patchResponse.headers().get(Const.LOCATION_HEADER.toLowerCase());
                if (newLocation != null && !newLocation.isBlank()) {
                    location = resolveUploadLocation(ref, location, newLocation);
                    LOG.debug("Chunked upload location updated: {}", location);
                }
                offset += read;
                LOG.debug("Uploaded chunk {}-{} ({} bytes)", offset - read, rangeEnd, read);
            }
        } catch (IOException e) {
            throw new OrasException("Failed during chunked blob upload", e);
        }
        return location;
    }

    private void finalizeChunkedUpload(ContainerRef ref, URI location, String digest) {
        URI putUri = createLocationWithDigest(location.toString(), digest);
        HttpClient.ResponseWrapper<String> putResponse = client.put(
                putUri,
                new byte[0],
                Map.of(Const.CONTENT_TYPE_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(putResponse);
        if (putResponse.statusCode() != 201) {
            throw new OrasException(
                    "Failed to finalize chunked blob upload: status %d".formatted(putResponse.statusCode()));
        }
        LOG.debug("Chunked upload finalized successfully for digest: {}", digest);
    }

    /**
     * Return if the registry contains already the blob
     * @param containerRef The container
     * @return True if the blob exists
     */
    private boolean hasBlob(ContainerRef containerRef) {
        HttpClient.ResponseWrapper<String> response = headBlob(containerRef);
        return response.statusCode() == 200;
    }

    private HttpClient.ResponseWrapper<String> headBlob(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).headBlob(ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).headBlob(ref);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsPath(this)));
        HttpClient.ResponseWrapper<String> response = client.head(
                uri,
                Map.of(Const.ACCEPT_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(response);
        return response;
    }

    /**
     * Get the blob for the given digest. Not be suitable for large blobs
     * @param containerRef The container
     * @return The blob as bytes
     */
    @Override
    public byte[] getBlob(ContainerRef containerRef) {
        return withMirrorFallback(containerRef, (reg, ref) -> reg.getBlobDirect(ref));
    }

    private byte[] getBlobDirect(ContainerRef containerRef) {
        try (InputStream is = fetchBlobDirect(containerRef)) {
            return is.readAllBytes();
        } catch (IOException e) {
            throw new OrasException("Failed to get blob", e);
        }
    }

    @Override
    public void fetchBlob(ContainerRef containerRef, Path path) {
        withMirrorFallback(containerRef, (reg, ref) -> {
            reg.fetchBlobDirect(ref, path);
            return null;
        });
    }

    private void fetchBlobDirect(ContainerRef containerRef, Path path) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            asInsecure().fetchBlobDirect(containerRef, path);
            return;
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            asSecure().fetchBlobDirect(containerRef, path);
            return;
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsPath(this)));
        HttpClient.ResponseWrapper<Path> response = client.download(
                uri,
                Map.of(Const.ACCEPT_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                path,
                Scopes.of(ref),
                authProvider);
        logResponse(response);
        handleError(response);
        verifyBlobDigest(ref, path, response.headers());
    }

    @Override
    public InputStream fetchBlob(ContainerRef containerRef) {
        return withMirrorFallback(containerRef, (reg, ref) -> reg.fetchBlobDirect(ref));
    }

    private InputStream fetchBlobDirect(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).fetchBlobDirect(ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).fetchBlobDirect(ref);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getBlobsPath(this)));
        HttpClient.ResponseWrapper<InputStream> response = client.download(
                uri,
                Map.of(Const.ACCEPT_HEADER, Const.APPLICATION_OCTET_STREAM_HEADER_VALUE),
                Scopes.of(ref),
                authProvider);
        logResponse(response);
        handleError(response);
        // Verify the content digest incrementally
        List<String> expected = expectedBlobDigests(ref, response.headers());
        if (expected.isEmpty()) {
            return response.response();
        }
        return new DigestVerifyingInputStream(response.response(), expected);
    }

    /**
     * Collect the digests a downloaded blob must match: the caller-pinned digest (when it is a supported
     * digest and not a plain tag) and the server-advertised {@code Docker-Content-Digest} header (when
     * present). Duplicates are collapsed so the content is hashed once per distinct algorithm.
     */
    private static List<String> expectedBlobDigests(ContainerRef ref, Map<String, String> headers) {
        List<String> expected = new ArrayList<>(2);
        String pinned = ref.getDigest();
        if (pinned != null && SupportedAlgorithm.isSupported(pinned)) {
            expected.add(pinned);
        }
        String header = headers.get(Const.DOCKER_CONTENT_DIGEST_HEADER.toLowerCase());
        if (header != null && !expected.contains(header)) {
            expected.add(header);
        }
        return expected;
    }

    @Override
    public Descriptor fetchBlobDescriptor(ContainerRef containerRef) {
        HttpClient.ResponseWrapper<String> response = headBlob(containerRef);
        handleError(response);
        String size = response.headers().get(Const.CONTENT_LENGTH_HEADER.toLowerCase());
        return Descriptor.of(
                validateDockerContentDigest(response), Long.parseLong(size), Const.DEFAULT_DESCRIPTOR_MEDIA_TYPE);
    }

    @Override
    public Manifest getManifest(ContainerRef containerRef) {
        Descriptor descriptor = getDescriptor(containerRef);
        String contentType = descriptor.getMediaType();
        if (!isManifestMediaType(contentType)) {
            throw new OrasException(
                    "Expected manifest but got index. Probably a multi-platform image instead of artifact");
        }
        if (contentType.equals(Const.LEGACY_MANIFEST_MEDIA_TYPE)) {
            throw new OrasException(
                    "Schema version 1 with manifest media type '%s' is not supported. Please use schema version 2 or higher"
                            .formatted(contentType));
        }
        String json = descriptor.getJson();
        String digest = descriptor.getDigest();
        if (digest == null) {
            LOG.debug("Digest missing from header, using from reference");
            digest = containerRef.getDigest();
            if (digest == null) {
                LOG.debug("Digest missing from reference, computing from content");
                digest = containerRef.getAlgorithm().digest(json.getBytes(StandardCharsets.UTF_8));
                LOG.debug("Computed index digest: {}", digest);
            }
        }
        ManifestDescriptor manifestDescriptor = ManifestDescriptor.of(descriptor, digest);
        Manifest manifest = Manifest.fromJson(json).withDescriptor(manifestDescriptor);

        verifyContainersPolicy(containerRef, digest);

        return manifest;
    }

    @Override
    public Index getIndex(ContainerRef containerRef) {
        Descriptor descriptor = getDescriptor(containerRef);
        String contentType = descriptor.getMediaType();
        if (!isIndexMediaType(contentType)) {
            throw new OrasException("Expected index but got %s".formatted(contentType));
        }
        String json = descriptor.getJson();
        String digest = descriptor.getDigest();
        if (digest == null) {
            LOG.debug("Digest missing from header, using from reference");
            digest = containerRef.getDigest();
            if (digest == null) {
                LOG.debug("Digest missing from reference, computing from content");
                digest = containerRef.getAlgorithm().digest(json.getBytes(StandardCharsets.UTF_8));
                LOG.debug("Computed index digest: {}", digest);
            }
        }
        ManifestDescriptor manifestDescriptor = ManifestDescriptor.of(descriptor, digest);
        verifyContainersPolicy(containerRef, digest);
        return Index.fromJson(json).withDescriptor(manifestDescriptor);
    }

    @Override
    public Descriptor getDescriptor(ContainerRef containerRef) {
        HttpClient.ResponseWrapper<String> response = getManifestResponse(containerRef);
        logResponse(response);
        handleError(response);
        String json = response.response();
        byte[] content = json.getBytes(StandardCharsets.UTF_8);
        // When the reference is pinned to a digest, verify the returned manifest/index bytes against it
        verifyPinnedDigest(containerRef, content);
        // The header digest identifies the manifest from now on (descriptor, policy), so it must match the body
        String digest = validateDockerContentDigest(response);
        if (digest != null) {
            ensureDigest(digest, SupportedAlgorithm.fromDigest(digest).digest(content));
        }
        String size = response.headers().get(Const.CONTENT_LENGTH_HEADER.toLowerCase());
        String contentType = response.headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
        return Descriptor.of(digest, Long.parseLong(size == null ? String.valueOf(content.length) : size), contentType)
                .withJson(json);
    }

    @Override
    public Descriptor probeDescriptor(ContainerRef ref) {
        ResolvedRegistry resolvedRegistry = getResolvedHeaders(ref);
        Map<String, String> headers = resolvedRegistry.headers();
        String registry = resolvedRegistry.registry();
        String digest = validateDockerContentDigest(headers);
        if (digest != null) {
            SupportedAlgorithm.fromDigest(digest);
        }
        String contentType = headers.get(Const.CONTENT_TYPE_HEADER.toLowerCase());
        return Descriptor.of(digest, 0L, contentType).withRegistry(registry);
    }

    /**
     * Return if the container ref manifests or index exists
     * @param containerRef The container
     * @return True if exists
     */
    boolean exists(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).exists(ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).exists(ref);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response =
                client.head(uri, Map.of(Const.ACCEPT_HEADER, Const.MANIFEST_ACCEPT_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        return response.statusCode() == 200;
    }

    /**
     * Return if the container ref manifests or index exists, trying configured mirrors before this registry.
     * Used to probe unqualified-search-registries candidates so that a registry fronted by a mirror
     * (e.g. a pull-through cache) is checked via the mirror rather than only the upstream host. Unlike
     * {@link #withMirrorFallback}, a mirror reporting "not found" (false, not an exception) is treated the
     * same as a mirror failure: the next mirror is tried, and the final fallback to this registry preserves
     * {@link #exists(ContainerRef)}'s exact behavior (return its result, or propagate its exception).
     * @param containerRef The container
     * @return True if found on a mirror or this registry
     */
    boolean existsWithMirrorFallback(ContainerRef containerRef) {
        for (MirrorCandidate candidate : resolveMirrorCandidates(containerRef)) {
            try {
                if (candidate.registry().exists(candidate.ref())) {
                    return true;
                }
            } catch (OrasException e) {
                LOG.warn(
                        "Mirror {} failed for {}: {}",
                        candidate.registry().getRegistry(),
                        containerRef,
                        e.getMessage());
            }
        }
        return exists(containerRef);
    }

    /**
     * A mirror registry paired with the container reference rewritten to point at it.
     * @param registry The registry pointed at the mirror's location
     * @param ref The container reference rewritten for the mirror
     */
    @OrasModel
    private record MirrorCandidate(Registry registry, ContainerRef ref) {}

    /**
     * Resolve the mirrors applicable to the given container reference, in configured order.
     * @param containerRef The original container reference used to look up mirrors
     * @return The candidate registry/ref pairs, one per applicable mirror
     */
    private List<MirrorCandidate> resolveMirrorCandidates(ContainerRef containerRef) {
        List<RegistriesConf.MirrorConfig> mirrors = registriesConf.getApplicableMirrors(containerRef);
        List<MirrorCandidate> candidates = new ArrayList<>();
        for (RegistriesConf.MirrorConfig mirror : mirrors) {
            String mirrorLocation = mirror.location();
            if (mirrorLocation == null || mirrorLocation.isBlank()) continue;
            ContainerRef mirrorRef = registriesConf.rewriteForMirror(containerRef, mirror);
            // Use only the host[:port] for copyForMirror() — the path prefix is already baked into
            // mirrorRef by rewriteForMirror, so including it here would double-apply the path.
            // Strip any scheme (e.g., "https://") before extracting the host.
            String locationNoScheme = mirrorLocation.contains("://")
                    ? mirrorLocation.substring(mirrorLocation.indexOf("://") + 3)
                    : mirrorLocation;
            String mirrorHost = locationNoScheme.contains("/")
                    ? locationNoScheme.substring(0, locationNoScheme.indexOf('/'))
                    : locationNoScheme;
            candidates.add(new MirrorCandidate(copyForNewTransport(mirrorHost, mirror.isInsecure()), mirrorRef));
        }
        return candidates;
    }

    /**
     * Execute an operation with mirror fallback. Mirrors are tried in order; if all fail the
     * operation is retried against the original registry.
     * @param containerRef The original container reference used to look up mirrors
     * @param operation A function (registry, ref) → result; called for each candidate
     * @return The result from the first successful invocation
     */
    private <T> T withMirrorFallback(ContainerRef containerRef, BiFunction<Registry, ContainerRef, T> operation) {
        for (MirrorCandidate candidate : resolveMirrorCandidates(containerRef)) {
            try {
                LOG.debug("Trying mirror {} for {}", candidate.registry().getRegistry(), containerRef);
                return operation.apply(candidate.registry(), candidate.ref());
            } catch (OrasException e) {
                LOG.warn(
                        "Mirror {} failed for {}: {}",
                        candidate.registry().getRegistry(),
                        containerRef,
                        e.getMessage());
            }
        }
        return operation.apply(this, containerRef);
    }

    /**
     * Get a manifest response, trying configured mirrors before the original registry.
     * @param containerRef The container
     * @return The response
     */
    private HttpClient.ResponseWrapper<String> getManifestResponse(ContainerRef containerRef) {
        return withMirrorFallback(containerRef, (reg, ref) -> reg.getManifestResponseDirect(ref));
    }

    private HttpClient.ResponseWrapper<String> getManifestResponseDirect(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this).checkBlocked(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).getManifestResponseDirect(ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).getManifestResponseDirect(ref);
        }
        URI uri = URI.create("%s://%s".formatted(getScheme(), ref.getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response =
                client.head(uri, Map.of(Const.ACCEPT_HEADER, Const.MANIFEST_ACCEPT_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        return client.get(uri, Map.of("Accept", Const.MANIFEST_ACCEPT_TYPE), Scopes.of(ref), authProvider);
    }

    /**
     * Verify in-memory content against the digest pinned in the reference. No-op when the reference is
     * not digest-pinned (e.g. pulled by tag), since there is then no trusted value to check against.
     * @param ref The reference the content was requested for
     * @param content The bytes returned by the registry
     */
    private void verifyPinnedDigest(ContainerRef ref, byte[] content) {
        String digest = ref.getDigest();
        if (digest == null || !SupportedAlgorithm.isSupported(digest)) {
            return;
        }
        ensureDigest(digest, SupportedAlgorithm.fromDigest(digest).digest(content));
    }

    /**
     * Verify a downloaded blob against every digest that applies (pinned or from header)
     * @param ref The reference the blob was requested for
     * @param content The path the registry response was written to
     * @param headers The response headers
     */
    private void verifyBlobDigest(ContainerRef ref, Path content, Map<String, String> headers) {
        String pinned = ref.getDigest();
        String verified = null;
        if (pinned != null && SupportedAlgorithm.isSupported(pinned)) {
            ensureDigest(pinned, SupportedAlgorithm.fromDigest(pinned).digest(content));
            verified = pinned;
        }
        String header = headers.get(Const.DOCKER_CONTENT_DIGEST_HEADER.toLowerCase());
        if (header != null && !header.equals(verified)) {
            ensureDigest(header, SupportedAlgorithm.fromDigest(header).digest(content));
        }
    }

    private @Nullable String validateDockerContentDigest(HttpClient.ResponseWrapper<?> response) {
        return validateDockerContentDigest(response.headers());
    }

    private @Nullable String validateDockerContentDigest(Map<String, String> headers) {
        String digest = headers.get(Const.DOCKER_CONTENT_DIGEST_HEADER.toLowerCase());
        // Not mandatory, but require validation if present
        if (digest == null) {
            LOG.debug("Docker-Content-Digest header not found in response. Skipping validation.");
            return null;
        }
        SupportedAlgorithm.fromDigest(digest);
        return digest;
    }

    private void ensureDigest(ContainerRef ref, byte[] data) {
        if (ref.getDigest() == null) {
            throw new OrasException("Missing digest");
        }
        SupportedAlgorithm algorithm = SupportedAlgorithm.fromDigest(ref.getDigest());
        String dataDigest = algorithm.digest(data);
        ensureDigest(ref.getDigest(), dataDigest);
    }

    private void ensureDigest(String expected, @Nullable String current) {
        if (current == null) {
            throw new OrasException("Received null digest");
        }
        if (!expected.equals(current)) {
            throw new OrasException("Digest mismatch: %s != %s".formatted(expected, current));
        }
    }

    /**
     * Handle an error response
     * @param responseWrapper The response
     */
    @SuppressWarnings("unchecked")
    private void handleError(HttpClient.ResponseWrapper<?> responseWrapper) {
        if (responseWrapper.statusCode() >= 400) {
            if (responseWrapper.response() instanceof String) {
                LOG.debug("Response: {}", responseWrapper.response());
                throw new OrasException((HttpClient.ResponseWrapper<String>) responseWrapper);
            }
            throw new OrasException(new HttpClient.ResponseWrapper<>(
                    "", responseWrapper.statusCode(), Map.of(), responseWrapper.service()));
        }
    }

    /**
     * Log the response
     * @param response The response
     */
    private void logResponse(HttpClient.ResponseWrapper<?> response) {
        LOG.debug("Status Code: {}", response.statusCode());
        LOG.debug("Headers: {}", response.headers());
        LOG.debug("Service: {}", response.service());
        String contentType = response.headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
        boolean isBinaryResponse = contentType != null && contentType.contains("octet-stream");
        // Only log non-binary responses
        if (response.response() instanceof String && !isBinaryResponse) {
            LOG.debug("Response: {}", response.response());
        } else {
            LOG.debug("Not logging binary response of content type: {}", contentType);
        }
    }

    private void verifyContainersPolicy(ContainerRef containerRef, String digest) {
        String effectiveRegistry = containerRef.getEffectiveRegistry(this);
        ContainerRef effectiveRef = containerRef.forRegistry(effectiveRegistry);
        String scope = effectiveRef.toString().replaceFirst("(:[^/@]+)?(@[^/]+)?$", "");
        // Resolve from the caller's reference so the lookup keeps the prefix rewrite (path and credential scoping)
        PolicyContext context = new PolicyContext(
                Transport.DOCKER,
                scope,
                digest,
                effectiveRef.toString(),
                () -> fetchSigstoreBundles(containerRef.forRegistry(this).withDigest(digest)));
        containersPolicy.verify(context);
    }

    private List<byte[]> fetchSigstoreBundles(ContainerRef digestRef) {
        List<byte[]> bundles = new ArrayList<>();
        try {
            Referrers referrers = getReferrers(digestRef, ArtifactType.from(Const.SIGSTORE_BUNDLE_MEDIA_TYPE));
            for (ManifestDescriptor referrer : referrers.getManifests()) {
                // Some registries ignore the artifactType filter
                if (!Const.SIGSTORE_BUNDLE_MEDIA_TYPE.equals(referrer.getArtifactType())) {
                    continue;
                }
                Descriptor descriptor = getDescriptor(digestRef.withDigest(referrer.getDigest()));
                Manifest signatureManifest = Manifest.fromJson(descriptor.getJson());
                for (Layer layer : signatureManifest.getLayers()) {
                    if (Const.SIGSTORE_BUNDLE_MEDIA_TYPE.equals(layer.getMediaType())) {
                        bundles.add(getBlob(digestRef.withDigest(layer.getDigest())));
                    }
                }
            }
        } catch (Exception e) {
            LOG.warn("Failed to fetch Sigstore signatures for {}: {}", digestRef, e.getMessage());
        }
        return bundles;
    }

    /**
     * Get blob as stream to avoid loading into memory
     * @param containerRef The container ref
     * @return The input stream
     */
    public InputStream getBlobStream(ContainerRef containerRef) {
        // Similar to fetchBlob()
        return fetchBlob(containerRef);
    }

    /**
     * Get the content type of the container
     * @param containerRef The container
     * @return The content type
     */
    String getContentType(ContainerRef containerRef) {
        return getResolvedHeaders(containerRef).headers().get(Const.CONTENT_TYPE_HEADER.toLowerCase());
    }

    private void pullLayer(ContainerRef ref, Layer layer, Path path, boolean overwrite) {
        Objects.requireNonNull(layer.getDigest());
        try (InputStream is = fetchBlob(ref.withDigest(layer.getDigest()))) {
            // Unpack or just copy blob
            if (Boolean.parseBoolean(layer.getAnnotations().getOrDefault(Const.ANNOTATION_ORAS_UNPACK, "false"))) {
                LOG.debug("Extracting blob to: {}", path);

                // Uncompress the tar.gz archive and verify digest if present
                LocalPath tempArchive = ArchiveUtils.uncompress(is, layer.getMediaType(), extractionLimits);
                try {
                    String expectedDigest = layer.getAnnotations().get(Const.ANNOTATION_ORAS_CONTENT_DIGEST);
                    if (expectedDigest != null) {
                        LOG.trace("Expected digest: {}", expectedDigest);
                        String actualDigest = ref.getAlgorithm().digest(tempArchive.getPath());
                        LOG.trace("Actual digest: {}", actualDigest);
                        if (!expectedDigest.equals(actualDigest)) {
                            throw new OrasException(
                                    "Digest mismatch: expected %s but got %s".formatted(expectedDigest, actualDigest));
                        }
                    }

                    try (InputStream tempInput = Files.newInputStream(tempArchive.getPath())) {
                        ArchiveUtils.untar(tempInput, path, extractionLimits);
                    }
                } finally {
                    try {
                        if (Files.isRegularFile(tempArchive.getPath())) {
                            Files.deleteIfExists(tempArchive.getPath());
                        }
                    } catch (IOException e) {
                        LOG.warn("Failed to delete temporary archive {}", tempArchive.getPath(), e);
                    }
                }

            } else {
                Path targetPath = path.resolve(layer.getAnnotations().get(Const.ANNOTATION_TITLE))
                        .normalize();
                if (!targetPath.startsWith(path.normalize())) {
                    throw new OrasException(
                            "Refusing to pull layer: path is not withing folder in title annotation '%s'"
                                    .formatted(layer.getAnnotations().get(Const.ANNOTATION_TITLE)));
                }
                if (Files.exists(targetPath) && !overwrite) {
                    LOG.info("File already exists: {}", targetPath);
                    return;
                }
                LOG.debug("Copying blob to: {}", targetPath);
                Files.copy(is, targetPath, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new OrasException("Failed to pull artifact", e);
        }
    }

    private URI resolveUploadLocation(ContainerRef ref, URI requestUri, String location) {
        if (location == null || location.isBlank()) {
            throw new OrasException("Missing blob upload Location header");
        }

        URI registryUri = URI.create("%s://%s".formatted(getScheme(), ref.getApiRegistry(this)));
        URI uploadUri;
        try {
            // URI.resolve drops the final path segment for query-only references.
            URI locationUri = new URI(location.startsWith("?") ? requestUri.getRawPath() + location : location);
            uploadUri = requestUri.resolve(locationUri);
        } catch (URISyntaxException e) {
            throw new OrasException("Invalid blob upload Location: %s".formatted(location), e);
        }

        String scheme = uploadUri.getScheme();
        if (!("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                || uploadUri.getHost() == null
                || uploadUri.getUserInfo() != null
                || uploadUri.getFragment() != null) {
            throw new OrasException("Invalid blob upload Location: %s".formatted(location));
        }
        if (!sameUploadHostAndPort(uploadUri, registryUri)
                || ("https".equalsIgnoreCase(registryUri.getScheme()) && "http".equalsIgnoreCase(scheme))) {
            throw new OrasException("Blob upload Location must use the registry host and port");
        }
        return uploadUri;
    }

    private static boolean sameUploadHostAndPort(URI uri1, URI uri2) {
        return uri1.getHost().equalsIgnoreCase(uri2.getHost()) && getPort(uri1) == getPort(uri2);
    }

    private static int getPort(URI uri) {
        return uri.getPort() != -1 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
    }

    /**
     * Append digest to location header returned from upload post
     * @param location The location header from upload post
     * @return URI with location + digest query parameter
     */
    URI createLocationWithDigest(String location, String digest) {
        URI uploadURI;
        try {
            uploadURI = new URI(location);

            // sometimes CI can add a query to this, so making sure we're using the right query param symbol
            if (uploadURI.getQuery() == null) {
                uploadURI = new URI(uploadURI + "?digest=%s".formatted(digest));
            } else {
                uploadURI = new URI(uploadURI + "&digest=%s".formatted(digest));
            }
        } catch (URISyntaxException e) {
            throw new OrasException("Failed parse location header: %s".formatted(location));
        }

        return uploadURI;
    }

    /**
     * Execute a head request on the manifest URL and return the headers
     * @param containerRef The container ref
     * @return The resolved registry and headers
     */
    ResolvedRegistry getResolvedHeaders(ContainerRef containerRef) {
        ContainerRef ref = containerRef.forRegistry(this);
        if (ref.isInsecure(this) && !this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), true).getResolvedHeaders(ref);
        }
        if (!ref.isInsecure(this) && this.isInsecure()) {
            return copyForNewTransport(ref.getRegistry(), false).getResolvedHeaders(ref);
        }
        URI uri = URI.create(
                "%s://%s".formatted(getScheme(), ref.forRegistry(this).getManifestsPath(this)));
        HttpClient.ResponseWrapper<String> response =
                client.head(uri, Map.of(Const.ACCEPT_HEADER, Const.MANIFEST_ACCEPT_TYPE), Scopes.of(ref), authProvider);
        logResponse(response);
        handleError(response);
        return new ResolvedRegistry(ref.getRegistry(), response.headers());
    }

    private static final Pattern NEXT_LINK = Pattern.compile(
            "<([^<>]+)>[^,<>]*?;\\s*rel\\s*=\\s*(?:\"next\"|next)(?=\\s*(?:;|,|$))", Pattern.CASE_INSENSITIVE);

    private static @Nullable URI nextReferrersUri(URI current, HttpClient.ResponseWrapper<String> response) {
        String link = response.headers().get(Const.LINK_HEADER.toLowerCase());
        if (link == null) {
            return null;
        }
        var matcher = NEXT_LINK.matcher(link);
        if (!matcher.find()) {
            return null;
        }
        String target = matcher.group(1);
        // URI.resolve drops the final path segment for query-only references.
        URI next = current.resolve(target.startsWith("?") ? current.getRawPath() + target : target);
        if (!HttpClient.isSameOrigin(current, next)) {
            throw new OrasException("Referrer pagination link points to a different origin");
        }
        return next;
    }

    private @Nullable String getLastParamFromLink(HttpClient.ResponseWrapper<String> response) {
        return getParamFromLink(response, Const.QUERY_PARAM_LAST).orElse(null);
    }

    private @Nullable Integer getNParamFromLink(HttpClient.ResponseWrapper<String> response) {
        Optional<String> n = getParamFromLink(response, Const.QUERY_PARAM_N);
        if (n.isPresent()) {
            try {
                return Integer.parseInt(n.get());
            } catch (NumberFormatException e) {
                throw new OrasException("Invalid '%s' parameter in Link header: %s"
                        .formatted(Const.QUERY_PARAM_N, response.headers().get(Const.LINK_HEADER.toLowerCase())));
            }
        }
        return null;
    }

    private Optional<String> getParamFromLink(HttpClient.ResponseWrapper<String> response, String param) {
        String linkHeader = response.headers().get(Const.LINK_HEADER.toLowerCase());
        if (linkHeader == null) {
            return Optional.empty();
        }

        int start = linkHeader.indexOf('<');
        int end = linkHeader.indexOf('>', start + 1);
        if (start == -1 || end == -1) {
            return Optional.empty();
        }

        String uri = linkHeader.substring(start + 1, end);
        int q = uri.indexOf('?');
        if (q == -1) {
            return Optional.empty();
        }

        String query = uri.substring(q + 1);
        for (String p : query.split("&")) {
            int eq = p.indexOf('=');
            if (eq > 0 && param.equals(p.substring(0, eq))) {
                // Decode the value (for example a repository "library%2Falpine") since it is encoded again when
                // building the URL of the next page
                try {
                    return Optional.of(URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8));
                } catch (IllegalArgumentException e) {
                    throw new OrasException("Invalid '%s' parameter in Link header: %s".formatted(param, linkHeader));
                }
            }
        }

        return Optional.empty();
    }

    /**
     * Holds a resolved registry to avoid resolution on every request (specially like blob)
     * @param registry The registry URL
     * @param headers The headers to use for the registry
     */
    private record ResolvedRegistry(String registry, Map<String, String> headers) {}

    /**
     * Builder for the registry
     */
    public static class Builder {

        private final Registry registry = new Registry();

        /**
         * Hidden constructor
         */
        private Builder() {
            // Hide constructor
        }

        /**
         * Return a new builder with default authentication using existing host auth
         * @return The builder
         */
        public Builder defaults() {
            registry.setAuthProvider(new AuthStoreAuthenticationProvider());
            return this;
        }

        /**
         * Return a new builder with default authentication using existing host auth and registry url
         * @param registry The registry URL (ex: localhost:5000)
         * @return The builder
         */
        public Builder defaults(String registry) {
            return defaults().withRegistry(registry);
        }

        /**
         * Return a new builder with the same configuration as the given registry
         * @param registry The registry to copy the configuration from
         * @return The builder
         */
        public Builder from(Registry registry) {
            this.registry.setAuthProvider(registry.authProvider);
            this.registry.setInsecure(registry.insecure);
            this.registry.setRegistry(registry.registry);
            this.registry.setSkipTlsVerify(registry.skipTlsVerify);
            this.registry.setTransportLocked(registry.transportLocked);
            this.registry.setExecutorService(registry.executorService);
            this.registry.setParallelism(registry.maxConcurrentDownloads);
            this.registry.setMaxRetries(registry.maxRetries);
            this.registry.setRetryDelayMs(registry.retryDelayMs);
            this.registry.setMaxRetryDelayMs(registry.maxRetryDelayMs);
            this.registry.setTagListMaxPages(registry.tagListMaxPages);
            this.registry.setReferrerListMaxPages(registry.referrerListMaxPages);
            this.registry.setRepositoryListMaxPages(registry.repositoryListMaxPages);
            this.registry.setExtractionLimits(registry.extractionLimits);
            this.registry.setContainersPolicy(registry.getContainersPolicy());
            this.registry.setRegistriesConf(registry.getRegistriesConf());
            if (registry.meterRegistry != null) {
                this.registry.setMeterRegistry(registry.meterRegistry);
            }
            if (registry.caFilePath != null) {
                this.registry.setCaFilePath(registry.caFilePath);
            }
            if (registry.caContent != null) {
                this.registry.setCaContent(registry.caContent);
            }
            return this;
        }

        /**
         * Set username and password authentication
         * @param username The username
         * @param password The password
         * @return The builder
         */
        public Builder defaults(String username, String password) {
            registry.setAuthProvider(new UsernamePasswordProvider(username, password));
            return this;
        }

        /**
         * Set username and password authentication
         * @param registry The registry URL (ex: localhost:5000)
         * @param username The username
         * @param password The password
         * @return The builder
         */
        public Builder defaults(String registry, String username, String password) {
            return defaults(username, password).withRegistry(registry);
        }

        /**
         * Set insecure communication and no authentification
         * @return The builder
         */
        public Builder insecure() {
            registry.setInsecure(true);
            registry.setSkipTlsVerify(true);
            registry.setAuthProvider(new NoAuthProvider());
            return this;
        }

        /**
         * Set insecure communication and no authentification
         * @param registry The registry (ex: localhost:5000)
         * @return The builder
         */
        public Builder insecure(String registry) {
            return insecure().withRegistry(registry);
        }

        /**
         * Return a new insecure builder with username and password authentication
         * @param registry The registry (ex: localhost:5000)
         * @param username The username
         * @param password The password
         * @return The builder
         */
        public Builder insecure(String registry, String username, String password) {
            return insecure().defaults(registry, username, password);
        }

        /**
         * Set the registry URL
         * @param registry The registry URL
         * @return The builder
         */
        public Builder withRegistry(String registry) {
            this.registry.setRegistry(registry);
            return this;
        }

        /**
         * Set the auth provider
         * @param authProvider The auth provider
         * @return The builder
         */
        public Builder withAuthProvider(AuthProvider authProvider) {
            registry.setAuthProvider(authProvider);
            return this;
        }

        /**
         * Use given auth token for the registry.
         * Useful when the auth token is obtained by other mean (like a token exchange).
         * Caller are responsible to handle token expiration if any
         * @param authToken The auth token
         * @return The builder
         */
        public Builder withAuthToken(String authToken) {
            registry.setAuthProvider(new BearerTokenProvider(authToken));
            return this;
        }

        /**
         * Set the maximum number of concurrent downloads when pulling an artifact with multiple layers. Default is 4.
         * @param parallelism The maximum number of parallel uploads/download
         * @return The builder
         */
        public Builder withParallelism(int parallelism) {
            registry.setParallelism(parallelism);
            return this;
        }

        /**
         * Set the executor service to use for parallel uploads/downloads. By default it uses a parallelism level given by withParallelism() and a fixed thread pool.
         * Only uses for layers upload/download, not for manifest or index upload/download.
         * @param executorService The executor service
         * @return The builder
         */
        public Builder withExecutorService(ExecutorService executorService) {
            registry.setExecutorService(executorService);
            return this;
        }

        /**
         * Set the insecure flag
         * @param insecure Insecure
         * @return The builder
         */
        public Builder withInsecure(boolean insecure) {
            registry.setInsecure(insecure);
            return this;
        }

        /**
         * Set the skip TLS verify flag
         * @param skipTlsVerify Skip TLS verify
         * @return The builder
         */
        public Builder withSkipTlsVerify(boolean skipTlsVerify) {
            registry.setSkipTlsVerify(skipTlsVerify);
            return this;
        }

        /**
         * Lock or unlock the transport decision for this registry.
         * @param transportLocked Whether the transport is explicitly decided
         * @return The builder
         */
        public Builder withTransportLocked(boolean transportLocked) {
            registry.setTransportLocked(transportLocked);
            return this;
        }

        /**
         * Set the registries.conf configuration to use for registry aliases, mirrors, and blocking.
         * Pass {@code RegistriesConf.newConf(List.of())} to disable host and user configuration.
         * @param registriesConf The registries.conf configuration
         * @return The builder
         */
        public Builder withRegistriesConf(RegistriesConf registriesConf) {
            registry.setRegistriesConf(registriesConf);
            return this;
        }

        /**
         * Set the CA file for TLS verification
         * @param caFilePath The path to a PEM-encoded CA certificate or bundle
         * @return The builder
         */
        public Builder withCaFile(Path caFilePath) {
            registry.setCaFilePath(caFilePath);
            return this;
        }

        /**
         * Set the CA file for TLS verification
         * @param caFilePath The path to a PEM-encoded CA certificate or bundle
         * @return The builder
         */
        public Builder withCaFile(String caFilePath) {
            return withCaFile(Path.of(caFilePath));
        }

        /**
         * Set the CA certificates from PEM-encoded content
         * @param caContent The PEM-encoded CA certificate or bundle content
         * @return The builder
         */
        public Builder withCaContent(String caContent) {
            registry.setCaContent(caContent);
            return this;
        }

        /**
         * Set the meter registry for metrics. Following Micrometer best practices for libraries,
         * a {@link SimpleMeterRegistry} is used by default when no registry is provided.
         * @param meterRegistry The meter registry
         * @return The builder
         */
        public Builder withMeterRegistry(MeterRegistry meterRegistry) {
            registry.setMeterRegistry(meterRegistry);
            return this;
        }

        /**
         * Set the maximum number of attempts for retryable requests (default: 3).
         * A value of 1 disables retries entirely.
         * Retryable conditions: HTTP 429, HTTP 5xx, network errors (IOException / timeout).
         * Token-refresh requests are never retried regardless of this setting.
         * @param maxRetries Maximum attempts (must be &gt;= 1)
         * @return The builder
         */
        public Builder withMaxRetries(int maxRetries) {
            registry.setMaxRetries(maxRetries);
            return this;
        }

        /**
         * Set the initial delay before the first retry in milliseconds (default: 500).
         * Subsequent delays are doubled up to the limit set by {@link #withMaxRetryDelay}.
         * @param retryDelayMs Initial delay in milliseconds (must be &gt;= 0)
         * @return The builder
         */
        public Builder withRetryDelay(long retryDelayMs) {
            registry.setRetryDelayMs(retryDelayMs);
            return this;
        }

        /**
         * Set the upper bound on retry delay in milliseconds (default: 30 000).
         * @param maxRetryDelayMs Maximum delay cap in milliseconds (must be &gt;= 0)
         * @return The builder
         */
        public Builder withMaxRetryDelay(long maxRetryDelayMs) {
            registry.setMaxRetryDelayMs(maxRetryDelayMs);
            return this;
        }

        /**
         * Set the maximum number of pages fetched during a full tag listing (0 = unlimited, not recommanded).
         *
         * @param tagListMaxPages maximum number of pages (0 means unlimited)
         * @return The builder
         */
        public Builder withTagListMaxPages(int tagListMaxPages) {
            registry.setTagListMaxPages(tagListMaxPages);
            return this;
        }

        /**
         * Set the maximum number of pages fetched during a full referrer listing (0 = unlimited).
         *
         * @param referrerListMaxPages maximum number of pages (0 means unlimited)
         * @return The builder
         */
        public Builder withReferrerListMaxPages(int referrerListMaxPages) {
            registry.setReferrerListMaxPages(referrerListMaxPages);
            return this;
        }

        /**
         * Set the maximum number of pages fetched during a full repository listing (0 = unlimited).
         *
         * @param repositoryListMaxPages maximum number of pages (0 means unlimited)
         * @return The builder
         */
        public Builder withRepositoryListMaxPages(int repositoryListMaxPages) {
            registry.setRepositoryListMaxPages(repositoryListMaxPages);
            return this;
        }

        /**
         * Set the limits applied to layers unpacked during pull. Decompression and extraction are each
         * checked against them, and pulling fails with an {@link OrasException} when one is exceeded.
         * Defaults to {@link ExtractionLimits#DEFAULT}.
         *
         * @param extractionLimits the extraction limits
         * @return The builder
         */
        public Builder withExtractionLimits(ExtractionLimits extractionLimits) {
            registry.setExtractionLimits(Objects.requireNonNull(extractionLimits, "extractionLimits"));
            return this;
        }

        /**
         * Set the containers trust policy to enforce during pull operations.
         * @param policy the containers policy to enforce.
         * @return the builder
         * @see ContainersPolicy#newPolicy()
         */
        public Builder withPolicy(ContainersPolicy policy) {
            registry.setContainersPolicy(Objects.requireNonNull(policy, "policy"));
            return this;
        }

        /**
         * Return a new builder
         * @return The builder
         */
        public static Builder builder() {
            return new Builder();
        }

        /**
         * Build the registry
         * @return The registry
         */
        public Registry build() {
            return registry.build();
        }
    }

    /**
     * A stream that verifies the content digest incrementally as it is read, without buffering to a
     * temporary file. It updates one {@link MessageDigest} per distinct algorithm as bytes pass through
     * and, at end-of-stream
     */
    private static final class DigestVerifyingInputStream extends FilterInputStream {

        private final List<String> expectedDigests;
        private final Map<String, MessageDigest> digestsByPrefix = new HashMap<>();
        private boolean verified;

        private DigestVerifyingInputStream(InputStream in, List<String> expectedDigests) {
            super(in);
            this.expectedDigests = expectedDigests;
            for (String expected : expectedDigests) {
                SupportedAlgorithm algorithm = SupportedAlgorithm.fromDigest(expected);
                digestsByPrefix.computeIfAbsent(algorithm.getPrefix(), p -> {
                    try {
                        return MessageDigest.getInstance(algorithm.getAlgorithmName());
                    } catch (NoSuchAlgorithmException e) {
                        throw new OrasException("Unsupported digest algorithm: " + algorithm.getAlgorithmName(), e);
                    }
                });
            }
        }

        @Override
        public int read(byte[] buffer, int off, int len) throws IOException {
            int read = super.read(buffer, off, len);
            if (read > 0) {
                for (MessageDigest digest : digestsByPrefix.values()) {
                    digest.update(buffer, off, read);
                }
            } else if (read < 0) {
                verify();
            }
            return read;
        }

        private void verify() {
            if (verified) {
                return;
            }
            verified = true;
            Map<String, String> actualByPrefix = new HashMap<>();
            digestsByPrefix.forEach((prefix, digest) ->
                    actualByPrefix.put(prefix, prefix + ":" + HexFormat.of().formatHex(digest.digest())));
            for (String expected : expectedDigests) {
                String prefix = SupportedAlgorithm.fromDigest(expected).getPrefix();
                String actual = actualByPrefix.get(prefix);
                if (!expected.equals(actual)) {
                    throw new OrasException("Digest mismatch: %s != %s".formatted(expected, actual));
                }
            }
        }
    }
}
