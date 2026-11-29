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

import org.jspecify.annotations.NullMarked;

/**
 * Limits applied when uncompressing or extracting untrusted archives, to stop decompression
 * bombs from exhausting disk space or inodes.
 * <p>Each decompression or extraction step is checked on its own against these limits. A value
 * of {@code 0} disables the corresponding limit.</p>
 */
@NullMarked
public final class ExtractionLimits {

    /**
     * Default maximum number of bytes written by a single uncompress or extract step (10 GiB)
     */
    public static final long DEFAULT_MAX_BYTES = 10L * 1024 * 1024 * 1024;

    /**
     * Default maximum number of entries extracted from a single archive
     */
    public static final long DEFAULT_MAX_ENTRIES = 1_000_000L;

    /**
     * Default limits
     */
    public static final ExtractionLimits DEFAULT = new ExtractionLimits(DEFAULT_MAX_BYTES, DEFAULT_MAX_ENTRIES);

    /**
     * No limits. Only use with trusted archives.
     */
    public static final ExtractionLimits UNLIMITED = new ExtractionLimits(0, 0);

    private final long maxBytes;
    private final long maxEntries;

    private ExtractionLimits(long maxBytes, long maxEntries) {
        if (maxBytes < 0) {
            throw new IllegalArgumentException("maxBytes must be >= 0");
        }
        if (maxEntries < 0) {
            throw new IllegalArgumentException("maxEntries must be >= 0");
        }
        this.maxBytes = maxBytes;
        this.maxEntries = maxEntries;
    }

    /**
     * Create extraction limits
     * @param maxBytes Maximum number of bytes written by a single uncompress or extract step (0 means unlimited)
     * @param maxEntries Maximum number of entries extracted from a single archive (0 means unlimited)
     * @return The extraction limits
     */
    public static ExtractionLimits of(long maxBytes, long maxEntries) {
        return new ExtractionLimits(maxBytes, maxEntries);
    }

    /**
     * Return a copy with a different maximum number of bytes
     * @param maxBytes Maximum number of bytes (0 means unlimited)
     * @return The new extraction limits
     */
    public ExtractionLimits withMaxBytes(long maxBytes) {
        return new ExtractionLimits(maxBytes, maxEntries);
    }

    /**
     * Return a copy with a different maximum number of entries
     * @param maxEntries Maximum number of entries (0 means unlimited)
     * @return The new extraction limits
     */
    public ExtractionLimits withMaxEntries(long maxEntries) {
        return new ExtractionLimits(maxBytes, maxEntries);
    }

    /**
     * Get the maximum number of bytes
     * @return The maximum number of bytes (0 means unlimited)
     */
    public long getMaxBytes() {
        return maxBytes;
    }

    /**
     * Get the maximum number of entries
     * @return The maximum number of entries (0 means unlimited)
     */
    public long getMaxEntries() {
        return maxEntries;
    }

    Budget newBudget() {
        return new Budget(this);
    }

    @Override
    public String toString() {
        return "ExtractionLimits{maxBytes=" + maxBytes + ", maxEntries=" + maxEntries + "}";
    }

    static final class Budget {

        private final ExtractionLimits limits;
        private long bytes;
        private long entries;

        private Budget(ExtractionLimits limits) {
            this.limits = limits;
        }

        void addBytes(long count) throws ExtractionLimitException {
            if (count < 0 || bytes > Long.MAX_VALUE - count) {
                throw new ExtractionLimitException("Archive size exceeds supported limits");
            }
            bytes += count;
            if (limits.maxBytes > 0 && bytes > limits.maxBytes) {
                throw new ExtractionLimitException(
                        "Archive exceeds the maximum uncompressed size of %d bytes".formatted(limits.maxBytes));
            }
        }

        void addEntry() throws ExtractionLimitException {
            entries++;
            if (limits.maxEntries > 0 && entries > limits.maxEntries) {
                throw new ExtractionLimitException(
                        "Archive exceeds the maximum number of %d entries".formatted(limits.maxEntries));
            }
        }
    }

    static final class ExtractionLimitException extends java.io.IOException {
        private static final long serialVersionUID = 1L;

        ExtractionLimitException(String message) {
            super(message);
        }
    }
}
