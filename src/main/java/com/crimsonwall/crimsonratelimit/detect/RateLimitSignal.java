/*
 * CrimsonRateLimit - adaptive 429-aware request pacing for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonratelimit.detect;

/**
 * Immutable result of classifying one HTTP response.
 *
 * <p>The outcome separates a rate-limit signal from a healthy success (which counts toward
 * backoff decay) and from a neutral response (errors, challenges, unrelated 4xx/5xx) that must
 * neither trigger nor relax throttling.
 *
 * @param rateLimited        whether the response is a rate-limit signal
 * @param statusCode         the HTTP status code
 * @param retryAfterMillis   parsed {@code Retry-After} in milliseconds from now, or -1 when the
 *                           header is absent or unusable
 * @param vendor             best-effort vendor identification ("" when unknown)
 * @param outcome            SIGNAL, SUCCESS or NEUTRAL
 */
public record RateLimitSignal(
        boolean rateLimited, int statusCode, long retryAfterMillis, String vendor, Outcome outcome) {

    /** Value used for {@link #retryAfterMillis()} when no usable {@code Retry-After} exists. */
    public static final long NO_RETRY_AFTER = -1L;

    /** Three-way classification outcome used by the adaptive controller. */
    public enum Outcome {
        /** The response is a rate-limit signal. */
        SIGNAL,
        /** A healthy response that counts toward the success streak. */
        SUCCESS,
        /** Neither a signal nor a success: must not change backoff. */
        NEUTRAL
    }

    /** Compact constructor normalising null fields. */
    public RateLimitSignal {
        vendor = vendor == null ? "" : vendor;
        if (outcome == null) {
            outcome =
                    rateLimited
                            ? Outcome.SIGNAL
                            : (statusCode >= 200 && statusCode < 400
                                    ? Outcome.SUCCESS
                                    : Outcome.NEUTRAL);
        }
    }

    /**
     * Backwards-compatible constructor deriving the outcome from the flags/status.
     *
     * @param rateLimited whether rate limited
     * @param statusCode the status code
     * @param retryAfterMillis retry-after millis or -1
     * @param vendor vendor name or ""
     */
    public RateLimitSignal(
            boolean rateLimited, int statusCode, long retryAfterMillis, String vendor) {
        this(
                rateLimited,
                statusCode,
                retryAfterMillis,
                vendor,
                rateLimited
                        ? Outcome.SIGNAL
                        : (statusCode >= 200 && statusCode < 400
                                ? Outcome.SUCCESS
                                : Outcome.NEUTRAL));
    }

    /** A neutral signal for a response that is not rate limited. */
    public static final RateLimitSignal CLEAN =
            new RateLimitSignal(false, 0, NO_RETRY_AFTER, "", Outcome.NEUTRAL);

    /**
     * Creates a rate-limited signal.
     *
     * @param statusCode the HTTP status code
     * @param retryAfterMillis parsed {@code Retry-After} in milliseconds, or -1
     * @param vendor the identified vendor, or ""
     * @return the signal
     */
    public static RateLimitSignal limited(int statusCode, long retryAfterMillis, String vendor) {
        return new RateLimitSignal(true, statusCode, retryAfterMillis, vendor, Outcome.SIGNAL);
    }

    /**
     * Creates a healthy success signal for the given status code.
     *
     * @param statusCode the HTTP status code
     * @return the signal
     */
    public static RateLimitSignal success(int statusCode) {
        return new RateLimitSignal(false, statusCode, NO_RETRY_AFTER, "", Outcome.SUCCESS);
    }

    /**
     * Creates a neutral (non-decaying) signal for the given status code.
     *
     * @param statusCode the HTTP status code
     * @return the signal
     */
    public static RateLimitSignal neutral(int statusCode) {
        return new RateLimitSignal(false, statusCode, NO_RETRY_AFTER, "", Outcome.NEUTRAL);
    }

    /**
     * Creates a clean (non-rate-limited) signal for the given status code. 2xx/3xx are treated as
     * successes, everything else as neutral.
     *
     * @param statusCode the HTTP status code
     * @return the signal
     */
    public static RateLimitSignal clean(int statusCode) {
        return statusCode >= 200 && statusCode < 400
                ? success(statusCode)
                : neutral(statusCode);
    }
}
