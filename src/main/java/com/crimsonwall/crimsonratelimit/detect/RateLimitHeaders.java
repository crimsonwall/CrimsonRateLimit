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

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/**
 * Parses rate-limit budget headers from both the IETF HTTPAPI draft ({@code RateLimit},
 * {@code RateLimit-Policy}) and common vendor legacy forms ({@code RateLimit-*},
 * {@code X-RateLimit-*}).
 *
 * <p>The parser is deliberately defensive: malformed or missing fields yield {@code -1} and a
 * {@code null} result when no useful budget information is present.
 */
public final class RateLimitHeaders {

    private static final Pattern PARAM = Pattern.compile("(?i)(?:^|[;,\\s])(a|q|w)=(\\d+)");
    private static final long MAX_WAIT_MS = Integer.MAX_VALUE * 1000L;

    private RateLimitHeaders() {}

    /**
     * Parsed quota/budget information.
     *
     * @param limit total quota if advertised (-1 when unknown)
     * @param remaining available quota if advertised (-1 when unknown)
     * @param resetMillis time until quota window/reset in milliseconds (-1 when unknown)
     * @param windowMillis policy/effective window in milliseconds (-1 when unknown)
     */
    public record QuotaInfo(
            long limit, long remaining, long resetMillis, long windowMillis) {}

    /**
     * Parses quota headers from a response.
     *
     * @param header the response header, may be null
     * @param nowMillis current epoch milliseconds (for epoch-based reset headers)
     * @return parsed quota info, or null when no quota information is present
     */
    public static QuotaInfo parse(HttpResponseHeader header, long nowMillis) {
        if (header == null) {
            return null;
        }
        long limit = firstLong(header, "RateLimit-Limit", "X-RateLimit-Limit");
        long remaining = firstLong(header, "RateLimit-Remaining", "X-RateLimit-Remaining");
        long resetMillis = parseReset(header, nowMillis);
        long windowMillis = -1L;

        String draftLimit = getHeader(header, "RateLimit");
        if (draftLimit != null) {
            Long available = findParam(draftLimit, "a");
            if (available != null) {
                remaining = available;
            }
            Long window = findParam(draftLimit, "w");
            if (window != null && window >= 0) {
                windowMillis = window * 1000L;
                if (resetMillis < 0) {
                    resetMillis = windowMillis;
                }
            }
        }

        String policy = getHeader(header, "RateLimit-Policy");
        if (policy != null) {
            Long quota = findParam(policy, "q");
            if (quota != null) {
                limit = quota;
            }
            Long window = findParam(policy, "w");
            if (window != null && window >= 0) {
                windowMillis = window * 1000L;
            }
        }

        if (limit < 0 && remaining < 0 && resetMillis < 0 && windowMillis < 0) {
            return null;
        }
        return new QuotaInfo(limit, remaining, resetMillis, windowMillis);
    }

    private static Long findParam(String value, String name) {
        Matcher matcher = PARAM.matcher(value);
        while (matcher.find()) {
            if (matcher.group(1).equalsIgnoreCase(name)) {
                try {
                    return Long.parseLong(matcher.group(2));
                } catch (NumberFormatException e) {
                    return null;
                }
            }
        }
        return null;
    }

    private static long firstLong(HttpResponseHeader header, String... names) {
        for (String name : names) {
            String value = getHeader(header, name);
            if (value == null) {
                continue;
            }
            try {
                long parsed = Long.parseLong(value.trim());
                if (parsed >= 0) {
                    return parsed;
                }
            } catch (NumberFormatException e) {
                // Try next header.
            }
        }
        return -1L;
    }

    private static long parseReset(HttpResponseHeader header, long nowMillis) {
        String value = getHeader(header, "RateLimit-Reset");
        if (value == null) {
            value = getHeader(header, "X-RateLimit-Reset");
        }
        if (value == null || value.trim().isEmpty()) {
            return -1L;
        }
        try {
            long parsed = Long.parseLong(value.trim());
            if (parsed < 0) {
                return -1L;
            }
            long wait;
            if (parsed > 1_000_000_000L) {
                wait = Math.max(0L, parsed * 1000L - nowMillis);
            } else {
                wait = parsed * 1000L;
            }
            return Math.min(wait, MAX_WAIT_MS);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    private static String getHeader(HttpHeader header, String name) {
        try {
            return header.getHeader(name);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Returns a short diagnostic summary.
     *
     * @param info the quota info, may be null
     * @return summary text
     */
    public static String describe(QuotaInfo info) {
        if (info == null) {
            return "none";
        }
        return String.format(
                Locale.ROOT,
                "limit=%d remaining=%d reset=%dms window=%dms",
                info.limit(),
                info.remaining(),
                info.resetMillis(),
                info.windowMillis());
    }
}
