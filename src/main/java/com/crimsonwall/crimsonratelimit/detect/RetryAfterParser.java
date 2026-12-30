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

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;

/**
 * Parser for the {@code Retry-After} header (RFC 9110 §10.1.3).
 *
 * <p>The header legally carries either a number of seconds ("120") or an HTTP-date
 * ("Wed, 21 Oct 2015 07:28:00 GMT"; obsolete RFC 850 and asctime forms are also accepted).
 * Real-world responses also carry garbage — negative numbers, decimals, empty strings, or absurdly
 * large values — so the parser never throws and always returns a bounded answer: the wait in
 * milliseconds from {@code now}, or {@link RateLimitSignal#NO_RETRY_AFTER} when the value is
 * unusable.
 */
public final class RetryAfterParser {

    /** Returned when the header value cannot be used. */
    public static final long UNUSABLE = RateLimitSignal.NO_RETRY_AFTER;

    /** Upper bound on a parsed delta-seconds value, to survive hostile headers. */
    private static final long MAX_SECONDS = Integer.MAX_VALUE;

    private static final DateTimeFormatter HTTP_DATE =
            DateTimeFormatter.RFC_1123_DATE_TIME.withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter RFC_850 =
            DateTimeFormatter.ofPattern("EEEE, dd-MMM-yy HH:mm:ss zzz", Locale.ENGLISH);
    private static final DateTimeFormatter ASCTIME =
            DateTimeFormatter.ofPattern("EEE MMM d HH:mm:ss yyyy", Locale.ENGLISH)
                    .withZone(ZoneOffset.UTC);

    private RetryAfterParser() {
        // Static utility class.
    }

    /**
     * Parses a {@code Retry-After} value into a wait duration.
     *
     * @param value the raw header value, may be null
     * @param nowMillis the current time in epoch milliseconds, used for HTTP-date values
     * @return the wait in milliseconds (0 if the date is already past), or
     *         {@link #UNUSABLE} when the value is null, malformed, or negative
     */
    public static long parse(String value, long nowMillis) {
        if (value == null) {
            return UNUSABLE;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return UNUSABLE;
        }

        // Delta-seconds form. Accept only whole non-negative numbers.
        if (isAllDigits(trimmed)) {
            try {
                // Anything longer than 9 digits exceeds any sane ban and would overflow
                // Long.parseLong long before MAX_SECONDS; clamp it straight away.
                long seconds =
                        trimmed.length() > 9 ? MAX_SECONDS : Long.parseLong(trimmed);
                if (seconds < 0) {
                    return UNUSABLE;
                }
                return Math.min(seconds, MAX_SECONDS) * 1000L;
            } catch (NumberFormatException e) {
                return UNUSABLE;
            }
        }

        // HTTP-date forms: prefer preferred IMF-fixdate, then obsolete RFC 850 / asctime.
        ZonedDateTime date = parseHttpDate(trimmed);
        if (date == null) {
            return UNUSABLE;
        }
        long wait = date.toInstant().toEpochMilli() - nowMillis;
        return Math.max(0L, Math.min(wait, MAX_SECONDS * 1000L));
    }

    private static ZonedDateTime parseHttpDate(String value) {
        for (DateTimeFormatter formatter : new DateTimeFormatter[] {HTTP_DATE, RFC_850, ASCTIME}) {
            try {
                return ZonedDateTime.parse(value, formatter);
            } catch (DateTimeParseException e) {
                // Try next formatter.
            }
        }
        return null;
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /**
     * Convenience helper used by tests and diagnostics.
     *
     * @param value the raw header value
     * @return {@code true} when the value parses as a delta-seconds number
     */
    static boolean isDeltaSeconds(String value) {
        return value != null && !value.isEmpty() && isAllDigits(value.trim());
    }

    /**
     * Exposes the HTTP-date epoch for tests.
     *
     * @param value the raw header value
     * @return the epoch milliseconds, or -1 when unparseable
     */
    static long httpDateEpochMillis(String value) {
        try {
            ZonedDateTime date = parseHttpDate(value.trim());
            return date == null ? -1L : Instant.from(date).toEpochMilli();
        } catch (RuntimeException e) {
            return -1L;
        }
    }
}
