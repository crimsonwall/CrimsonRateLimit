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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import org.junit.jupiter.api.Test;

/** Tests for the Retry-After parser (delta-seconds and HTTP-date forms, plus garbage). */
class RetryAfterParserTest {

    private static final long NOW =
            ZonedDateTime.of(2026, 9, 17, 12, 0, 0, 0, ZoneOffset.UTC).toEpochSecond() * 1000;

    @Test
    void nullAndEmptyValuesAreUnusable() {
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse(null, NOW));
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("", NOW));
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("   ", NOW));
    }

    @Test
    void deltaSecondsParseToMillis() {
        assertEquals(0L, RetryAfterParser.parse("0", NOW));
        assertEquals(1_000L, RetryAfterParser.parse("1", NOW));
        assertEquals(120_000L, RetryAfterParser.parse("120", NOW));
        assertEquals(120_000L, RetryAfterParser.parse(" 120 ", NOW));
    }

    @Test
    void negativeAndMalformedValuesAreUnusable() {
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("-5", NOW));
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("1.5", NOW));
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("soon", NOW));
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("1e3", NOW));
    }

    @Test
    void hugeDeltaSecondsAreBounded() {
        long parsed = RetryAfterParser.parse("99999999999999999999", NOW);
        assertTrue(parsed > 0);
        assertTrue(parsed <= Integer.MAX_VALUE * 1000L);
    }

    @Test
    void httpDateInFutureYieldsRemainingWait() {
        String date =
                ZonedDateTime.of(2026, 9, 17, 12, 2, 30, 0, ZoneOffset.UTC)
                        .format(DateTimeFormatter.RFC_1123_DATE_TIME);
        assertEquals(150_000L, RetryAfterParser.parse(date, NOW));
    }

    @Test
    void httpDateInPastYieldsZero() {
        String date =
                ZonedDateTime.of(2026, 9, 17, 11, 0, 0, 0, ZoneOffset.UTC)
                        .format(DateTimeFormatter.RFC_1123_DATE_TIME);
        assertEquals(0L, RetryAfterParser.parse(date, NOW));
    }

    @Test
    void malformedDateIsUnusable() {
        assertEquals(RetryAfterParser.UNUSABLE, RetryAfterParser.parse("Wed, 99 Foo 2026", NOW));
    }

    @Test
    void obsoleteHttpDateFormatsAreAccepted() {
        // RFC 850 date: 150 seconds after NOW (2026-09-17 12:00:00 UTC).
        assertEquals(150_000L, RetryAfterParser.parse("Thursday, 17-Sep-26 12:02:30 GMT", NOW));
        // asctime date.
        assertEquals(150_000L, RetryAfterParser.parse("Thu Sep 17 12:02:30 2026", NOW));
    }

    @Test
    void helperPredicates() {
        assertTrue(RetryAfterParser.isDeltaSeconds("120"));
        assertFalse(RetryAfterParser.isDeltaSeconds("Wed, 21 Oct 2015 07:28:00 GMT"));
        assertTrue(RetryAfterParser.httpDateEpochMillis("Wed, 21 Oct 2015 07:28:00 GMT") > 0);
        assertEquals(-1L, RetryAfterParser.httpDateEpochMillis("nonsense"));
    }
}
