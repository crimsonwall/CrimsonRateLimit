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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Tests for RateLimit-* / X-RateLimit-* and IETF draft RateLimit header parsing. */
class RateLimitHeadersTest {

    private static final long NOW = 1_700_000_000_000L;

    private static HttpResponseHeader header(String raw) throws Exception {
        return new HttpResponseHeader(raw);
    }

    @Test
    void parsesLegacyRateLimitHeaders() throws Exception {
        RateLimitHeaders.QuotaInfo info =
                RateLimitHeaders.parse(
                        header(
                                "HTTP/1.1 200 OK\r\n"
                                        + "RateLimit-Limit: 100\r\n"
                                        + "RateLimit-Remaining: 10\r\n"
                                        + "RateLimit-Reset: 30\r\n\r\n"),
                        NOW);
        assertNotNull(info);
        assertEquals(100, info.limit());
        assertEquals(10, info.remaining());
        assertEquals(30_000L, info.resetMillis());
    }

    @Test
    void parsesLegacyXRateLimitEpochReset() throws Exception {
        RateLimitHeaders.QuotaInfo info =
                RateLimitHeaders.parse(
                        header(
                                "HTTP/1.1 200 OK\r\n"
                                        + "X-RateLimit-Limit: 500\r\n"
                                        + "X-RateLimit-Remaining: 5\r\n"
                                        + "X-RateLimit-Reset: 1700000030\r\n\r\n"),
                        NOW);
        assertNotNull(info);
        assertEquals(500, info.limit());
        assertEquals(5, info.remaining());
        assertEquals(30_000L, info.resetMillis());
    }

    @Test
    void parsesDraftStructuredRateLimitAndPolicy() throws Exception {
        RateLimitHeaders.QuotaInfo info =
                RateLimitHeaders.parse(
                        header(
                                "HTTP/1.1 200 OK\r\n"
                                        + "RateLimit-Policy: default;q=100;w=60\r\n"
                                        + "RateLimit: default;a=50;w=30\r\n\r\n"),
                        NOW);
        assertNotNull(info);
        assertEquals(100, info.limit());
        assertEquals(50, info.remaining());
        assertEquals(30_000L, info.resetMillis());
        assertEquals(60_000L, info.windowMillis());
    }

    @Test
    void returnsNullWhenNoHeadersOrMalformed() throws Exception {
        assertNull(RateLimitHeaders.parse(null, NOW));
        assertNull(
                RateLimitHeaders.parse(
                        header("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"), NOW));
        assertNull(
                RateLimitHeaders.parse(
                        header(
                                "HTTP/1.1 200 OK\r\n"
                                        + "RateLimit-Limit: banana\r\n"
                                        + "RateLimit-Reset: soon\r\n\r\n"),
                        NOW));
    }
}
