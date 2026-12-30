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
package com.crimsonwall.crimsonratelimit.probe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** Tests for opt-in active preflight probing using an injectable HTTP sender. */
class PreflightProbeTest {

    private static final class TestExtension extends ExtensionCrimsonRateLimit {
        private final RateLimitEngine engine;
        private final CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        private int published;

        TestExtension(RateLimitEngine engine) {
            this.engine = engine;
            param.setTagHistory(false);
            param.setZapAlertsEnabled(false);
        }

        @Override
        public RateLimitEngine getEngine() {
            return engine;
        }

        @Override
        public CrimsonRateLimitParam getParam() {
            return param;
        }

        @Override
        public boolean isThrottlingEnabled() {
            return true;
        }

        @Override
        public void publishProbeResult(ProbeResult result) {
            published++;
        }
    }

    private static RateLimitEngine engine() {
        return new RateLimitEngine(
                new ThrottlePolicy.Builder()
                        .initialDelayMs(100)
                        .maxDelayMs(5_000)
                        .minDelayMs(25)
                        .fallbackCooldownMs(1_000)
                        .cooldownCapMs(60_000)
                        .jitterPercent(0)
                        .fallbackCooldownMs(1_000)
                        .build(),
                RateLimitEngine.SYSTEM_TIME);
    }

    @Test
    void probingIsRefusedUnlessExplicitlyEnabled() {
        TestExtension extension = new TestExtension(engine());
        AtomicInteger count = new AtomicInteger();
        ProbeResult result =
                PreflightProbe.run(
                        extension,
                        "http://127.0.0.1:8080/probe",
                        msg -> count.incrementAndGet());
        assertNotNull(result.error());
        assertTrue(result.error().toLowerCase().contains("disabled"));
        assertEquals(0, count.get());
        assertEquals(0, extension.published);
    }

    @Test
    void enabledProbeStopsAtFirst429AndAppliesLearnedPacing() {
        TestExtension extension = new TestExtension(engine());
        extension.param.setProbeEnabled(true);
        extension.param.setProbeAutoPace(true);
        extension.param.setProbeMethod("HEAD");
        extension.param.setProbeIntervalMs(0);
        extension.param.setProbeRequests(5);

        AtomicInteger count = new AtomicInteger();
        ProbeResult result =
                PreflightProbe.run(
                        extension,
                        "http://127.0.0.1:8080/probe?x=1",
                        msg -> {
                            int n = count.incrementAndGet();
                            if (n < 3) {
                                msg.setResponseHeader(
                                        "HTTP/1.1 200 OK\r\n"
                                                + "RateLimit-Limit: 100\r\n"
                                                + "RateLimit-Remaining: 50\r\n"
                                                + "RateLimit-Reset: 10\r\n\r\n");
                            } else {
                                msg.setResponseHeader(
                                        "HTTP/1.1 429 Too Many Requests\r\n"
                                                + "Retry-After: 2\r\n\r\n");
                            }
                        });
        assertNull(result.error());
        assertTrue(result.rateLimited());
        assertEquals(3, result.attempts());
        assertEquals(3, result.firstSignalAttempt());
        assertEquals(429, result.lastStatusCode());
        assertEquals(2_000L, result.retryAfterMs());
        assertEquals(100L, result.suggestedDelayMs());
        assertEquals(2_000L, result.cooldownMs());
        assertEquals(1, extension.published);

        HostState.HostSnapshot snapshot = extension.getEngine().snapshot("127.0.0.1:8080");
        assertNotNull(snapshot);
        assertEquals(100L, snapshot.currentDelayMs());
        assertTrue(
                snapshot.cooldownRemainingMs() > 1_500L
                        && snapshot.cooldownRemainingMs() <= 2_000L);
    }

    @Test
    void lowAdvertisedQuotaYieldsProactiveDelayWithout429() {
        TestExtension extension = new TestExtension(engine());
        extension.param.setProbeEnabled(true);
        extension.param.setProbeAutoPace(true);
        extension.param.setProbeRequests(1);
        extension.param.setProbeIntervalMs(0);

        ProbeResult result =
                PreflightProbe.run(
                        extension,
                        "https://api.example:443/",
                        msg ->
                                msg.setResponseHeader(
                                        "HTTP/1.1 200 OK\r\n"
                                                + "RateLimit-Limit: 100\r\n"
                                                + "RateLimit-Remaining: 2\r\n"
                                                + "RateLimit-Reset: 50\r\n\r\n"));
        assertFalse(result.rateLimited());
        assertEquals(1, result.attempts());
        assertEquals(100L, result.limit());
        assertEquals(2L, result.remaining());
        assertTrue(result.suggestedDelayMs() > 0);
        assertTrue(result.throttlingDetected());
        HostState.HostSnapshot snapshot = extension.getEngine().snapshot("api.example:443");
        assertNotNull(snapshot);
        assertTrue(snapshot.currentDelayMs() > 0);
    }
}
