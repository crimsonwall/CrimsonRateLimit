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
package com.crimsonwall.crimsonratelimit.listener;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/** Tests for the sender listener bridge using a minimal extension test double. */
class RateLimitSenderListenerTest {

    private static final class FakeClock implements RateLimitEngine.TimeSource {
        private long now = 1_000_000;

        void advance(long millis) {
            now += millis;
        }

        @Override
        public long nowMillis() {
            return now;
        }
    }

    private static final class TestExtension extends ExtensionCrimsonRateLimit {
        private final RateLimitEngine engine;
        private final CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        private boolean enabled = true;
        private boolean inScope = true;

        TestExtension(RateLimitEngine engine) {
            this.engine = engine;
            param.setTagHistory(false);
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
            return enabled;
        }

        @Override
        public String hostKey(HttpMessage msg) {
            return "h.example:80";
        }

        @Override
        public boolean isInScope(HttpMessage msg) {
            return inScope;
        }
    }

    private static HttpMessage response(String statusLineAndHeaders) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET http://h.example/ HTTP/1.1\r\nHost: h.example\r\n\r\n");
        msg.setResponseHeader(statusLineAndHeaders);
        return msg;
    }

    @Test
    void detectsRateLimitsAndCountsOnlyPostSignalSuccesses() throws Exception {
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .triggerCodes(java.util.Set.of(429, 403))
                                .initialDelayMs(30)
                                .minDelayMs(5)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        RateLimitEngine.SYSTEM_TIME);
        TestExtension extension = new TestExtension(engine);
        RateLimitSenderListener listener = new RateLimitSenderListener(extension);

        HttpMessage rateLimited = response("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        listener.onHttpRequestSend(rateLimited, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(
                rateLimited, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertNotNull(engine.snapshot("h.example:80"));
        assertEquals(30, engine.snapshot("h.example:80").currentDelayMs());
        assertEquals(1, engine.snapshot("h.example:80").signals());

        Thread.sleep(40);
        // Challenge pages are neutral and must not decay the delay.
        HttpMessage challenge =
                response("HTTP/1.1 403 Forbidden\r\nCf-Mitigated: challenge\r\n\r\n");
        listener.onHttpRequestSend(challenge, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(challenge, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertEquals(30, engine.snapshot("h.example:80").currentDelayMs());
        assertEquals(0, engine.snapshot("h.example:80").successStreak());

        Thread.sleep(40);
        // A later healthy response counts toward the streak.
        HttpMessage ok = response("HTTP/1.1 200 OK\r\n\r\n");
        listener.onHttpRequestSend(ok, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(ok, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertEquals(1, engine.snapshot("h.example:80").successStreak());
    }

    @Test
    void manualTrafficDetectionCanBeDisabled() throws Exception {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .detectManualAndProxy(false)
                                .fallbackCooldownMs(0)
                                .build(),
                        clock);
        TestExtension extension = new TestExtension(engine);
        RateLimitSenderListener listener = new RateLimitSenderListener(extension);

        HttpMessage msg = response("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        listener.onHttpRequestSend(msg, HttpSender.PROXY_INITIATOR, null);
        listener.onHttpResponseReceive(msg, HttpSender.PROXY_INITIATOR, null);
        assertEquals(0, engine.hostCount());

        // Scanner traffic is still detected and paced.
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertEquals(1, engine.hostCount());
    }

    @Test
    void scopeOnlyPacingSkipsOutOfScopeRequests() throws Exception {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .onlyInScope(true)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        clock);
        TestExtension extension = new TestExtension(engine);
        extension.inScope = false;
        RateLimitSenderListener listener = new RateLimitSenderListener(extension);

        HttpMessage msg = response("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertEquals(1, engine.hostCount());

        // Detection happened, but pacing is skipped out of scope (first reserve would be 0;
        // second would wait 300ms if pacing were active).
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        long start = System.nanoTime();
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue(elapsedMs < 200, "out-of-scope request must not sleep");
    }

    @Test
    void excludedHostsAreIgnoredForDetectionAndPacing() throws Exception {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .excludedHosts(java.util.Set.of("h.example"))
                                .build(),
                        clock);
        TestExtension extension = new TestExtension(engine);
        RateLimitSenderListener listener = new RateLimitSenderListener(extension);

        HttpMessage msg = response("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        listener.onHttpResponseReceive(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
        assertEquals(0, engine.hostCount());
    }

    @Test
    void resetWakesASleepingRequestBeforeItsStaleWaitExpires() throws Exception {
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .triggerRules(List.of(TriggerRule.status(429)))
                                .initialDelayMs(10_000)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .idleEvictionMs(60_000)
                                .build(),
                        RateLimitEngine.SYSTEM_TIME);
        TestExtension extension = new TestExtension(engine);
        RateLimitSenderListener listener = new RateLimitSenderListener(extension);

        HttpMessage msg = response("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        engine.onResponse(
                "h.example:80",
                com.crimsonwall.crimsonratelimit.detect.RateLimitSignal.limited(429, 0, ""));

        // First reservation is immediate and schedules the next slot 10 s in the future.
        listener.onHttpRequestSend(msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);

        Thread waiter =
                new Thread(
                        () ->
                                listener.onHttpRequestSend(
                                        msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null));
        long start = System.nanoTime();
        waiter.start();
        Thread.sleep(80);
        engine.resetHost("h.example:80");
        waiter.join(2_000);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertFalse(waiter.isAlive(), "sleeping request must wake after reset");
        assertTrue(elapsedMs < 1_500, "reset must wake the waiter promptly, was " + elapsedMs);
    }
}
