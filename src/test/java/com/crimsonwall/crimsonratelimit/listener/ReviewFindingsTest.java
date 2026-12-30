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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.detect.ResponseClassifier;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;

/** Regression tests for pacing and detection defects. */
class ReviewFindingsTest {

    private static final String HOST = "crimsonwall.com:443";

    private static final class TestExtension extends ExtensionCrimsonRateLimit {
        private final RateLimitEngine engine;
        private final CrimsonRateLimitParam param = new CrimsonRateLimitParam();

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
            return true;
        }

        @Override
        public String hostKey(HttpMessage msg) {
            return HOST;
        }
    }

    private static HttpMessage limited() throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET https://crimsonwall.com/ HTTP/1.1\r\n\r\n");
        msg.setResponseHeader("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        return msg;
    }

    private static HttpResponseHeader header(String text) throws Exception {
        return new HttpResponseHeader(text);
    }

    @Test
    void aRequestThatWaitedForASlotStillGrowsTheDelay() throws Exception {
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(100)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        RateLimitEngine.SYSTEM_TIME);
        RateLimitSenderListener listener = new RateLimitSenderListener(new TestExtension(engine));
        RateLimitSignal signal = RateLimitSignal.limited(429, -1, "");
        engine.onResponse(HOST, signal);
        engine.reserveSlotToken(HOST);
        engine.reserveSlotToken(HOST);

        HttpMessage msg = limited();
        Thread waiter =
                new Thread(
                        () -> {
                            listener.onHttpRequestSend(
                                    msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
                            listener.onHttpResponseReceive(
                                    msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null);
                        });
        waiter.start();
        Thread.sleep(30);
        // A second signal arrives while the request still waits.
        engine.onResponse(HOST, signal);
        long afterSecond = engine.snapshot(HOST).currentDelayMs();
        waiter.join(10_000);
        assertEquals(afterSecond * 2, engine.snapshot(HOST).currentDelayMs());
    }

    @Test
    void aResetHeaderAloneIsNotASignal() throws Exception {
        HttpResponseHeader notFound =
                header(
                        "HTTP/1.1 404 Not Found\r\nX-RateLimit-Remaining: 4990\r\n"
                                + "X-RateLimit-Reset: 3000\r\n\r\n");
        assertFalse(
                ResponseClassifier.classify(
                                notFound, Profiles.get(Profiles.BALANCED).triggerRules,
                                0, null, true, true)
                        .rateLimited());
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 429 x\r\nX-RateLimit-Reset: 30\r\n\r\n"),
                        Profiles.get(Profiles.BALANCED).triggerRules, 0, null, true, false);
        assertEquals(30_000, signal.retryAfterMillis());
    }

    @Test
    void penaltyBoxNeedsABlockMarkerFor403() throws Exception {
        HttpResponseHeader denied =
                header("HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCf-Ray: CW-1\r\n\r\n");
        var rules = Profiles.get(Profiles.PENALTY_BOX).triggerRules;
        assertFalse(
                ResponseClassifier.classify(denied, rules, 0, "Access denied", true, false)
                        .rateLimited());
        assertTrue(
                ResponseClassifier.classify(denied, rules, 0, "error code: 1015", true, false)
                        .rateLimited());
    }

    @Test
    void notFoundResponsesLetTheDelayDecay() {
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .successThreshold(1)
                                .build(),
                        () -> 1_000_000L);
        engine.onResponse(HOST, RateLimitSignal.limited(429, -1, ""));
        long armed = engine.snapshot(HOST).currentDelayMs();
        engine.onResponse(HOST, RateLimitSignal.neutral(404));
        assertTrue(engine.snapshot(HOST).currentDelayMs() < armed);
    }

    @Test
    void aSignalDropsTheOldQueueOfSlots() {
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(1_000)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        () -> 1_000_000L);
        RateLimitSignal signal = RateLimitSignal.limited(429, -1, "");
        engine.onResponse(HOST, signal);
        for (int i = 0; i < 10; i++) {
            engine.reserveSlot(HOST);
        }
        engine.onResponse(HOST, signal);
        assertEquals(2_000, engine.reserveSlot(HOST));
    }
}
