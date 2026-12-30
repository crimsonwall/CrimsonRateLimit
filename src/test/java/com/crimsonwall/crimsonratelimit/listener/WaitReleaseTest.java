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

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.probe.PreflightProbe;
import com.crimsonwall.crimsonratelimit.probe.ProbeResult;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/** Waiting threads must end their wait on scan stop and Safe mode. */
class WaitReleaseTest {

    private static final String HOST = "crimsonwall.com:443";

    private static final class TestExtension extends ExtensionCrimsonRateLimit {
        private final RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(30_000)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        RateLimitEngine.SYSTEM_TIME);
        private final CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        private volatile Control.Mode mode = Control.Mode.standard;
        private boolean inScope;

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

        @Override
        public Control.Mode getZapMode() {
            return mode;
        }

        @Override
        public boolean isInScope(HttpMessage msg) {
            return inScope;
        }
    }

    private static Thread waiter(RateLimitSenderListener listener) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET https://crimsonwall.com/ HTTP/1.1\r\n\r\n");
        Thread thread =
                new Thread(
                        () ->
                                listener.onHttpRequestSend(
                                        msg, HttpSender.ACTIVE_SCANNER_INITIATOR, null));
        thread.start();
        Thread.sleep(100);
        return thread;
    }

    private static TestExtension armed() {
        TestExtension extension = new TestExtension();
        extension.engine.onResponse(HOST, RateLimitSignal.limited(429, -1, ""));
        extension.engine.reserveSlot(HOST);
        return extension;
    }

    @Test
    void scanStopReleasesTheWaitingThread() throws Exception {
        RateLimitSenderListener listener = new RateLimitSenderListener(armed());
        Thread thread = waiter(listener);
        listener.releaseSpiderWaits();
        thread.join(500);
        assertEquals(true, thread.isAlive(), "a spider stop must not release scanner waits");
        listener.releaseScannerWaits();
        thread.join(3_000);
        assertFalse(thread.isAlive());
    }

    @Test
    void safeModeReleasesTheWaitingThread() throws Exception {
        TestExtension extension = armed();
        Thread thread = waiter(new RateLimitSenderListener(extension));
        extension.mode = Control.Mode.safe;
        thread.join(3_000);
        assertFalse(thread.isAlive());
    }

    @Test
    void probeFollowsTheZapMode() {
        TestExtension extension = new TestExtension();
        extension.param.setProbeEnabled(true);
        for (Control.Mode mode : new Control.Mode[] {Control.Mode.safe, Control.Mode.protect}) {
            extension.mode = mode;
            ProbeResult result =
                    PreflightProbe.run(
                            extension,
                            "https://crimsonwall.com/",
                            msg -> {
                                throw new AssertionError("No request must be sent");
                            });
            assertEquals(0, result.attempts());
        }
    }
}
