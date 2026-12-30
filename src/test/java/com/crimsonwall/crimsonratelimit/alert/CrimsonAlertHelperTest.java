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
package com.crimsonwall.crimsonratelimit.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.notify.CrimsonNotifier;
import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.util.Locale;
import java.util.ResourceBundle;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.I18N;

/** Tests for optional ZAP alert construction and notification message formatting. */
class CrimsonAlertHelperTest {

    @BeforeAll
    static void initMessages() {
        if (Constant.messages == null) {
            Constant.messages = new I18N(Locale.ENGLISH);
        }
        ResourceBundle bundle =
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonratelimit.resources.Messages", Locale.ENGLISH);
        Constant.messages.addMessageBundle("crimsonratelimit", bundle);
    }

    @Test
    void buildsInformationalAlertFromSignalAndSnapshot() throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET http://api.example:80/login HTTP/1.1\r\nHost: api.example\r\n\r\n");
        msg.setResponseHeader("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\r\n");

        ThrottlePolicy policy =
                new ThrottlePolicy.Builder().fallbackCooldownMs(0).jitterPercent(0).build();
        HostState state = new HostState();
        RateLimitSignal signal = RateLimitSignal.limited(429, 30_000, "Cloudflare");
        state.recordSignal(policy, signal, 1_000, Long.MAX_VALUE);
        HostState.HostSnapshot snapshot = state.snapshot("api.example:80", 1_000);

        Alert alert =
                CrimsonAlertHelper.buildAlert(msg, signal, snapshot, "api.example:80");
        assertEquals(CrimsonAlertHelper.PLUGIN_ID, alert.getPluginId());
        assertEquals(CrimsonAlertHelper.ALERT_REF, alert.getAlertRef());
        assertEquals(Alert.RISK_INFO, alert.getRisk());
        assertEquals(Alert.CONFIDENCE_MEDIUM, alert.getConfidence());
        assertEquals("http://api.example:80/login", alert.getUri());
        assertEquals("HTTP 429", alert.getEvidence());
        assertTrue(alert.getDescription().contains("api.example:80"));
        assertTrue(alert.getDescription().contains("Cloudflare"));
        assertTrue(alert.getOtherInfo().contains("30 s"));
        assertTrue(alert.getDescription().contains("30 s"));
        assertEquals("rate-limit", alert.getTags().get("crimsonratelimit"));
        assertEquals("Cloudflare", alert.getTags().get("vendor"));
    }

    @Test
    void notificationMessagesCoverCooldownThrottleOverrideAndIgnoreOthers() {
        EngineEvent cooldown =
                new EngineEvent(
                        1_000,
                        "api.example:443",
                        EngineEvent.Type.ARMED,
                        429,
                        30_000,
                        "Cloudflare",
                        600,
                        30_000,
                        "Host armed");
        String cooldownMsg = CrimsonNotifier.messageFor(cooldown);
        assertTrue(cooldownMsg.contains("api.example:443"));
        assertTrue(cooldownMsg.contains("429"));
        assertTrue(cooldownMsg.contains("30"));

        EngineEvent throttled =
                new EngineEvent(
                        1_000,
                        "api.example:443",
                        EngineEvent.Type.SIGNAL,
                        429,
                        -1,
                        "",
                        600,
                        0,
                        "Backoff increased");
        assertTrue(CrimsonNotifier.messageFor(throttled).contains("600"));

        EngineEvent override =
                EngineEvent.simple(
                        1_000, "api.example:443", EngineEvent.Type.OVERRIDE, "Manual override");
        assertTrue(CrimsonNotifier.messageFor(override).contains("Override"));

        EngineEvent disarm =
                EngineEvent.simple(1_000, "api.example:443", EngineEvent.Type.DISARM, "Disarmed");
        assertNull(CrimsonNotifier.messageFor(disarm));
    }
}
