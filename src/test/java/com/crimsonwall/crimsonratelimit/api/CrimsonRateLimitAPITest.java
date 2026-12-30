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
package com.crimsonwall.crimsonratelimit.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.api.ApiException;

/** Tests for the ZAP API views/actions using a lightweight extension test double. */
class CrimsonRateLimitAPITest {

    private static final class TestExtension extends ExtensionCrimsonRateLimit {
        private final RateLimitEngine engine;
        private final CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        private boolean enabled = true;
        private int applyCount;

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
        public void applyPolicy() {
            applyCount++;
        }
    }

    private static RateLimitEngine engine() {
        return new RateLimitEngine(
                new ThrottlePolicy.Builder().fallbackCooldownMs(0).build(),
                RateLimitEngine.SYSTEM_TIME);
    }

    @Test
    void exposesStatusConfigAndEvents() throws Exception {
        RateLimitEngine engine = engine();
        TestExtension extension = new TestExtension(engine);
        CrimsonRateLimitAPI api = new CrimsonRateLimitAPI(extension);
        engine.onResponse("h.example:443", RateLimitSignal.limited(429, 0, "Cloudflare"));

        JSONObject status =
                (JSONObject) api.handleApiView("status", new JSONObject()).toJSON();
        assertEquals("true", status.getString("enabled"));
        assertEquals("1", status.getString("hosts"));

        JSONObject config =
                (JSONObject) api.handleApiView("config", new JSONObject()).toJSON();
        assertEquals("429", config.getString("triggerCodes"));
        assertTrue(config.has("excludedHosts"));

        JSONObject events =
                (JSONObject) api.handleApiView("events", new JSONObject()).toJSON();
        assertTrue(events.toString().contains("ARMED"));
        assertTrue(events.toString().contains("h.example:443"));

        JSONObject hostParams = new JSONObject();
        hostParams.put("host", "h.example:443");
        JSONObject host =
                (JSONObject) api.handleApiView("host", hostParams).toJSON();
        assertEquals("THROTTLED", host.getString("status"));
    }

    @Test
    void configActionsUpdateParametersAndApplyPolicy() throws Exception {
        RateLimitEngine engine = engine();
        TestExtension extension = new TestExtension(engine);
        CrimsonRateLimitAPI api = new CrimsonRateLimitAPI(extension);

        JSONObject observe = new JSONObject();
        observe.put("name", "observeOnly");
        observe.put("value", "true");
        api.handleApiAction("setOption", observe);
        assertTrue(extension.param.isObserveOnly());

        JSONObject excluded = new JSONObject();
        excluded.put("name", "excludedHosts");
        excluded.put("value", "example.com, *.internal.test");
        api.handleApiAction("setOption", excluded);
        assertEquals("example.com, *.internal.test", extension.param.getExcludedHosts());

        JSONObject alerts = new JSONObject();
        alerts.put("name", "zapAlertsEnabled");
        alerts.put("value", "true");
        api.handleApiAction("setOption", alerts);
        assertTrue(extension.param.isZapAlertsEnabled());

        JSONObject notifications = new JSONObject();
        notifications.put("name", "notificationsEnabled");
        notifications.put("value", "false");
        api.handleApiAction("setOption", notifications);
        assertFalse(extension.param.isNotificationsEnabled());

        JSONObject predictive = new JSONObject();
        predictive.put("name", "predictiveHeadersEnabled");
        predictive.put("value", "true");
        api.handleApiAction("setOption", predictive);
        assertTrue(extension.param.isPredictiveHeadersEnabled());

        JSONObject probeEnabled = new JSONObject();
        probeEnabled.put("name", "probeEnabled");
        probeEnabled.put("value", "true");
        api.handleApiAction("setOption", probeEnabled);
        assertTrue(extension.param.isProbeEnabled());

        JSONObject probeMethod = new JSONObject();
        probeMethod.put("name", "probeMethod");
        probeMethod.put("value", "OPTIONS");
        api.handleApiAction("setOption", probeMethod);
        assertEquals("OPTIONS", extension.param.getProbeMethod());

        JSONObject probeUrl = new JSONObject();
        probeUrl.put("url", "not-a-url");
        // Probe service is not attached to the lightweight extension double.
        assertThrows(ApiException.class, () -> api.handleApiAction("probeUrl", probeUrl));

        JSONObject profile = new JSONObject();
        profile.put("profile", Profiles.LEAKY_BUCKET);
        api.handleApiAction("setProfile", profile);
        assertEquals(Profiles.LEAKY_BUCKET, extension.param.getProfile());
        assertEquals(200L, extension.param.getInitialDelayMs());

        JSONObject badProfile = new JSONObject();
        badProfile.put("profile", "No Such Preset");
        assertThrows(ApiException.class, () -> api.handleApiAction("setProfile", badProfile));

        JSONObject badOption = new JSONObject();
        badOption.put("name", "notAnOption");
        badOption.put("value", "x");
        assertThrows(ApiException.class, () -> api.handleApiAction("setOption", badOption));

        JSONObject badCodes = new JSONObject();
        badCodes.put("codes", "429,abc");
        assertThrows(ApiException.class, () -> api.handleApiAction("setTriggerCodes", badCodes));

        assertEquals(8, extension.applyCount);
        assertFalse(extension.param.isTagHistory());
    }

    @Test
    void hostActionsValidateExistenceAndPauseWork() throws Exception {
        RateLimitEngine engine = engine();
        TestExtension extension = new TestExtension(engine);
        CrimsonRateLimitAPI api = new CrimsonRateLimitAPI(extension);

        JSONObject missing = new JSONObject();
        missing.put("host", "missing.example:443");
        assertThrows(ApiException.class, () -> api.handleApiAction("resetHost", missing));

        engine.onResponse("h.example:443", RateLimitSignal.limited(429, 0, ""));
        JSONObject pause = new JSONObject();
        pause.put("host", "h.example:443");
        pause.put("paused", "true");
        api.handleApiAction("setHostPaused", pause);
        assertTrue(engine.snapshot("h.example:443").paused());

        JSONObject override = new JSONObject();
        override.put("host", "h.example:443");
        override.put("delayMs", "150");
        override.put("cooldownMs", "0");
        api.handleApiAction("setHostOverride", override);
        assertEquals(150, engine.snapshot("h.example:443").currentDelayMs());

        JSONObject badOverride = new JSONObject();
        badOverride.put("host", "h.example:443");
        badOverride.put("delayMs", "-1");
        badOverride.put("cooldownMs", "0");
        assertThrows(
                ApiException.class, () -> api.handleApiAction("setHostOverride", badOverride));

        JSONObject reset = new JSONObject();
        reset.put("host", "h.example:443");
        api.handleApiAction("resetHost", reset);
        assertEquals(0, engine.hostCount());
    }
}
