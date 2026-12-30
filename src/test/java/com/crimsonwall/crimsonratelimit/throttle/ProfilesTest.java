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
package com.crimsonwall.crimsonratelimit.throttle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpSender;

/** Tests for the vendor presets and the trigger-code CSV parsing. */
class ProfilesTest {

    @Test
    void balancedDefaultsMatchBuilderDefaults() {
        ThrottlePolicy balanced = Profiles.get(Profiles.BALANCED);
        ThrottlePolicy defaults = new ThrottlePolicy.Builder().build();

        assertEquals(defaults.initialDelayMs, balanced.initialDelayMs);
        assertEquals(defaults.multiplier, balanced.multiplier);
        assertEquals(defaults.maxDelayMs, balanced.maxDelayMs);
        assertEquals(defaults.successThreshold, balanced.successThreshold);
        assertEquals(defaults.decayDivisor, balanced.decayDivisor);
        assertTrue(balanced.honorRetryAfter);
    }

    @Test
    void penaltyBoxWaitsOutLongBans() {
        ThrottlePolicy preset = Profiles.get(Profiles.PENALTY_BOX);
        assertEquals(600_000L, preset.cooldownCapMs);
        assertTrue(preset.honorRetryAfter);
        assertEquals(30_000L, preset.fallbackCooldownMs);
        assertEquals(600_000L, preset.maxDelayMs);
    }

    @Test
    void slidingWindowRecoversStickily() {
        ThrottlePolicy preset = Profiles.get(Profiles.SLIDING_WINDOW);
        assertFalse(preset.honorRetryAfter, "AWS WAF sends no Retry-After");
        assertEquals(20, preset.successThreshold, "recovery must be sticky");
        assertTrue(preset.decayDivisor < 2.0d, "decay must be slower than halving");
        assertEquals(300_000L, preset.maxDelayMs);
    }

    @Test
    void leakyBucketAdaptsFast() {
        ThrottlePolicy preset = Profiles.get(Profiles.LEAKY_BUCKET);
        assertEquals(200L, preset.initialDelayMs);
        assertEquals(1.5d, preset.multiplier);
        assertEquals(2, preset.successThreshold);
        assertEquals(30_000L, preset.maxDelayMs);
    }

    @Test
    void unknownNameFallsBackToBalanced() {
        assertEquals(Profiles.get(Profiles.BALANCED), Profiles.get("No Such Preset"));
        assertTrue(Profiles.exists(Profiles.BALANCED));
        assertFalse(Profiles.exists("No Such Preset"));
    }

    @Test
    void triggerCodeParsing() {
        assertEquals(java.util.Set.of(429), CrimsonRateLimitParam.parseTriggerCodes("429"));
        assertEquals(
                java.util.Set.of(429, 503, 403),
                CrimsonRateLimitParam.parseTriggerCodes("429, 503,403"));
        assertEquals(
                java.util.Set.of(429), CrimsonRateLimitParam.parseTriggerCodes("429,abc,700,-1"));
        // Empty or fully-malformed input falls back to 429 so detection can never be disabled
        // by a typo.
        assertEquals(java.util.Set.of(429), CrimsonRateLimitParam.parseTriggerCodes(""));
        assertEquals(java.util.Set.of(429), CrimsonRateLimitParam.parseTriggerCodes(null));
        assertEquals(java.util.Set.of(429), CrimsonRateLimitParam.parseTriggerCodes("zzz"));
    }

    @Test
    void presetsIncludeVendorTriggerRules() {
        ThrottlePolicy waf = Profiles.get(Profiles.SLIDING_WINDOW);
        assertTrue(waf.triggerCodes.contains(403));
        assertTrue(
                waf.triggerRules.stream()
                        .anyMatch(
                                r ->
                                        r.statusCode() == 403
                                                && "x-amzn-waf-action".equalsIgnoreCase(
                                                        r.headerName())));

        ThrottlePolicy nginx = Profiles.get(Profiles.LEAKY_BUCKET);
        assertTrue(nginx.triggerCodes.contains(503));
        assertTrue(
                nginx.triggerRules.stream()
                        .anyMatch(
                                r ->
                                        r.statusCode() == 503
                                                && "Server".equalsIgnoreCase(r.headerName())));

        ThrottlePolicy cloudflare = Profiles.get(Profiles.PENALTY_BOX);
        assertTrue(cloudflare.triggerCodes.contains(403));
        assertTrue(cloudflare.triggerCodes.contains(503));
        assertEquals(Profiles.PENALTY_BOX, Profiles.suggestedForVendor("Cloudflare"));
        assertEquals(Profiles.SLIDING_WINDOW, Profiles.suggestedForVendor("AWS WAF"));
        assertEquals(Profiles.LEAKY_BUCKET, Profiles.suggestedForVendor("AWS API Gateway"));
    }

    @Test
    void buildPolicyMergesPresetAndCustomTriggerRules() {
        CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        param.setProfile(Profiles.LEAKY_BUCKET);
        param.setTriggerCodes("429");
        param.setTriggerRules("403|x-amzn-waf-action|block");
        ThrottlePolicy policy = param.buildPolicy();

        assertTrue(
                policy.triggerRules.stream()
                        .anyMatch(
                                r ->
                                        r.statusCode() == 403
                                                && "x-amzn-waf-action".equalsIgnoreCase(
                                                        r.headerName())));
        assertTrue(
                policy.triggerRules.stream()
                        .anyMatch(
                                r ->
                                        r.statusCode() == 503
                                                && "Server".equalsIgnoreCase(r.headerName())));
        assertEquals(Profiles.LEAKY_BUCKET, param.getProfile());
    }

    @Test
    void settingsExportImportRoundTripsAndFallsBackOnBadNumbers() {
        CrimsonRateLimitParam original = new CrimsonRateLimitParam();
        original.setEnabled(false);
        original.setObserveOnly(true);
        original.setOnlyInScope(true);
        original.setExcludedHosts("example.com, *.internal.test");
        original.setTriggerCodes("429,503");
        original.setTriggerRules("403|x-amzn-waf-action|block");
        original.setUsePresetTriggerRules(false);
        original.setTriggerOnRetryAfter(false);
        original.setTriggerOnRateLimitHeaders(false);
        original.setThrottleScanners(false);
        original.setThrottleSpiders(false);
        original.setThrottleManualAndProxy(true);
        original.setDetectManualAndProxy(false);
        original.setIdleEvictionMs(120_000);
        original.setInitialDelayMs(450);
        original.setMultiplier(1.7);
        original.setMaxDelayMs(12_345);
        original.setMinDelayMs(42);
        original.setSuccessThreshold(7);
        original.setDecayDivisor(1.8);
        original.setHonorRetryAfter(false);
        original.setRetryAfterMultiplier(2.5);
        original.setCooldownCapMs(9_000);
        original.setFallbackCooldownMs(1_500);
        original.setJitterPercent(33);
        original.setTagHistory(false);
        original.setZapAlertsEnabled(true);
        original.setNotificationsEnabled(false);
        original.setPredictiveHeadersEnabled(true);
        original.setProbeEnabled(true);
        original.setProbeAuto(true);
        original.setProbeMethod("OPTIONS");
        original.setProbeRequests(8);
        original.setProbeIntervalMs(350);
        original.setProbeAutoPace(false);
        original.setProfile(Profiles.PENALTY_BOX);

        java.util.Properties props = original.toProperties();
        CrimsonRateLimitParam imported = CrimsonRateLimitParam.fromProperties(props);

        assertEquals(original.isEnabled(), imported.isEnabled());
        assertEquals(original.isObserveOnly(), imported.isObserveOnly());
        assertEquals(original.isOnlyInScope(), imported.isOnlyInScope());
        assertEquals(original.getExcludedHosts(), imported.getExcludedHosts());
        assertEquals(original.getTriggerCodes(), imported.getTriggerCodes());
        assertEquals(original.getTriggerRules(), imported.getTriggerRules());
        assertEquals(original.isUsePresetTriggerRules(), imported.isUsePresetTriggerRules());
        assertEquals(original.isTriggerOnRetryAfter(), imported.isTriggerOnRetryAfter());
        assertEquals(
                original.isTriggerOnRateLimitHeaders(), imported.isTriggerOnRateLimitHeaders());
        assertEquals(original.isThrottleScanners(), imported.isThrottleScanners());
        assertEquals(original.isThrottleSpiders(), imported.isThrottleSpiders());
        assertEquals(original.isThrottleManualAndProxy(), imported.isThrottleManualAndProxy());
        assertEquals(original.isDetectManualAndProxy(), imported.isDetectManualAndProxy());
        assertEquals(original.getIdleEvictionMs(), imported.getIdleEvictionMs());
        assertEquals(original.getInitialDelayMs(), imported.getInitialDelayMs());
        assertEquals(original.getMultiplier(), imported.getMultiplier());
        assertEquals(original.getMaxDelayMs(), imported.getMaxDelayMs());
        assertEquals(original.getMinDelayMs(), imported.getMinDelayMs());
        assertEquals(original.getSuccessThreshold(), imported.getSuccessThreshold());
        assertEquals(original.getDecayDivisor(), imported.getDecayDivisor());
        assertEquals(original.isHonorRetryAfter(), imported.isHonorRetryAfter());
        assertEquals(original.getRetryAfterMultiplier(), imported.getRetryAfterMultiplier());
        assertEquals(original.getCooldownCapMs(), imported.getCooldownCapMs());
        assertEquals(original.getFallbackCooldownMs(), imported.getFallbackCooldownMs());
        assertEquals(original.getJitterPercent(), imported.getJitterPercent());
        assertEquals(original.isTagHistory(), imported.isTagHistory());
        assertEquals(original.isZapAlertsEnabled(), imported.isZapAlertsEnabled());
        assertEquals(original.isNotificationsEnabled(), imported.isNotificationsEnabled());
        assertEquals(
                original.isPredictiveHeadersEnabled(), imported.isPredictiveHeadersEnabled());
        assertEquals(original.isProbeEnabled(), imported.isProbeEnabled());
        assertEquals(original.isProbeAuto(), imported.isProbeAuto());
        assertEquals(original.getProbeMethod(), imported.getProbeMethod());
        assertEquals(original.getProbeRequests(), imported.getProbeRequests());
        assertEquals(original.getProbeIntervalMs(), imported.getProbeIntervalMs());
        assertEquals(original.isProbeAutoPace(), imported.isProbeAutoPace());
        assertEquals(original.getProfile(), imported.getProfile());

        java.util.Properties bad = new java.util.Properties();
        bad.setProperty("crimsonratelimit.initialDelayMs", "not-a-number");
        bad.setProperty("crimsonratelimit.enabled", "maybe");
        CrimsonRateLimitParam fallback = CrimsonRateLimitParam.fromProperties(bad);
        assertEquals(300L, fallback.getInitialDelayMs());
        assertTrue(fallback.isEnabled());
    }

    @Test
    void excludedHostMatchingSupportsHostsPortsAndWildcards() {
        ThrottlePolicy policy =
                new ThrottlePolicy.Builder()
                        .excludedHosts(
                                java.util.Set.of(
                                        "Example.com", "localhost:8080", "*.internal.test"))
                        .build();
        assertTrue(policy.isHostExcluded("example.com:443"));
        assertTrue(policy.isHostExcluded("example.com:80"));
        assertTrue(policy.isHostExcluded("localhost:8080"));
        assertFalse(policy.isHostExcluded("localhost:9090"));
        assertTrue(policy.isHostExcluded("api.internal.test:443"));
        assertFalse(policy.isHostExcluded("notinternal.test:443"));
        assertEquals(
                java.util.Set.of("example.com", "localhost:8080"),
                CrimsonRateLimitParam.parseExcludedHosts("Example.com, localhost:8080"));
    }

    @Test
    void applyProfileCopiesPresetValues() {
        CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        assertTrue(param.applyProfile(Profiles.PENALTY_BOX));
        assertEquals(1_000L, param.getInitialDelayMs());
        assertEquals(600_000L, param.getCooldownCapMs());
        assertEquals(Profiles.PENALTY_BOX, param.getProfile());
        assertFalse(param.applyProfile(Profiles.CUSTOM));
        assertEquals(Profiles.CUSTOM, param.getProfile());
    }

    @Test
    void strictTriggerCodeValidationRejectsGarbage() {
        assertEquals(
                java.util.Set.of(429, 503),
                CrimsonRateLimitParam.strictParseTriggerCodes("429, 503"));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> CrimsonRateLimitParam.strictParseTriggerCodes("429,abc"));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> CrimsonRateLimitParam.strictParseTriggerCodes(""));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> CrimsonRateLimitParam.strictParseTriggerCodes("700"));
    }

    @Test
    void triggerRuleParsingSupportsHeadersAndBody() {
        var rules =
                com.crimsonwall.crimsonratelimit.detect.TriggerRule.parseStrict(
                        "429; 403|x-amzn-waf-action|block\n200|body|Too Many Requests");
        assertEquals(3, rules.size());
        assertTrue(rules.get(0).matches(header("HTTP/1.1 429 x\r\n\r\n"), null));
        assertTrue(
                rules.get(1).matches(
                        header("HTTP/1.1 403 x\r\nx-amzn-waf-action: block\r\n\r\n"), null));
        assertTrue(rules.get(2).needsBody());
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> com.crimsonwall.crimsonratelimit.detect.TriggerRule.parseStrict("abc"));
    }

    private static org.parosproxy.paros.network.HttpResponseHeader header(String raw) {
        try {
            return new org.parosproxy.paros.network.HttpResponseHeader(raw);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void initiatorScopeGroups() {
        ThrottlePolicy policy = new ThrottlePolicy.Builder().build();

        assertTrue(InitiatorScope.isScanner(HttpSender.ACTIVE_SCANNER_INITIATOR));
        assertTrue(InitiatorScope.isScanner(HttpSender.FUZZER_INITIATOR));
        assertTrue(InitiatorScope.isSpider(HttpSender.SPIDER_INITIATOR));
        assertTrue(InitiatorScope.isSpider(HttpSender.AJAX_SPIDER_INITIATOR));
        assertTrue(InitiatorScope.isManualOrProxy(HttpSender.PROXY_INITIATOR));
        assertTrue(InitiatorScope.isManualOrProxy(HttpSender.MANUAL_REQUEST_INITIATOR));
        assertFalse(InitiatorScope.isScanner(HttpSender.PROXY_INITIATOR));

        assertTrue(InitiatorScope.shouldThrottle(policy, HttpSender.ACTIVE_SCANNER_INITIATOR));
        assertFalse(InitiatorScope.shouldThrottle(policy, HttpSender.PROXY_INITIATOR));
        assertFalse(
                InitiatorScope.shouldThrottle(policy, HttpSender.AUTHENTICATION_INITIATOR));

        ThrottlePolicy all =
                new ThrottlePolicy.Builder().throttleManualAndProxy(true).build();
        assertTrue(InitiatorScope.shouldThrottle(all, HttpSender.PROXY_INITIATOR));

        ThrottlePolicy none =
                new ThrottlePolicy.Builder()
                        .throttleScanners(false)
                        .throttleSpiders(false)
                        .build();
        assertFalse(
                InitiatorScope.shouldThrottle(none, HttpSender.ACTIVE_SCANNER_INITIATOR));
        assertFalse(InitiatorScope.shouldThrottle(none, HttpSender.SPIDER_INITIATOR));
    }
}
