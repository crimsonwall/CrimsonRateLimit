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

import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Named timing presets derived from the per-vendor research (see {@code plan.md} §1).
 *
 * <p>Each preset is a bundle of the numeric policy fields plus vendor-appropriate trigger rules.
 * Rules are conditional where an unconditional status code would cause false positives (for
 * example 403 is only a signal for AWS WAF when {@code x-amzn-waf-action} is present, and 503 is
 * only a signal for nginx when the {@code Server} header identifies nginx). Choosing a preset in
 * the options screen copies its numeric values into the editable fields and activates the
 * preset's trigger rules.
 */
public final class Profiles {

    /** Stable identifier for the Balanced preset. */
    public static final String BALANCED = "Balanced";

    /** Stable identifier for the Penalty Box preset. */
    public static final String PENALTY_BOX = "Penalty Box";

    /** Stable identifier for the Sliding Window preset. */
    public static final String SLIDING_WINDOW = "Sliding Window";

    /** Stable identifier for the Leaky Bucket preset. */
    public static final String LEAKY_BUCKET = "Leaky Bucket";

    /** Identifier shown when the operator has edited values away from a preset. */
    public static final String CUSTOM = "Custom";

    private static final Map<String, ThrottlePolicy> PRESETS = buildPresets();

    private Profiles() {
        // Static utility class.
    }

    private static Map<String, ThrottlePolicy> buildPresets() {
        Map<String, ThrottlePolicy> map = new LinkedHashMap<>();
        // Sensible middle ground: exponential backoff with Retry-After honored, moderate caps.
        map.put(BALANCED, baseBuilder().build());
        // Cloudflare mitigation timeout / F5 prevention duration: requests are blocked wholesale
        // for a fixed period, so wait out the announced ban and resume slowly. Cloudflare adds its
        // headers to all responses, so a 403/503 needs a block marker or Retry-After.
        map.put(
                PENALTY_BOX,
                baseBuilder()
                        .triggerRules(
                                List.of(
                                        TriggerRule.status(429),
                                        TriggerRule.body(403, "error code: 1015"),
                                        TriggerRule.body(403, "you are being rate limited"),
                                        TriggerRule.header(403, "Retry-After", ""),
                                        TriggerRule.body(503, "error code: 1015"),
                                        TriggerRule.body(503, "you are being rate limited"),
                                        TriggerRule.header(503, "Retry-After", "")))
                        .initialDelayMs(1_000)
                        .maxDelayMs(600_000)
                        .minDelayMs(25)
                        .successThreshold(10)
                        .decayDivisor(2.0d)
                        .honorRetryAfter(true)
                        .retryAfterMultiplier(1.0d)
                        .cooldownCapMs(600_000)
                        .fallbackCooldownMs(30_000)
                        .jitterPercent(10)
                        .build());
        // AWS WAF: a trailing 5-minute window keeps the block alive while the request rate stays
        // above threshold. AWS WAF's default response is 403 with x-amzn-waf-action: block;
        // conditional rules avoid throttling unrelated application 403s.
        map.put(
                SLIDING_WINDOW,
                baseBuilder()
                        .triggerRules(
                                List.of(
                                        TriggerRule.status(429),
                                        TriggerRule.header(403, "x-amzn-waf-action", "block"),
                                        TriggerRule.header(
                                                403, "x-amzn-ErrorType", "TooManyRequests"),
                                        TriggerRule.header(
                                                429, "x-amzn-ErrorType", "TooManyRequests")))
                        .initialDelayMs(1_000)
                        .maxDelayMs(300_000)
                        .minDelayMs(25)
                        .successThreshold(20)
                        .decayDivisor(1.5d)
                        .honorRetryAfter(false)
                        .cooldownCapMs(60_000)
                        .fallbackCooldownMs(0)
                        .jitterPercent(15)
                        .build());
        // nginx limit_req / F5 token-bucket rate-limit policies: excess drains steadily, so a
        // small, fast backoff recovers quickly. nginx defaults to 503; qualify it with the Server
        // header to avoid throttling on generic 503 outages.
        map.put(
                LEAKY_BUCKET,
                baseBuilder()
                        .triggerRules(
                                List.of(
                                        TriggerRule.status(429),
                                        TriggerRule.header(503, "Server", "nginx"),
                                        TriggerRule.header(
                                                503, "x-amzn-ErrorType", "TooManyRequests")))
                        .initialDelayMs(200)
                        .multiplier(1.5d)
                        .maxDelayMs(30_000)
                        .minDelayMs(20)
                        .successThreshold(2)
                        .decayDivisor(2.0d)
                        .honorRetryAfter(true)
                        .retryAfterMultiplier(1.0d)
                        .cooldownCapMs(10_000)
                        .fallbackCooldownMs(1_000)
                        .jitterPercent(20)
                        .build());
        return map;
    }

    private static ThrottlePolicy.Builder baseBuilder() {
        return new ThrottlePolicy.Builder();
    }

    /**
     * Returns the preset identifiers in display order, starting with {@link #BALANCED}.
     *
     * @return the preset names
     */
    public static String[] names() {
        return PRESETS.keySet().toArray(new String[0]);
    }

    /**
     * Returns the preset names plus the {@link #CUSTOM} entry for combo boxes.
     *
     * @return the selectable profile names
     */
    public static String[] selectableNames() {
        String[] names = new String[PRESETS.size() + 1];
        int i = 0;
        for (String name : PRESETS.keySet()) {
            names[i++] = name;
        }
        names[i] = CUSTOM;
        return names;
    }

    /**
     * Returns the preset with the given name.
     *
     * @param name the preset identifier
     * @return the preset policy, or {@link #BALANCED} if the name is unknown
     */
    public static ThrottlePolicy get(String name) {
        ThrottlePolicy preset = PRESETS.get(name);
        return preset != null ? preset : PRESETS.get(BALANCED);
    }

    /**
     * Returns whether a preset with the given name exists.
     *
     * @param name the preset identifier
     * @return {@code true} if the preset exists
     */
    public static boolean exists(String name) {
        return PRESETS.containsKey(name);
    }

    /**
     * Suggests a preset for a fingerprinted vendor.
     *
     * @param vendor vendor name from {@code ResponseClassifier.identifyVendor}
     * @return the suggested preset name, or null when unknown
     */
    public static String suggestedForVendor(String vendor) {
        if (vendor == null || vendor.isEmpty()) {
            return null;
        }
        String lower = vendor.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("cloudflare") || lower.contains("f5") || lower.contains("imperva")) {
            return PENALTY_BOX;
        }
        if (lower.contains("aws waf")) {
            return SLIDING_WINDOW;
        }
        if (lower.contains("api gateway") || lower.contains("nginx")) {
            return LEAKY_BUCKET;
        }
        if (lower.contains("akamai")) {
            return BALANCED;
        }
        return null;
    }
}
