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
package com.crimsonwall.crimsonratelimit.config;

import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import org.apache.commons.configuration.Configuration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.common.AbstractParam;

/**
 * Persistent configuration for the CrimsonRateLimit add-on.
 *
 * <p>All settings live in ZAP's main {@code config.xml} under the {@code crimsonratelimit} node.
 * Setters persist immediately; {@link #buildPolicy()} snapshots everything into an immutable
 * {@link ThrottlePolicy} that the engine swaps in atomically.
 */
public class CrimsonRateLimitParam extends AbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonRateLimitParam.class);

    private static final String BASE_KEY = "crimsonratelimit";

    private static final String ENABLED_KEY = BASE_KEY + ".enabled";
    private static final String TRIGGER_CODES_KEY = BASE_KEY + ".triggerCodes";
    private static final String TRIGGER_RULES_KEY = BASE_KEY + ".triggerRules";
    private static final String USE_PRESET_RULES_KEY = BASE_KEY + ".usePresetTriggerRules";
    private static final String TRIGGER_ON_RETRY_AFTER_KEY = BASE_KEY + ".triggerOnRetryAfter";
    private static final String TRIGGER_ON_RATE_LIMIT_HEADERS_KEY =
            BASE_KEY + ".triggerOnRateLimitHeaders";
    private static final String ONLY_IN_SCOPE_KEY = BASE_KEY + ".onlyInScope";
    private static final String THROTTLE_SCANNERS_KEY = BASE_KEY + ".throttleScanners";
    private static final String THROTTLE_SPIDERS_KEY = BASE_KEY + ".throttleSpiders";
    private static final String THROTTLE_MANUAL_PROXY_KEY = BASE_KEY + ".throttleManualAndProxy";
    private static final String DETECT_MANUAL_PROXY_KEY = BASE_KEY + ".detectManualAndProxy";
    private static final String OBSERVE_ONLY_KEY = BASE_KEY + ".observeOnly";
    private static final String IDLE_EVICTION_KEY = BASE_KEY + ".idleEvictionMs";
    private static final String EXCLUDED_HOSTS_KEY = BASE_KEY + ".excludedHosts";
    private static final String ZAP_ALERTS_KEY = BASE_KEY + ".zapAlertsEnabled";
    private static final String NOTIFICATIONS_KEY = BASE_KEY + ".notificationsEnabled";
    private static final String PREDICTIVE_HEADERS_KEY = BASE_KEY + ".predictiveHeadersEnabled";
    private static final String PROBE_ENABLED_KEY = BASE_KEY + ".probeEnabled";
    private static final String PROBE_AUTO_KEY = BASE_KEY + ".probeAuto";
    private static final String PROBE_METHOD_KEY = BASE_KEY + ".probeMethod";
    private static final String PROBE_REQUESTS_KEY = BASE_KEY + ".probeRequests";
    private static final String PROBE_INTERVAL_KEY = BASE_KEY + ".probeIntervalMs";
    private static final String PROBE_AUTO_PACE_KEY = BASE_KEY + ".probeAutoPace";
    private static final String INITIAL_DELAY_KEY = BASE_KEY + ".initialDelayMs";
    private static final String MULTIPLIER_KEY = BASE_KEY + ".multiplier";
    private static final String MAX_DELAY_KEY = BASE_KEY + ".maxDelayMs";
    private static final String MIN_DELAY_KEY = BASE_KEY + ".minDelayMs";
    private static final String SUCCESS_THRESHOLD_KEY = BASE_KEY + ".successThreshold";
    private static final String DECAY_DIVISOR_KEY = BASE_KEY + ".decayDivisor";
    private static final String HONOR_RETRY_AFTER_KEY = BASE_KEY + ".honorRetryAfter";
    private static final String RETRY_AFTER_MULTIPLIER_KEY = BASE_KEY + ".retryAfterMultiplier";
    private static final String COOLDOWN_CAP_KEY = BASE_KEY + ".cooldownCapMs";
    private static final String FALLBACK_COOLDOWN_KEY = BASE_KEY + ".fallbackCooldownMs";
    private static final String JITTER_PERCENT_KEY = BASE_KEY + ".jitterPercent";
    private static final String TAG_HISTORY_KEY = BASE_KEY + ".tagHistory";
    private static final String PROFILE_KEY = BASE_KEY + ".profile";

    // Defaults match the Balanced preset.
    private static final boolean DEFAULT_ENABLED = true;
    private static final String DEFAULT_TRIGGER_CODES = "429";
    private static final String DEFAULT_TRIGGER_RULES = "";
    private static final boolean DEFAULT_USE_PRESET_RULES = true;
    private static final boolean DEFAULT_TRIGGER_ON_RETRY_AFTER = true;
    private static final boolean DEFAULT_TRIGGER_ON_RATE_LIMIT_HEADERS = true;
    private static final boolean DEFAULT_ONLY_IN_SCOPE = false;
    private static final boolean DEFAULT_THROTTLE_SCANNERS = true;
    private static final boolean DEFAULT_THROTTLE_SPIDERS = true;
    private static final boolean DEFAULT_THROTTLE_MANUAL_PROXY = false;
    private static final boolean DEFAULT_DETECT_MANUAL_PROXY = true;
    private static final boolean DEFAULT_OBSERVE_ONLY = false;
    private static final long DEFAULT_IDLE_EVICTION = 1_800_000;
    private static final String DEFAULT_EXCLUDED_HOSTS = "";
    private static final boolean DEFAULT_ZAP_ALERTS = false;
    private static final boolean DEFAULT_NOTIFICATIONS = true;
    private static final boolean DEFAULT_PREDICTIVE_HEADERS = false;
    private static final boolean DEFAULT_PROBE_ENABLED = false;
    private static final boolean DEFAULT_PROBE_AUTO = false;
    private static final String DEFAULT_PROBE_METHOD = "HEAD";
    private static final int DEFAULT_PROBE_REQUESTS = 6;
    private static final long DEFAULT_PROBE_INTERVAL_MS = 200L;
    private static final boolean DEFAULT_PROBE_AUTO_PACE = true;
    private static final long DEFAULT_INITIAL_DELAY = 300;
    private static final double DEFAULT_MULTIPLIER = 2.0d;
    private static final long DEFAULT_MAX_DELAY = 60_000;
    private static final long DEFAULT_MIN_DELAY = 25;
    private static final int DEFAULT_SUCCESS_THRESHOLD = 5;
    private static final double DEFAULT_DECAY_DIVISOR = 2.0d;
    private static final boolean DEFAULT_HONOR_RETRY_AFTER = true;
    private static final double DEFAULT_RETRY_AFTER_MULTIPLIER = 1.0d;
    private static final long DEFAULT_COOLDOWN_CAP = 60_000;
    private static final long DEFAULT_FALLBACK_COOLDOWN = 5_000;
    private static final int DEFAULT_JITTER_PERCENT = 10;
    private static final boolean DEFAULT_TAG_HISTORY = true;
    private static final String DEFAULT_PROFILE = "Balanced";

    private volatile boolean enabled = DEFAULT_ENABLED;
    private volatile String triggerCodes = DEFAULT_TRIGGER_CODES;
    private volatile String triggerRules = DEFAULT_TRIGGER_RULES;
    private volatile boolean usePresetTriggerRules = DEFAULT_USE_PRESET_RULES;
    private volatile boolean triggerOnRetryAfter = DEFAULT_TRIGGER_ON_RETRY_AFTER;
    private volatile boolean triggerOnRateLimitHeaders = DEFAULT_TRIGGER_ON_RATE_LIMIT_HEADERS;
    private volatile boolean onlyInScope = DEFAULT_ONLY_IN_SCOPE;
    private volatile boolean throttleScanners = DEFAULT_THROTTLE_SCANNERS;
    private volatile boolean throttleSpiders = DEFAULT_THROTTLE_SPIDERS;
    private volatile boolean throttleManualAndProxy = DEFAULT_THROTTLE_MANUAL_PROXY;
    private volatile boolean detectManualAndProxy = DEFAULT_DETECT_MANUAL_PROXY;
    private volatile boolean observeOnly = DEFAULT_OBSERVE_ONLY;
    private volatile long idleEvictionMs = DEFAULT_IDLE_EVICTION;
    private volatile String excludedHosts = DEFAULT_EXCLUDED_HOSTS;
    private volatile boolean zapAlertsEnabled = DEFAULT_ZAP_ALERTS;
    private volatile boolean notificationsEnabled = DEFAULT_NOTIFICATIONS;
    private volatile boolean predictiveHeadersEnabled = DEFAULT_PREDICTIVE_HEADERS;
    private volatile boolean probeEnabled = DEFAULT_PROBE_ENABLED;
    private volatile boolean probeAuto = DEFAULT_PROBE_AUTO;
    private volatile String probeMethod = DEFAULT_PROBE_METHOD;
    private volatile int probeRequests = DEFAULT_PROBE_REQUESTS;
    private volatile long probeIntervalMs = DEFAULT_PROBE_INTERVAL_MS;
    private volatile boolean probeAutoPace = DEFAULT_PROBE_AUTO_PACE;
    private volatile long initialDelayMs = DEFAULT_INITIAL_DELAY;
    private volatile double multiplier = DEFAULT_MULTIPLIER;
    private volatile long maxDelayMs = DEFAULT_MAX_DELAY;
    private volatile long minDelayMs = DEFAULT_MIN_DELAY;
    private volatile int successThreshold = DEFAULT_SUCCESS_THRESHOLD;
    private volatile double decayDivisor = DEFAULT_DECAY_DIVISOR;
    private volatile boolean honorRetryAfter = DEFAULT_HONOR_RETRY_AFTER;
    private volatile double retryAfterMultiplier = DEFAULT_RETRY_AFTER_MULTIPLIER;
    private volatile long cooldownCapMs = DEFAULT_COOLDOWN_CAP;
    private volatile long fallbackCooldownMs = DEFAULT_FALLBACK_COOLDOWN;
    private volatile int jitterPercent = DEFAULT_JITTER_PERCENT;
    private volatile boolean tagHistory = DEFAULT_TAG_HISTORY;
    private volatile String profile = DEFAULT_PROFILE;

    /** Creates the configuration instance. */
    @SuppressWarnings("this-escape")
    public CrimsonRateLimitParam() {
        super();
    }

    @Override
    protected void parse() {
        Configuration config = getConfig();

        enabled = config.getBoolean(ENABLED_KEY, DEFAULT_ENABLED);
        triggerCodes = config.getString(TRIGGER_CODES_KEY, DEFAULT_TRIGGER_CODES);
        triggerRules = config.getString(TRIGGER_RULES_KEY, DEFAULT_TRIGGER_RULES);
        usePresetTriggerRules =
                config.getBoolean(USE_PRESET_RULES_KEY, DEFAULT_USE_PRESET_RULES);
        triggerOnRetryAfter =
                config.getBoolean(TRIGGER_ON_RETRY_AFTER_KEY, DEFAULT_TRIGGER_ON_RETRY_AFTER);
        triggerOnRateLimitHeaders =
                config.getBoolean(
                        TRIGGER_ON_RATE_LIMIT_HEADERS_KEY, DEFAULT_TRIGGER_ON_RATE_LIMIT_HEADERS);
        onlyInScope = config.getBoolean(ONLY_IN_SCOPE_KEY, DEFAULT_ONLY_IN_SCOPE);
        throttleScanners = config.getBoolean(THROTTLE_SCANNERS_KEY, DEFAULT_THROTTLE_SCANNERS);
        throttleSpiders = config.getBoolean(THROTTLE_SPIDERS_KEY, DEFAULT_THROTTLE_SPIDERS);
        throttleManualAndProxy =
                config.getBoolean(THROTTLE_MANUAL_PROXY_KEY, DEFAULT_THROTTLE_MANUAL_PROXY);
        detectManualAndProxy =
                config.getBoolean(DETECT_MANUAL_PROXY_KEY, DEFAULT_DETECT_MANUAL_PROXY);
        observeOnly = config.getBoolean(OBSERVE_ONLY_KEY, DEFAULT_OBSERVE_ONLY);
        idleEvictionMs = config.getLong(IDLE_EVICTION_KEY, DEFAULT_IDLE_EVICTION);
        excludedHosts = config.getString(EXCLUDED_HOSTS_KEY, DEFAULT_EXCLUDED_HOSTS);
        zapAlertsEnabled = config.getBoolean(ZAP_ALERTS_KEY, DEFAULT_ZAP_ALERTS);
        notificationsEnabled = config.getBoolean(NOTIFICATIONS_KEY, DEFAULT_NOTIFICATIONS);
        predictiveHeadersEnabled =
                config.getBoolean(PREDICTIVE_HEADERS_KEY, DEFAULT_PREDICTIVE_HEADERS);
        probeEnabled = config.getBoolean(PROBE_ENABLED_KEY, DEFAULT_PROBE_ENABLED);
        probeAuto = config.getBoolean(PROBE_AUTO_KEY, DEFAULT_PROBE_AUTO);
        probeMethod = config.getString(PROBE_METHOD_KEY, DEFAULT_PROBE_METHOD);
        probeRequests = config.getInt(PROBE_REQUESTS_KEY, DEFAULT_PROBE_REQUESTS);
        probeIntervalMs = config.getLong(PROBE_INTERVAL_KEY, DEFAULT_PROBE_INTERVAL_MS);
        probeAutoPace = config.getBoolean(PROBE_AUTO_PACE_KEY, DEFAULT_PROBE_AUTO_PACE);
        initialDelayMs = config.getLong(INITIAL_DELAY_KEY, DEFAULT_INITIAL_DELAY);
        multiplier = config.getDouble(MULTIPLIER_KEY, DEFAULT_MULTIPLIER);
        maxDelayMs = config.getLong(MAX_DELAY_KEY, DEFAULT_MAX_DELAY);
        minDelayMs = config.getLong(MIN_DELAY_KEY, DEFAULT_MIN_DELAY);
        successThreshold = config.getInt(SUCCESS_THRESHOLD_KEY, DEFAULT_SUCCESS_THRESHOLD);
        decayDivisor = config.getDouble(DECAY_DIVISOR_KEY, DEFAULT_DECAY_DIVISOR);
        honorRetryAfter = config.getBoolean(HONOR_RETRY_AFTER_KEY, DEFAULT_HONOR_RETRY_AFTER);
        retryAfterMultiplier =
                config.getDouble(RETRY_AFTER_MULTIPLIER_KEY, DEFAULT_RETRY_AFTER_MULTIPLIER);
        cooldownCapMs = config.getLong(COOLDOWN_CAP_KEY, DEFAULT_COOLDOWN_CAP);
        fallbackCooldownMs = config.getLong(FALLBACK_COOLDOWN_KEY, DEFAULT_FALLBACK_COOLDOWN);
        jitterPercent = config.getInt(JITTER_PERCENT_KEY, DEFAULT_JITTER_PERCENT);
        tagHistory = config.getBoolean(TAG_HISTORY_KEY, DEFAULT_TAG_HISTORY);
        profile = config.getString(PROFILE_KEY, DEFAULT_PROFILE);

        LOGGER.debug("Crimson Rate Limit config loaded: enabled={}, codes={}", enabled,
                triggerCodes);
    }

    /**
     * Snapshots the current settings into an immutable policy for the engine.
     *
     * @return the policy
     */
    public ThrottlePolicy buildPolicy() {
        List<TriggerRule> rules = new ArrayList<>();
        for (Integer code : parseTriggerCodes(triggerCodes)) {
            rules.add(TriggerRule.status(code));
        }
        try {
            for (TriggerRule rule : TriggerRule.parseStrict(triggerRules)) {
                if (!rules.contains(rule)) {
                    rules.add(rule);
                }
            }
        } catch (IllegalArgumentException e) {
            LOGGER.warn("Ignoring malformed custom trigger rules: {}", e.getMessage());
        }
        if (usePresetTriggerRules && profile != null && Profiles.exists(profile)) {
            for (TriggerRule rule : Profiles.get(profile).triggerRules) {
                if (!rules.contains(rule)) {
                    rules.add(rule);
                }
            }
        }
        return new ThrottlePolicy.Builder()
                .triggerRules(rules)
                .throttleScanners(throttleScanners)
                .throttleSpiders(throttleSpiders)
                .throttleManualAndProxy(throttleManualAndProxy)
                .detectManualAndProxy(detectManualAndProxy)
                .onlyInScope(onlyInScope)
                .observeOnly(observeOnly)
                .triggerOnRetryAfter(triggerOnRetryAfter)
                .triggerOnRateLimitHeaders(triggerOnRateLimitHeaders)
                .predictiveHeadersEnabled(predictiveHeadersEnabled)
                .initialDelayMs(initialDelayMs)
                .multiplier(multiplier)
                .maxDelayMs(maxDelayMs)
                .minDelayMs(minDelayMs)
                .successThreshold(successThreshold)
                .decayDivisor(decayDivisor)
                .honorRetryAfter(honorRetryAfter)
                .retryAfterMultiplier(retryAfterMultiplier)
                .cooldownCapMs(cooldownCapMs)
                .fallbackCooldownMs(fallbackCooldownMs)
                .jitterPercent(jitterPercent)
                .idleEvictionMs(idleEvictionMs)
                .excludedHosts(parseExcludedHosts(excludedHosts))
                .build();
    }

    /**
     * Parses the CSV trigger-code list into a set. Malformed entries are skipped; an empty result
     * falls back to the default (429 only) so a typo can never disable detection entirely.
     *
     * @param csv the comma-separated status codes
     * @return the parsed set
     */
    /**
     * Parses a comma/newline-separated excluded-host list into a normalized set.
     *
     * @param csv the raw host list, may be null
     * @return the normalized host entries
     */
    public static Set<String> parseExcludedHosts(String csv) {
        Set<String> hosts = new HashSet<>();
        if (csv != null) {
            for (String part : csv.split("[,;\\n\\r]+")) {
                String trimmed = part.trim().toLowerCase(java.util.Locale.ROOT);
                if (!trimmed.isEmpty()) {
                    hosts.add(trimmed);
                }
            }
        }
        return hosts;
    }

    public static Set<Integer> strictParseTriggerCodes(String csv) {
        Set<Integer> codes = new HashSet<>();
        if (csv == null || csv.trim().isEmpty()) {
            throw new IllegalArgumentException("At least one status code is required");
        }
        for (String part : csv.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            try {
                int code = Integer.parseInt(trimmed);
                if (code < 100 || code > 599) {
                    throw new IllegalArgumentException("Status code out of range: " + trimmed);
                }
                codes.add(code);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid status code: " + trimmed);
            }
        }
        if (codes.isEmpty()) {
            throw new IllegalArgumentException("At least one status code is required");
        }
        return codes;
    }

    public static Set<Integer> parseTriggerCodes(String csv) {
        Set<Integer> codes = new HashSet<>();
        if (csv != null) {
            for (String part : csv.split(",")) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                try {
                    int code = Integer.parseInt(trimmed);
                    if (code >= 100 && code <= 599) {
                        codes.add(code);
                    }
                } catch (NumberFormatException e) {
                    LOGGER.debug("Ignoring malformed trigger code: {}", trimmed);
                }
            }
        }
        if (codes.isEmpty()) {
            codes.add(429);
        }
        return codes;
    }

    // --- Getters and setters (each setter persists immediately) ---

    /**
     * Returns whether adaptive throttling is enabled.
     *
     * @return {@code true} if enabled
     */
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Sets whether adaptive throttling is enabled and persists the change.
     *
     * @param enabled {@code true} to enable
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        persist(ENABLED_KEY, enabled);
    }

    /**
     * Returns the CSV trigger status codes.
     *
     * @return the codes, e.g. "429"
     */
    public String getTriggerCodes() {
        return triggerCodes;
    }

    /**
     * Sets the CSV trigger status codes and persists the change.
     *
     * @param triggerCodes the comma-separated codes
     */
    public void setTriggerCodes(String triggerCodes) {
        this.triggerCodes = triggerCodes == null ? DEFAULT_TRIGGER_CODES : triggerCodes.trim();
        persist(TRIGGER_CODES_KEY, this.triggerCodes);
    }

    /**
     * Returns whether scanner initiators are paced.
     *
     * @return {@code true} if paced
     */
    public boolean isThrottleScanners() {
        return throttleScanners;
    }

    /**
     * Sets whether scanner initiators are paced and persists the change.
     *
     * @param value {@code true} to pace scanners
     */
    public void setThrottleScanners(boolean value) {
        this.throttleScanners = value;
        persist(THROTTLE_SCANNERS_KEY, value);
    }

    /**
     * Returns whether spider initiators are paced.
     *
     * @return {@code true} if paced
     */
    public boolean isThrottleSpiders() {
        return throttleSpiders;
    }

    /**
     * Sets whether spider initiators are paced and persists the change.
     *
     * @param value {@code true} to pace spiders
     */
    public void setThrottleSpiders(boolean value) {
        this.throttleSpiders = value;
        persist(THROTTLE_SPIDERS_KEY, value);
    }

    /**
     * Returns whether manual and proxy traffic are paced.
     *
     * @return {@code true} if paced
     */
    public boolean isThrottleManualAndProxy() {
        return throttleManualAndProxy;
    }

    /**
     * Sets whether manual and proxy traffic are paced and persists the change.
     *
     * @param value {@code true} to pace manual/proxy traffic
     */
    public void setThrottleManualAndProxy(boolean value) {
        this.throttleManualAndProxy = value;
        persist(THROTTLE_MANUAL_PROXY_KEY, value);
    }

    /**
     * Returns the initial delay in milliseconds.
     *
     * @return the delay
     */
    public long getInitialDelayMs() {
        return initialDelayMs;
    }

    /**
     * Sets the initial delay and persists the change.
     *
     * @param value the delay in milliseconds
     */
    public void setInitialDelayMs(long value) {
        this.initialDelayMs = value;
        persist(INITIAL_DELAY_KEY, value);
    }

    /**
     * Returns the backoff multiplier.
     *
     * @return the multiplier
     */
    public double getMultiplier() {
        return multiplier;
    }

    /**
     * Sets the backoff multiplier and persists the change.
     *
     * @param value the multiplier
     */
    public void setMultiplier(double value) {
        this.multiplier = value;
        persist(MULTIPLIER_KEY, value);
    }

    /**
     * Returns the maximum delay in milliseconds.
     *
     * @return the delay
     */
    public long getMaxDelayMs() {
        return maxDelayMs;
    }

    /**
     * Sets the maximum delay and persists the change.
     *
     * @param value the delay in milliseconds
     */
    public void setMaxDelayMs(long value) {
        this.maxDelayMs = value;
        persist(MAX_DELAY_KEY, value);
    }

    /**
     * Returns the minimum delay in milliseconds.
     *
     * @return the delay
     */
    public long getMinDelayMs() {
        return minDelayMs;
    }

    /**
     * Sets the minimum delay and persists the change.
     *
     * @param value the delay in milliseconds
     */
    public void setMinDelayMs(long value) {
        this.minDelayMs = value;
        persist(MIN_DELAY_KEY, value);
    }

    /**
     * Returns the consecutive-success threshold for decay.
     *
     * @return the threshold
     */
    public int getSuccessThreshold() {
        return successThreshold;
    }

    /**
     * Sets the consecutive-success threshold and persists the change.
     *
     * @param value the threshold
     */
    public void setSuccessThreshold(int value) {
        this.successThreshold = value;
        persist(SUCCESS_THRESHOLD_KEY, value);
    }

    /**
     * Returns the decay divisor.
     *
     * @return the divisor
     */
    public double getDecayDivisor() {
        return decayDivisor;
    }

    /**
     * Sets the decay divisor and persists the change.
     *
     * @param value the divisor
     */
    public void setDecayDivisor(double value) {
        this.decayDivisor = value;
        persist(DECAY_DIVISOR_KEY, value);
    }

    /**
     * Returns whether {@code Retry-After} is honored.
     *
     * @return {@code true} if honored
     */
    public boolean isHonorRetryAfter() {
        return honorRetryAfter;
    }

    /**
     * Sets whether {@code Retry-After} is honored and persists the change.
     *
     * @param value {@code true} to honor the header
     */
    public void setHonorRetryAfter(boolean value) {
        this.honorRetryAfter = value;
        persist(HONOR_RETRY_AFTER_KEY, value);
    }

    /**
     * Returns the {@code Retry-After} multiplier.
     *
     * @return the multiplier
     */
    public double getRetryAfterMultiplier() {
        return retryAfterMultiplier;
    }

    /**
     * Sets the {@code Retry-After} multiplier and persists the change.
     *
     * @param value the multiplier
     */
    public void setRetryAfterMultiplier(double value) {
        this.retryAfterMultiplier = value;
        persist(RETRY_AFTER_MULTIPLIER_KEY, value);
    }

    /**
     * Returns the cooldown cap in milliseconds.
     *
     * @return the cap
     */
    public long getCooldownCapMs() {
        return cooldownCapMs;
    }

    /**
     * Sets the cooldown cap and persists the change.
     *
     * @param value the cap in milliseconds
     */
    public void setCooldownCapMs(long value) {
        this.cooldownCapMs = value;
        persist(COOLDOWN_CAP_KEY, value);
    }

    /**
     * Returns the fallback cooldown in milliseconds.
     *
     * @return the cooldown
     */
    public long getFallbackCooldownMs() {
        return fallbackCooldownMs;
    }

    /**
     * Sets the fallback cooldown and persists the change.
     *
     * @param value the cooldown in milliseconds
     */
    public void setFallbackCooldownMs(long value) {
        this.fallbackCooldownMs = value;
        persist(FALLBACK_COOLDOWN_KEY, value);
    }

    /**
     * Returns the jitter percentage.
     *
     * @return the jitter
     */
    public int getJitterPercent() {
        return jitterPercent;
    }

    /**
     * Sets the jitter percentage and persists the change.
     *
     * @param value the jitter in percent
     */
    public void setJitterPercent(int value) {
        this.jitterPercent = value;
        persist(JITTER_PERCENT_KEY, value);
    }

    /**
     * Returns whether rate-limited history entries are tagged.
     *
     * @return {@code true} if tagged
     */
    public boolean isTagHistory() {
        return tagHistory;
    }

    /**
     * Sets whether rate-limited history entries are tagged and persists the change.
     *
     * @param value {@code true} to tag entries
     */
    public void setTagHistory(boolean value) {
        this.tagHistory = value;
        persist(TAG_HISTORY_KEY, value);
    }

    /**
     * Returns the last-applied preset name (informational; fields are authoritative).
     *
     * @return the preset name
     */
    public String getProfile() {
        return profile;
    }

    /**
     * Sets the preset name (informational) and persists the change.
     *
     * @param profile the preset name
     */
    public void setProfile(String profile) {
        this.profile = profile == null ? DEFAULT_PROFILE : profile;
        persist(PROFILE_KEY, this.profile);
    }

    /**
     * Applies a named preset's timing/cooldown values and records the profile. Unknown names
     * (including Custom) only update the profile marker.
     *
     * @param name the preset name
     * @return {@code true} when a preset existed and its values were applied
     */
    public boolean applyProfile(String name) {
        if (name == null || !Profiles.exists(name)) {
            setProfile(name == null ? DEFAULT_PROFILE : name);
            return false;
        }
        ThrottlePolicy preset = Profiles.get(name);
        setInitialDelayMs(preset.initialDelayMs);
        setMultiplier(preset.multiplier);
        setMaxDelayMs(preset.maxDelayMs);
        setMinDelayMs(preset.minDelayMs);
        setSuccessThreshold(preset.successThreshold);
        setDecayDivisor(preset.decayDivisor);
        setHonorRetryAfter(preset.honorRetryAfter);
        setRetryAfterMultiplier(preset.retryAfterMultiplier);
        setCooldownCapMs(preset.cooldownCapMs);
        setFallbackCooldownMs(preset.fallbackCooldownMs);
        setJitterPercent(preset.jitterPercent);
        setProfile(name);
        return true;
    }

    public String getTriggerRules() {
        return triggerRules;
    }

    public void setTriggerRules(String triggerRules) {
        this.triggerRules = triggerRules == null ? DEFAULT_TRIGGER_RULES : triggerRules.trim();
        persist(TRIGGER_RULES_KEY, this.triggerRules);
    }

    public boolean isUsePresetTriggerRules() {
        return usePresetTriggerRules;
    }

    public void setUsePresetTriggerRules(boolean value) {
        this.usePresetTriggerRules = value;
        persist(USE_PRESET_RULES_KEY, value);
    }

    public boolean isTriggerOnRetryAfter() {
        return triggerOnRetryAfter;
    }

    public void setTriggerOnRetryAfter(boolean value) {
        this.triggerOnRetryAfter = value;
        persist(TRIGGER_ON_RETRY_AFTER_KEY, value);
    }

    public boolean isDetectManualAndProxy() {
        return detectManualAndProxy;
    }

    public void setDetectManualAndProxy(boolean value) {
        this.detectManualAndProxy = value;
        persist(DETECT_MANUAL_PROXY_KEY, value);
    }

    public boolean isTriggerOnRateLimitHeaders() {
        return triggerOnRateLimitHeaders;
    }

    public void setTriggerOnRateLimitHeaders(boolean value) {
        this.triggerOnRateLimitHeaders = value;
        persist(TRIGGER_ON_RATE_LIMIT_HEADERS_KEY, value);
    }

    public boolean isOnlyInScope() {
        return onlyInScope;
    }

    public void setOnlyInScope(boolean value) {
        this.onlyInScope = value;
        persist(ONLY_IN_SCOPE_KEY, value);
    }

    public boolean isObserveOnly() {
        return observeOnly;
    }

    public void setObserveOnly(boolean value) {
        this.observeOnly = value;
        persist(OBSERVE_ONLY_KEY, value);
    }

    public long getIdleEvictionMs() {
        return idleEvictionMs;
    }

    public void setIdleEvictionMs(long value) {
        this.idleEvictionMs = value;
        persist(IDLE_EVICTION_KEY, value);
    }

    public String getExcludedHosts() {
        return excludedHosts;
    }

    public void setExcludedHosts(String value) {
        this.excludedHosts =
                value == null ? DEFAULT_EXCLUDED_HOSTS : value.trim();
        persist(EXCLUDED_HOSTS_KEY, this.excludedHosts);
    }

    public boolean isZapAlertsEnabled() {
        return zapAlertsEnabled;
    }

    public void setZapAlertsEnabled(boolean value) {
        this.zapAlertsEnabled = value;
        persist(ZAP_ALERTS_KEY, value);
    }

    public boolean isNotificationsEnabled() {
        return notificationsEnabled;
    }

    public void setNotificationsEnabled(boolean value) {
        this.notificationsEnabled = value;
        persist(NOTIFICATIONS_KEY, value);
    }

    public boolean isPredictiveHeadersEnabled() {
        return predictiveHeadersEnabled;
    }

    public void setPredictiveHeadersEnabled(boolean value) {
        this.predictiveHeadersEnabled = value;
        persist(PREDICTIVE_HEADERS_KEY, value);
    }

    public boolean isProbeEnabled() {
        return probeEnabled;
    }

    public void setProbeEnabled(boolean value) {
        this.probeEnabled = value;
        persist(PROBE_ENABLED_KEY, value);
    }

    public boolean isProbeAuto() {
        return probeAuto;
    }

    public void setProbeAuto(boolean value) {
        this.probeAuto = value;
        persist(PROBE_AUTO_KEY, value);
    }

    public String getProbeMethod() {
        return probeMethod;
    }

    public void setProbeMethod(String value) {
        String normalized = value == null ? DEFAULT_PROBE_METHOD : value.trim().toUpperCase(java.util.Locale.ROOT);
        if (!"HEAD".equals(normalized) && !"OPTIONS".equals(normalized) && !"GET".equals(normalized)) {
            normalized = DEFAULT_PROBE_METHOD;
        }
        this.probeMethod = normalized;
        persist(PROBE_METHOD_KEY, this.probeMethod);
    }

    public int getProbeRequests() {
        return probeRequests;
    }

    public void setProbeRequests(int value) {
        this.probeRequests = Math.max(1, Math.min(25, value));
        persist(PROBE_REQUESTS_KEY, this.probeRequests);
    }

    public long getProbeIntervalMs() {
        return probeIntervalMs;
    }

    public void setProbeIntervalMs(long value) {
        this.probeIntervalMs = Math.max(0L, Math.min(60_000L, value));
        persist(PROBE_INTERVAL_KEY, this.probeIntervalMs);
    }

    public boolean isProbeAutoPace() {
        return probeAutoPace;
    }

    public void setProbeAutoPace(boolean value) {
        this.probeAutoPace = value;
        persist(PROBE_AUTO_PACE_KEY, value);
    }

    /**
     * Exports every persisted setting as a properties map (using the same keys as config.xml).
     *
     * @return the exported properties
     */
    public Properties toProperties() {
        Properties props = new Properties();
        props.setProperty(ENABLED_KEY, Boolean.toString(enabled));
        props.setProperty(TRIGGER_CODES_KEY, triggerCodes);
        props.setProperty(TRIGGER_RULES_KEY, triggerRules);
        props.setProperty(USE_PRESET_RULES_KEY, Boolean.toString(usePresetTriggerRules));
        props.setProperty(TRIGGER_ON_RETRY_AFTER_KEY, Boolean.toString(triggerOnRetryAfter));
        props.setProperty(
                TRIGGER_ON_RATE_LIMIT_HEADERS_KEY, Boolean.toString(triggerOnRateLimitHeaders));
        props.setProperty(THROTTLE_SCANNERS_KEY, Boolean.toString(throttleScanners));
        props.setProperty(THROTTLE_SPIDERS_KEY, Boolean.toString(throttleSpiders));
        props.setProperty(THROTTLE_MANUAL_PROXY_KEY, Boolean.toString(throttleManualAndProxy));
        props.setProperty(DETECT_MANUAL_PROXY_KEY, Boolean.toString(detectManualAndProxy));
        props.setProperty(OBSERVE_ONLY_KEY, Boolean.toString(observeOnly));
        props.setProperty(ONLY_IN_SCOPE_KEY, Boolean.toString(onlyInScope));
        props.setProperty(IDLE_EVICTION_KEY, Long.toString(idleEvictionMs));
        props.setProperty(EXCLUDED_HOSTS_KEY, excludedHosts);
        props.setProperty(ZAP_ALERTS_KEY, Boolean.toString(zapAlertsEnabled));
        props.setProperty(NOTIFICATIONS_KEY, Boolean.toString(notificationsEnabled));
        props.setProperty(PREDICTIVE_HEADERS_KEY, Boolean.toString(predictiveHeadersEnabled));
        props.setProperty(PROBE_ENABLED_KEY, Boolean.toString(probeEnabled));
        props.setProperty(PROBE_AUTO_KEY, Boolean.toString(probeAuto));
        props.setProperty(PROBE_METHOD_KEY, probeMethod);
        props.setProperty(PROBE_REQUESTS_KEY, Integer.toString(probeRequests));
        props.setProperty(PROBE_INTERVAL_KEY, Long.toString(probeIntervalMs));
        props.setProperty(PROBE_AUTO_PACE_KEY, Boolean.toString(probeAutoPace));
        props.setProperty(INITIAL_DELAY_KEY, Long.toString(initialDelayMs));
        props.setProperty(MULTIPLIER_KEY, Double.toString(multiplier));
        props.setProperty(MAX_DELAY_KEY, Long.toString(maxDelayMs));
        props.setProperty(MIN_DELAY_KEY, Long.toString(minDelayMs));
        props.setProperty(SUCCESS_THRESHOLD_KEY, Integer.toString(successThreshold));
        props.setProperty(DECAY_DIVISOR_KEY, Double.toString(decayDivisor));
        props.setProperty(HONOR_RETRY_AFTER_KEY, Boolean.toString(honorRetryAfter));
        props.setProperty(RETRY_AFTER_MULTIPLIER_KEY, Double.toString(retryAfterMultiplier));
        props.setProperty(COOLDOWN_CAP_KEY, Long.toString(cooldownCapMs));
        props.setProperty(FALLBACK_COOLDOWN_KEY, Long.toString(fallbackCooldownMs));
        props.setProperty(JITTER_PERCENT_KEY, Integer.toString(jitterPercent));
        props.setProperty(TAG_HISTORY_KEY, Boolean.toString(tagHistory));
        props.setProperty(PROFILE_KEY, profile);
        return props;
    }

    /**
     * Creates a new parameter snapshot from an exported properties map. Missing/malformed values
     * fall back to defaults; the caller can still validate through the options panel.
     *
     * @param props the imported properties, may be null
     * @return a new configuration snapshot
     */
    public static CrimsonRateLimitParam fromProperties(Properties props) {
        CrimsonRateLimitParam param = new CrimsonRateLimitParam();
        if (props == null) {
            return param;
        }
        param.enabled = bool(props, ENABLED_KEY, DEFAULT_ENABLED);
        param.triggerCodes = str(props, TRIGGER_CODES_KEY, DEFAULT_TRIGGER_CODES);
        param.triggerRules = str(props, TRIGGER_RULES_KEY, DEFAULT_TRIGGER_RULES);
        param.usePresetTriggerRules =
                bool(props, USE_PRESET_RULES_KEY, DEFAULT_USE_PRESET_RULES);
        param.triggerOnRetryAfter =
                bool(props, TRIGGER_ON_RETRY_AFTER_KEY, DEFAULT_TRIGGER_ON_RETRY_AFTER);
        param.triggerOnRateLimitHeaders =
                bool(
                        props,
                        TRIGGER_ON_RATE_LIMIT_HEADERS_KEY,
                        DEFAULT_TRIGGER_ON_RATE_LIMIT_HEADERS);
        param.throttleScanners = bool(props, THROTTLE_SCANNERS_KEY, DEFAULT_THROTTLE_SCANNERS);
        param.throttleSpiders = bool(props, THROTTLE_SPIDERS_KEY, DEFAULT_THROTTLE_SPIDERS);
        param.throttleManualAndProxy =
                bool(props, THROTTLE_MANUAL_PROXY_KEY, DEFAULT_THROTTLE_MANUAL_PROXY);
        param.detectManualAndProxy =
                bool(props, DETECT_MANUAL_PROXY_KEY, DEFAULT_DETECT_MANUAL_PROXY);
        param.observeOnly = bool(props, OBSERVE_ONLY_KEY, DEFAULT_OBSERVE_ONLY);
        param.onlyInScope = bool(props, ONLY_IN_SCOPE_KEY, DEFAULT_ONLY_IN_SCOPE);
        param.idleEvictionMs = longVal(props, IDLE_EVICTION_KEY, DEFAULT_IDLE_EVICTION);
        param.excludedHosts = str(props, EXCLUDED_HOSTS_KEY, DEFAULT_EXCLUDED_HOSTS);
        param.zapAlertsEnabled = bool(props, ZAP_ALERTS_KEY, DEFAULT_ZAP_ALERTS);
        param.notificationsEnabled =
                bool(props, NOTIFICATIONS_KEY, DEFAULT_NOTIFICATIONS);
        param.predictiveHeadersEnabled =
                bool(props, PREDICTIVE_HEADERS_KEY, DEFAULT_PREDICTIVE_HEADERS);
        param.probeEnabled = bool(props, PROBE_ENABLED_KEY, DEFAULT_PROBE_ENABLED);
        param.probeAuto = bool(props, PROBE_AUTO_KEY, DEFAULT_PROBE_AUTO);
        String probeMethodValue = str(props, PROBE_METHOD_KEY, DEFAULT_PROBE_METHOD);
        param.probeMethod =
                "OPTIONS".equalsIgnoreCase(probeMethodValue)
                                || "GET".equalsIgnoreCase(probeMethodValue)
                        ? probeMethodValue.toUpperCase(java.util.Locale.ROOT)
                        : DEFAULT_PROBE_METHOD;
        param.probeRequests =
                Math.max(
                        1,
                        Math.min(
                                25,
                                intVal(props, PROBE_REQUESTS_KEY, DEFAULT_PROBE_REQUESTS)));
        param.probeIntervalMs =
                Math.max(
                        0L,
                        Math.min(
                                60_000L,
                                longVal(props, PROBE_INTERVAL_KEY, DEFAULT_PROBE_INTERVAL_MS)));
        param.probeAutoPace = bool(props, PROBE_AUTO_PACE_KEY, DEFAULT_PROBE_AUTO_PACE);
        param.initialDelayMs = longVal(props, INITIAL_DELAY_KEY, DEFAULT_INITIAL_DELAY);
        param.multiplier = doubleVal(props, MULTIPLIER_KEY, DEFAULT_MULTIPLIER);
        param.maxDelayMs = longVal(props, MAX_DELAY_KEY, DEFAULT_MAX_DELAY);
        param.minDelayMs = longVal(props, MIN_DELAY_KEY, DEFAULT_MIN_DELAY);
        param.successThreshold =
                intVal(props, SUCCESS_THRESHOLD_KEY, DEFAULT_SUCCESS_THRESHOLD);
        param.decayDivisor = doubleVal(props, DECAY_DIVISOR_KEY, DEFAULT_DECAY_DIVISOR);
        param.honorRetryAfter =
                bool(props, HONOR_RETRY_AFTER_KEY, DEFAULT_HONOR_RETRY_AFTER);
        param.retryAfterMultiplier =
                doubleVal(
                        props, RETRY_AFTER_MULTIPLIER_KEY, DEFAULT_RETRY_AFTER_MULTIPLIER);
        param.cooldownCapMs = longVal(props, COOLDOWN_CAP_KEY, DEFAULT_COOLDOWN_CAP);
        param.fallbackCooldownMs =
                longVal(props, FALLBACK_COOLDOWN_KEY, DEFAULT_FALLBACK_COOLDOWN);
        param.jitterPercent = intVal(props, JITTER_PERCENT_KEY, DEFAULT_JITTER_PERCENT);
        param.tagHistory = bool(props, TAG_HISTORY_KEY, DEFAULT_TAG_HISTORY);
        param.profile = str(props, PROFILE_KEY, DEFAULT_PROFILE);
        return param;
    }

    private static String str(Properties props, String key, String fallback) {
        String value = props.getProperty(key);
        return value == null ? fallback : value.trim();
    }

    private static boolean bool(Properties props, String key, boolean fallback) {
        String value = props.getProperty(key);
        if (value == null) {
            return fallback;
        }
        String trimmed = value.trim().toLowerCase(java.util.Locale.ROOT);
        if ("true".equals(trimmed)) {
            return true;
        }
        if ("false".equals(trimmed)) {
            return false;
        }
        return fallback;
    }

    private static long longVal(Properties props, String key, long fallback) {
        try {
            return Long.parseLong(str(props, key, Long.toString(fallback)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int intVal(Properties props, String key, int fallback) {
        try {
            return Integer.parseInt(str(props, key, Integer.toString(fallback)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static double doubleVal(Properties props, String key, double fallback) {
        try {
            return Double.parseDouble(str(props, key, Double.toString(fallback)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private void persist(String key, Object value) {
        Configuration config = getConfig();
        if (config != null) {
            config.setProperty(key, value);
        }
    }
}
