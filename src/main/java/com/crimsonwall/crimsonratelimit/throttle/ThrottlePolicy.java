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
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Immutable snapshot of the rate-limit timing and detection configuration.
 *
 * <p>The engine reads a single {@code ThrottlePolicy} instance for every decision so that options
 * changes take effect atomically. Values are clamped at build time so a policy is always
 * internally consistent regardless of what was typed into the options screen or hand-edited into
 * {@code config.xml}.
 */
public final class ThrottlePolicy {

    /** Status codes whose responses are treated as rate-limit signals (derived from rules). */
    public final Set<Integer> triggerCodes;

    /** Ordered trigger rules (status + optional header/body predicates). */
    public final List<TriggerRule> triggerRules;

    /** Whether scanner initiators are paced. */
    public final boolean throttleScanners;

    /** Whether spider initiators are paced. */
    public final boolean throttleSpiders;

    /** Whether manual requests and proxied browser traffic are paced (default off). */
    public final boolean throttleManualAndProxy;

    /** Whether manual/proxy responses are observed for detection (default on). */
    public final boolean detectManualAndProxy;

    /** Restrict pacing to requests whose URL is inside the current ZAP scope. */
    public final boolean onlyInScope;

    /** Observe/tag only: never pace requests. */
    public final boolean observeOnly;

    /** Treat a usable Retry-After on a 4xx/5xx response as a signal even if code not matched. */
    public final boolean triggerOnRetryAfter;

    /** Treat RateLimit-Remaining: 0 / X-RateLimit-Remaining: 0 as a proactive signal. */
    public final boolean triggerOnRateLimitHeaders;

    /** Opt-in predictive pacing from RateLimit / X-RateLimit remaining/reset budget headers. */
    public final boolean predictiveHeadersEnabled;

    /** Spacing applied when a host is first armed, in milliseconds. */
    public final long initialDelayMs;

    /** Multiplier applied to the current delay on each further rate-limit signal (&gt; 1.0). */
    public final double multiplier;

    /** Upper bound for the adaptive delay, in milliseconds (protects against phantom 429s). */
    public final long maxDelayMs;

    /** Delay floor; decaying below this disarms the host completely, in milliseconds. */
    public final long minDelayMs;

    /** Consecutive clean responses required before the delay decays one step. */
    public final int successThreshold;

    /** Divisor applied to the delay on each decay step (&gt; 1.0, smaller = stickier). */
    public final double decayDivisor;

    /** Whether a {@code Retry-After} header on a rate-limit response starts a hard cooldown. */
    public final boolean honorRetryAfter;

    /** Multiplier applied to the {@code Retry-After} value before clamping. */
    public final double retryAfterMultiplier;

    /** Upper bound for any cooldown window, in milliseconds. */
    public final long cooldownCapMs;

    /** Cooldown used when a rate-limit response carries no usable {@code Retry-After}. */
    public final long fallbackCooldownMs;

    /** Jitter applied to each spacing reservation, in percent of the current delay. */
    public final int jitterPercent;

    /** Idle period after which a host state is relaxed/evicted, in milliseconds. */
    public final long idleEvictionMs;

    /** Hosts excluded from detection/pacing (exact host:port, hostname, or *.suffix). */
    public final Set<String> excludedHosts;

    private ThrottlePolicy(Builder b) {
        List<TriggerRule> rules = new ArrayList<>();
        if (b.triggerRules != null) {
            rules.addAll(b.triggerRules);
        }
        if (rules.isEmpty()) {
            Set<Integer> codes = sanitizeCodes(b.triggerCodes);
            for (Integer code : codes) {
                rules.add(TriggerRule.status(code));
            }
        }
        if (rules.isEmpty()) {
            rules.add(TriggerRule.status(429));
        }
        this.triggerRules = List.copyOf(rules);
        Set<Integer> codes = new LinkedHashSet<>();
        for (TriggerRule rule : this.triggerRules) {
            codes.add(rule.statusCode());
        }
        this.triggerCodes = Set.copyOf(codes);

        this.throttleScanners = b.throttleScanners;
        this.throttleSpiders = b.throttleSpiders;
        this.throttleManualAndProxy = b.throttleManualAndProxy;
        this.detectManualAndProxy = b.detectManualAndProxy;
        this.onlyInScope = b.onlyInScope;
        this.observeOnly = b.observeOnly;
        this.triggerOnRetryAfter = b.triggerOnRetryAfter;
        this.triggerOnRateLimitHeaders = b.triggerOnRateLimitHeaders;
        this.predictiveHeadersEnabled = b.predictiveHeadersEnabled;

        long max = Math.max(1L, b.maxDelayMs);
        this.initialDelayMs = clamp(b.initialDelayMs, 1, max);
        this.maxDelayMs = Math.max(this.initialDelayMs, max);
        this.multiplier = Math.max(1.0d, b.multiplier);
        this.minDelayMs = clamp(b.minDelayMs, 1, Math.max(1L, this.initialDelayMs - 1L));
        this.successThreshold = Math.max(1, b.successThreshold);
        this.decayDivisor = Math.max(1.0d, b.decayDivisor);
        this.honorRetryAfter = b.honorRetryAfter;
        this.retryAfterMultiplier = Math.max(0.0d, b.retryAfterMultiplier);
        this.cooldownCapMs = Math.max(0, b.cooldownCapMs);
        this.fallbackCooldownMs = clamp(b.fallbackCooldownMs, 0, this.cooldownCapMs);
        this.jitterPercent = (int) clamp(b.jitterPercent, 0, 90);
        this.idleEvictionMs = Math.max(60_000L, b.idleEvictionMs);
        Set<String> excluded = new LinkedHashSet<>();
        if (b.excludedHosts != null) {
            for (String value : b.excludedHosts) {
                if (value != null) {
                    String normalized = value.trim().toLowerCase(java.util.Locale.ROOT);
                    if (!normalized.isEmpty()) {
                        excluded.add(normalized);
                    }
                }
            }
        }
        this.excludedHosts = Set.copyOf(excluded);
    }

    /**
     * Returns whether a host key is excluded from detection/pacing. Entries may be an exact
     * {@code host:port}, a hostname (applies to any port), or a wildcard suffix such as
     * {@code *.example.com}.
     *
     * @param hostKey the host key (host:port)
     * @return {@code true} when the host is excluded
     */
    public boolean isHostExcluded(String hostKey) {
        if (excludedHosts.isEmpty() || hostKey == null) {
            return false;
        }
        String key = hostKey.trim().toLowerCase(java.util.Locale.ROOT);
        String hostOnly = stripPort(key);
        if (excludedHosts.contains(key) || excludedHosts.contains(hostOnly)) {
            return true;
        }
        for (String pattern : excludedHosts) {
            if (pattern.startsWith("*.")) {
                String suffix = pattern.substring(1);
                if (key.endsWith(suffix) || hostOnly.endsWith(suffix)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String stripPort(String key) {
        if (key.startsWith("[")) {
            int end = key.indexOf(']');
            if (end > 0) {
                return key.substring(0, end + 1);
            }
        }
        int colon = key.lastIndexOf(':');
        if (colon > 0 && key.indexOf(':') == colon) {
            return key.substring(0, colon);
        }
        return key;
    }

    private static Set<Integer> sanitizeCodes(Set<Integer> codes) {
        Set<Integer> result = new LinkedHashSet<>();
        if (codes != null) {
            for (Integer code : codes) {
                if (code != null && code >= 100 && code <= 599) {
                    result.add(code);
                }
            }
        }
        return result;
    }

    private static long clamp(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }

    /**
     * Clamps a raw delay value into the policy's {@code [minDelayMs, maxDelayMs]} range.
     *
     * @param delayMs the raw delay
     * @return the clamped delay
     */
    public long clampDelay(long delayMs) {
        return clamp(delayMs, minDelayMs, maxDelayMs);
    }

    /**
     * Returns whether the given response status code is a rate-limit signal under this policy.
     *
     * @param statusCode the HTTP response status code
     * @return {@code true} if the code is covered by a rule
     */
    public boolean isTriggerCode(int statusCode) {
        return triggerCodes.contains(statusCode);
    }

    /**
     * Returns a human-readable summary for logging.
     *
     * @return the summary string
     */
    @Override
    public String toString() {
        return "ThrottlePolicy[rules="
                + triggerRules
                + ", initial="
                + initialDelayMs
                + "ms, mult="
                + multiplier
                + ", max="
                + maxDelayMs
                + "ms, min="
                + minDelayMs
                + "ms, threshold="
                + successThreshold
                + ", decay="
                + decayDivisor
                + ", retryAfter="
                + honorRetryAfter
                + "x"
                + retryAfterMultiplier
                + ", cooldownCap="
                + cooldownCapMs
                + "ms, fallback="
                + fallbackCooldownMs
                + "ms, jitter="
                + jitterPercent
                + "%, observeOnly="
                + observeOnly
                + ", detectManualAndProxy="
                + detectManualAndProxy
                + ", onlyInScope="
                + onlyInScope
                + ", triggerOnRetryAfter="
                + triggerOnRetryAfter
                + ", triggerOnRateLimitHeaders="
                + triggerOnRateLimitHeaders
                + ", predictiveHeadersEnabled="
                + predictiveHeadersEnabled
                + ", excludedHosts="
                + excludedHosts
                + "]";
    }

    /**
     * Builder for {@link ThrottlePolicy}. Defaults match the {@link Profiles#BALANCED} preset.
     */
    public static final class Builder {

        private Set<Integer> triggerCodes = Set.of(429);
        private List<TriggerRule> triggerRules;
        private boolean throttleScanners = true;
        private boolean throttleSpiders = true;
        private boolean throttleManualAndProxy = false;
        private boolean detectManualAndProxy = true;
        private boolean onlyInScope = false;
        private boolean observeOnly = false;
        private boolean triggerOnRetryAfter = true;
        private boolean triggerOnRateLimitHeaders = true;
        private boolean predictiveHeadersEnabled = false;
        private long initialDelayMs = 300;
        private double multiplier = 2.0d;
        private long maxDelayMs = 60_000;
        private long minDelayMs = 25;
        private int successThreshold = 5;
        private double decayDivisor = 2.0d;
        private boolean honorRetryAfter = true;
        private double retryAfterMultiplier = 1.0d;
        private long cooldownCapMs = 60_000;
        private long fallbackCooldownMs = 5_000;
        private int jitterPercent = 10;
        private long idleEvictionMs = 1_800_000;
        private Set<String> excludedHosts = Set.of();

        /** Creates a builder with Balanced defaults. */
        public Builder() {
            // Default field values above.
        }

        /**
         * Sets unconditional trigger status codes.
         *
         * @param codes the codes that signal rate limiting
         * @return this builder
         */
        public Builder triggerCodes(Set<Integer> codes) {
            this.triggerCodes = codes;
            this.triggerRules = null;
            return this;
        }

        /**
         * Sets conditional trigger rules.
         *
         * @param rules the rules; codes are derived from their status codes
         * @return this builder
         */
        public Builder triggerRules(Collection<TriggerRule> rules) {
            this.triggerRules = rules == null ? null : new ArrayList<>(rules);
            return this;
        }

        public Builder throttleScanners(boolean value) {
            this.throttleScanners = value;
            return this;
        }

        public Builder throttleSpiders(boolean value) {
            this.throttleSpiders = value;
            return this;
        }

        public Builder throttleManualAndProxy(boolean value) {
            this.throttleManualAndProxy = value;
            return this;
        }

        public Builder detectManualAndProxy(boolean value) {
            this.detectManualAndProxy = value;
            return this;
        }

        public Builder onlyInScope(boolean value) {
            this.onlyInScope = value;
            return this;
        }

        public Builder observeOnly(boolean value) {
            this.observeOnly = value;
            return this;
        }

        public Builder triggerOnRetryAfter(boolean value) {
            this.triggerOnRetryAfter = value;
            return this;
        }

        public Builder triggerOnRateLimitHeaders(boolean value) {
            this.triggerOnRateLimitHeaders = value;
            return this;
        }

        public Builder predictiveHeadersEnabled(boolean value) {
            this.predictiveHeadersEnabled = value;
            return this;
        }

        public Builder initialDelayMs(long value) {
            this.initialDelayMs = value;
            return this;
        }

        public Builder multiplier(double value) {
            this.multiplier = value;
            return this;
        }

        public Builder maxDelayMs(long value) {
            this.maxDelayMs = value;
            return this;
        }

        public Builder minDelayMs(long value) {
            this.minDelayMs = value;
            return this;
        }

        public Builder successThreshold(int value) {
            this.successThreshold = value;
            return this;
        }

        public Builder decayDivisor(double value) {
            this.decayDivisor = value;
            return this;
        }

        public Builder honorRetryAfter(boolean value) {
            this.honorRetryAfter = value;
            return this;
        }

        public Builder retryAfterMultiplier(double value) {
            this.retryAfterMultiplier = value;
            return this;
        }

        public Builder cooldownCapMs(long value) {
            this.cooldownCapMs = value;
            return this;
        }

        public Builder fallbackCooldownMs(long value) {
            this.fallbackCooldownMs = value;
            return this;
        }

        public Builder jitterPercent(int value) {
            this.jitterPercent = value;
            return this;
        }

        public Builder idleEvictionMs(long value) {
            this.idleEvictionMs = value;
            return this;
        }

        public Builder excludedHosts(Set<String> values) {
            this.excludedHosts = values;
            return this;
        }

        /**
         * Builds the immutable policy with clamped values.
         *
         * @return the policy
         */
        public ThrottlePolicy build() {
            return new ThrottlePolicy(this);
        }
    }
}
