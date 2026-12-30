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

/**
 * A bounded, immutable record of a significant throttling state transition for diagnostics, the
 * host details dialog and the ZAP API event view.
 *
 * @param timestamp epoch milliseconds when the event occurred
 * @param host the host key involved, or "*" for global events
 * @param type the transition type
 * @param statusCode HTTP status code associated with a signal event (0 otherwise)
 * @param retryAfterMs parsed Retry-After associated with a signal (-1 otherwise)
 * @param vendor identified vendor ("" when none)
 * @param delayMs adaptive delay after the event (0 when not applicable)
 * @param cooldownRemainingMs cooldown remaining after the event (0 when none)
 * @param detail human-readable detail text
 */
public record EngineEvent(
        long timestamp,
        String host,
        Type type,
        int statusCode,
        long retryAfterMs,
        String vendor,
        long delayMs,
        long cooldownRemainingMs,
        String detail) {

    /** Event kinds recorded by the engine. */
    public enum Type {
        /** First signal armed the host. */
        ARMED,
        /** Cooldown was started or extended. */
        COOLDOWN,
        /** A coalesced or repeated signal was observed. */
        SIGNAL,
        /** Delay decayed one step after a success streak. */
        DECAY,
        /** Host returned to full speed. */
        DISARM,
        /** Operator reset one host. */
        RESET,
        /** All host state was cleared. */
        CLEAR,
        /** Pacing paused for a host. */
        PAUSED,
        /** Pacing resumed for a host. */
        RESUMED,
        /** Host removed because it was added to the exclusion list. */
        EXCLUDED,
        /** Host state evicted after being idle. */
        EVICTED,
        /** Policy/configuration changed. */
        POLICY,
        /** Operator forced a delay/cooldown override for a host. */
        OVERRIDE,
        /** Predictive pacing applied from rate-limit budget headers. */
        QUOTA
    }

    /**
     * Creates a simple event with no HTTP signal metadata.
     *
     * @param timestamp epoch milliseconds
     * @param host host key or "*"
     * @param type event type
     * @param detail detail text
     * @return the event
     */
    public static EngineEvent simple(long timestamp, String host, Type type, String detail) {
        return new EngineEvent(timestamp, host, type, 0, -1L, "", 0L, 0L, detail);
    }
}
