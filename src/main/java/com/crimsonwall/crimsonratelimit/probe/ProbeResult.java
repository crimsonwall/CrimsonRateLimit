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
package com.crimsonwall.crimsonratelimit.probe;

/**
 * Result of an explicit active preflight probe against one URL/host.
 *
 * @param url probed URL
 * @param host normalized host key (host:port)
 * @param method HTTP method used
 * @param attempts number of requests sent
 * @param maxAttempts configured request budget
 * @param rateLimited whether a rate-limit signal or exhausted quota was observed
 * @param firstSignalAttempt 1-based attempt that hit a signal (0 when none)
 * @param lastStatusCode last HTTP status observed (0 when none)
 * @param retryAfterMs Retry-After observed in milliseconds (-1 when absent)
 * @param limit advertised total quota (-1 when unknown)
 * @param remaining advertised remaining quota (-1 when unknown)
 * @param resetMillis advertised/predicted reset time in milliseconds (-1 when unknown)
 * @param suggestedDelayMs learned/suggested pacing delay in milliseconds (0 when none)
 * @param cooldownMs suggested cooldown in milliseconds (0 when none)
 * @param elapsedMs elapsed probe time in milliseconds
 * @param error technical error message when the probe could not complete, otherwise null
 */
public record ProbeResult(
        String url,
        String host,
        String method,
        int attempts,
        int maxAttempts,
        boolean rateLimited,
        int firstSignalAttempt,
        int lastStatusCode,
        long retryAfterMs,
        long limit,
        long remaining,
        long resetMillis,
        long suggestedDelayMs,
        long cooldownMs,
        long elapsedMs,
        String error) {

    /**
     * Returns whether any rate-limit/budget information was discovered.
     *
     * @return {@code true} when throttling or low quota was detected
     */
    public boolean throttlingDetected() {
        return rateLimited || suggestedDelayMs > 0 || (remaining == 0 && remaining != -1);
    }
}
