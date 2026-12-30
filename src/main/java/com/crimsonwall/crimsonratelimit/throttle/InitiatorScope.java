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

import org.parosproxy.paros.network.HttpSender;

/**
 * Maps ZAP {@link HttpSender} initiator identifiers onto the throttle-target and detection
 * groups exposed in the options screen.
 *
 * <p>Detection can observe every initiator (configurable for manual/proxy traffic). Pacing is
 * scoped: scanners and spiders on by default; manual requests, proxied traffic and BeanShell
 * scripts are opt-in; authentication/updates/OAST traffic is intentionally not paced because
 * delaying session verification or update checks can break scans. Observe-only mode disables
 * pacing entirely while keeping detection and history tagging active.
 */
public final class InitiatorScope {

    /**
     * Synthetic initiator id used by the opt-in active preflight probe. It is not associated
     * with any ZAP component constant so it never collides with scanner/spider pacing.
     */
    public static final int PROBE_INITIATOR = 0x43524C50;

    private InitiatorScope() {
        // Static utility class.
    }

    /**
     * Returns whether requests with the given initiator should be paced.
     *
     * @param policy the active policy
     * @param initiator the ZAP initiator identifier
     * @return {@code true} when requests on this initiator must wait for a send slot
     */
    public static boolean shouldThrottle(ThrottlePolicy policy, int initiator) {
        return policy != null && !policy.observeOnly && countsForRecovery(policy, initiator);
    }

    /**
     * Returns whether a good response on this initiator lowers the delay. Observe-only mode does
     * not pace, but it must still show the recovery.
     *
     * @param policy the active policy
     * @param initiator the ZAP initiator identifier
     * @return {@code true} when the initiator is in a paced group
     */
    public static boolean countsForRecovery(ThrottlePolicy policy, int initiator) {
        if (policy == null) {
            return false;
        }
        if (policy.throttleScanners && isScanner(initiator)) {
            return true;
        }
        if (policy.throttleSpiders && isSpider(initiator)) {
            return true;
        }
        return policy.throttleManualAndProxy && isManualOrProxy(initiator);
    }

    /**
     * Returns whether responses from the given initiator should be observed for detection.
     *
     * @param policy the active policy
     * @param initiator the ZAP initiator identifier
     * @return {@code true} when detection should classify responses from this initiator
     */
    public static boolean shouldDetect(ThrottlePolicy policy, int initiator) {
        if (policy == null) {
            return false;
        }
        if (!policy.detectManualAndProxy && isManualOrProxy(initiator)) {
            return false;
        }
        return true;
    }

    /**
     * Returns whether the initiator belongs to the scanner group: active scan, fuzzer, forced
     * browse, token generator, param digger, access-control scanner and WebSocket traffic.
     *
     * @param initiator the ZAP initiator identifier
     * @return {@code true} for scanner initiators
     */
    public static boolean isScanner(int initiator) {
        return initiator == HttpSender.ACTIVE_SCANNER_INITIATOR
                || initiator == HttpSender.FUZZER_INITIATOR
                || initiator == HttpSender.FORCED_BROWSE_INITIATOR
                || initiator == HttpSender.TOKEN_GENERATOR_INITIATOR
                || initiator == HttpSender.PARAM_DIGGER_INITIATOR
                || initiator == HttpSender.ACCESS_CONTROL_SCANNER_INITIATOR
                || initiator == HttpSender.WEB_SOCKET_INITIATOR;
    }

    /**
     * Returns whether the initiator belongs to the spider group: classic spider, AJAX spider, and
     * the client (browser-based) spider.
     *
     * @param initiator the ZAP initiator identifier
     * @return {@code true} for spider initiators
     */
    public static boolean isSpider(int initiator) {
        return initiator == HttpSender.SPIDER_INITIATOR
                || initiator == HttpSender.AJAX_SPIDER_INITIATOR
                || initiator == HttpSender.CLIENT_SPIDER_INITIATOR;
    }

    /**
     * Returns whether the initiator is user-driven traffic: manual requests, proxied browsing,
     * and BeanShell scripts.
     *
     * @param initiator the ZAP initiator identifier
     * @return {@code true} for manual/proxy initiators
     */
    public static boolean isManualOrProxy(int initiator) {
        return initiator == HttpSender.MANUAL_REQUEST_INITIATOR
                || initiator == HttpSender.PROXY_INITIATOR
                || initiator == HttpSender.BEAN_SHELL_INITIATOR;
    }

    /**
     * Returns whether the initiator is intentionally excluded from pacing (authentication,
     * update checks and OAST callbacks).
     *
     * @param initiator the ZAP initiator identifier
     * @return {@code true} for excluded infrastructure initiators
     */
    @SuppressWarnings("deprecation")
    public static boolean isExcludedInfrastructure(int initiator) {
        return initiator == HttpSender.AUTHENTICATION_INITIATOR
                || initiator == HttpSender.AUTHENTICATION_HELPER_INITIATOR
                || initiator == HttpSender.AUTHENTICATION_POLL_INITIATOR
                || initiator == HttpSender.CHECK_FOR_UPDATES_INITIATOR
                || initiator == HttpSender.OAST_INITIATOR;
    }
}
