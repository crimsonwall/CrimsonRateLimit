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

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.ui.UiTheme;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Optional ZAP informational alert integration. When enabled, a rate-limit signal raises an
 * informational alert tied to the triggering message/history entry (with per-host
 * deduplication so repeated signals do not flood the Alerts tab).
 */
public final class CrimsonAlertHelper {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonAlertHelper.class);

    /** Stable ZAP plugin ID for CrimsonRateLimit alerts. */
    public static final int PLUGIN_ID = 60400;

    /** Stable alert reference used for report grouping (must start with the plugin id). */
    public static final String ALERT_REF = PLUGIN_ID + "-1";

    private static final long DEDUPE_INTERVAL_MS = 60_000L;
    private static final Map<String, Long> LAST_ALERT_AT = new ConcurrentHashMap<>();

    private CrimsonAlertHelper() {}

    /** Clears per-host alert deduplication state (used by tests and resets). */
    public static void resetDeduplication() {
        LAST_ALERT_AT.clear();
    }

    /**
     * Raises an informational alert for a rate-limit signal when alerts are enabled and the host
     * has not alerted within the deduplication interval.
     *
     * @param msg the triggering message
     * @param signal the classified rate-limit signal
     * @param snapshot the host snapshot after the signal
     * @param host the host key
     * @param enabled whether ZAP alerts are enabled in configuration
     */
    public static void maybeRaise(
            HttpMessage msg,
            RateLimitSignal signal,
            HostState.HostSnapshot snapshot,
            String host,
            boolean enabled) {
        if (!enabled || msg == null || signal == null || !signal.rateLimited() || host == null) {
            return;
        }
        long now = System.currentTimeMillis();
        Long previous = LAST_ALERT_AT.get(host);
        if (previous != null && now - previous < DEDUPE_INTERVAL_MS) {
            return;
        }
        LAST_ALERT_AT.put(host, now);
        try {
            ExtensionAlert extAlert =
                    Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
            if (extAlert == null) {
                LOGGER.debug("ExtensionAlert unavailable; skipping rate-limit alert for {}", host);
                return;
            }
            Alert alert = buildAlert(msg, signal, snapshot, host);
            extAlert.alertFound(alert, msg.getHistoryRef());
            LOGGER.debug("Raised informational rate-limit alert for {}", host);
        } catch (Throwable t) {
            LOGGER.debug("Could not raise rate-limit alert for {}: {}", host, t.getMessage());
        }
    }

    /**
     * Builds the informational alert for a rate-limit signal. Public/static so it can be tested
     * without a running ZAP alert subsystem.
     *
     * @param msg the triggering message
     * @param signal the classified signal
     * @param snapshot the host snapshot after the signal
     * @param host the host key
     * @return the alert
     */
    public static Alert buildAlert(
            HttpMessage msg,
            RateLimitSignal signal,
            HostState.HostSnapshot snapshot,
            String host) {
        String name = Constant.messages.getString("crimsonratelimit.alert.name");
        Alert alert = new Alert(PLUGIN_ID, Alert.RISK_INFO, Alert.CONFIDENCE_MEDIUM, name);
        alert.setAlertRef(ALERT_REF);
        String vendor = signal.vendor() == null || signal.vendor().isEmpty()
                ? Constant.messages.getString("crimsonratelimit.panel.details.unknown")
                : signal.vendor();
        long delayMs = snapshot != null ? snapshot.currentDelayMs() : 0L;
        long cooldownMs = snapshot != null ? snapshot.cooldownRemainingMs() : 0L;
        int streak = snapshot != null ? snapshot.successStreak() : 0;
        alert.setDescription(
                Constant.messages.getString(
                        "crimsonratelimit.alert.desc",
                        host,
                        signal.statusCode(),
                        vendor,
                        UiTheme.formatDuration(signal.retryAfterMillis()),
                        UiTheme.formatDuration(delayMs),
                        UiTheme.formatCooldown(cooldownMs)));
        alert.setSolution(Constant.messages.getString("crimsonratelimit.alert.solution"));
        alert.setReference("https://github.com/crimsonwall/crimsonratelimit");
        alert.setUri(safeUri(msg, host));
        alert.setMessage(msg);
        alert.setEvidence("HTTP " + signal.statusCode());
        alert.setOtherInfo(
                Constant.messages.getString(
                        "crimsonratelimit.alert.otherInfo",
                        host,
                        signal.statusCode(),
                        vendor,
                        UiTheme.formatDuration(signal.retryAfterMillis()),
                        UiTheme.formatDuration(delayMs),
                        UiTheme.formatCooldown(cooldownMs),
                        streak));
        alert.setTags(
                Map.of(
                        "crimsonratelimit",
                        "rate-limit",
                        "host",
                        host,
                        "vendor",
                        vendor));
        return alert;
    }

    private static String safeUri(HttpMessage msg, String host) {
        try {
            if (msg.getRequestHeader() != null && msg.getRequestHeader().getURI() != null) {
                return msg.getRequestHeader().getURI().toString();
            }
        } catch (RuntimeException e) {
            // Fall through to host-based URI.
        }
        return "https://" + host + "/";
    }
}
