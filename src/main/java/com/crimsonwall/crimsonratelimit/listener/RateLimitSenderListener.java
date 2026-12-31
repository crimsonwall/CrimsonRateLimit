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
package com.crimsonwall.crimsonratelimit.listener;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.alert.CrimsonAlertHelper;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.RateLimitHeaders;
import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.detect.ResponseClassifier;
import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.probe.PreflightProbeService;
import com.crimsonwall.crimsonratelimit.throttle.InitiatorScope;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.awt.EventQueue;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpSenderListener;

/**
 * Bridges ZAP's {@link HttpSender} to the throttling engine.
 *
 * <p>{@link #onHttpRequestSend} reserves a send slot for in-scope initiators and sleeps in short,
 * re-validating slices until the reserved slot is due. That sleep <em>is</em> the throttle. If a
 * new signal/cooldown, policy change, pause, reset or disable invalidates the reservation, the
 * listener re-evaluates instead of sending with a stale wait. {@link #onHttpResponseReceive}
 * classifies responses from every initiator (subject to the detect-manual/proxy option), tags
 * rate-limited history entries when enabled, and communicates the request send time so in-flight
 * responses cannot multiply a burst or cancel a cooldown.
 */
public class RateLimitSenderListener implements HttpSenderListener {

    private static final Logger LOGGER = LogManager.getLogger(RateLimitSenderListener.class);

    /** Tag added to rate-limited history entries when history tagging is enabled. */
    public static final String HISTORY_TAG = "CrimsonRateLimit";

    /** Listener order among ZAP's HttpSender listeners (lower runs earlier). */
    private static final int LISTENER_ORDER = 10;

    /** Maximum sleep slice so state changes/disable/reset are observed promptly. */
    private static final long WAIT_SLICE_MS = 200L;

    private final ExtensionCrimsonRateLimit extension;

    /**
     * Remembers the request send context for the synchronous response callback on the same
     * sender thread.
     */
    private static final class SendContext {
        final String host;
        final long sentAt;

        SendContext(String host, long sentAt) {
            this.host = host;
            this.sentAt = sentAt;
        }
    }

    private final ThreadLocal<SendContext> sendContext = new ThreadLocal<>();

    // Each counter grows when its waiting threads must stop waiting.
    private final AtomicLong scannerReleases = new AtomicLong();
    private final AtomicLong spiderReleases = new AtomicLong();

    /** Releases the threads of a stopped active scan. */
    public void releaseScannerWaits() {
        scannerReleases.incrementAndGet();
    }

    /** Releases the threads of a stopped spider scan. */
    public void releaseSpiderWaits() {
        spiderReleases.incrementAndGet();
    }

    private long releaseCount(int initiator) {
        if (initiator == HttpSender.ACTIVE_SCANNER_INITIATOR) {
            return scannerReleases.get();
        }
        return initiator == HttpSender.SPIDER_INITIATOR ? spiderReleases.get() : 0L;
    }

    /**
     * Creates the listener.
     *
     * @param extension the parent extension
     */
    public RateLimitSenderListener(ExtensionCrimsonRateLimit extension) {
        this.extension = extension;
    }

    @Override
    public int getListenerOrder() {
        return LISTENER_ORDER;
    }

    @Override
    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
        if (msg == null) {
            return;
        }
        String host = extension.hostKey(msg);
        RateLimitEngine engine = extension.getEngine();
        try {
            pace(msg, initiator, engine, host);
        } finally {
            // Take the send time after the wait. A time from before the wait looks stale.
            // Set it last, because a probe request can replace the thread-local value.
            long sentAt =
                    engine != null ? engine.currentTimeMillis() : System.currentTimeMillis();
            sendContext.set(new SendContext(host, sentAt));
        }
    }

    // Safe mode ends the waits of attack traffic only. Proxied browsing keeps its pacing.
    private boolean isStoppedBySafeMode(int initiator) {
        return (initiator == HttpSender.ACTIVE_SCANNER_INITIATOR
                        || initiator == HttpSender.SPIDER_INITIATOR)
                && extension.getZapMode() == Control.Mode.safe;
    }

    /** Waits until the request can be sent. */
    private void pace(HttpMessage msg, int initiator, RateLimitEngine engine, String host) {
        if (!extension.isThrottlingEnabled() || msg.getRequestHeader() == null) {
            return;
        }
        if (engine == null || ExtensionCrimsonRateLimit.UNKNOWN_HOST.equals(host)) {
            return;
        }
        ThrottlePolicy policy = engine.getPolicy();
        if (policy == null
                || !InitiatorScope.shouldThrottle(policy, initiator)
                || policy.isHostExcluded(host)) {
            return;
        }
        if (policy.onlyInScope && !extension.isInScope(msg)) {
            return;
        }

        // Optional opt-in preflight probing before the first automated request to a host.
        PreflightProbeService probeService = extension.getProbeService();
        if (probeService != null) {
            probeService.maybeAutoProbe(msg, host, policy, initiator);
        }

        RateLimitEngine.SlotReservation reservation = null;
        long deadline = 0L;
        long releases = releaseCount(initiator);
        while (true) {
            // A stopped scan or Safe mode ends the wait. A listener cannot cancel the request.
            if (releaseCount(initiator) != releases || isStoppedBySafeMode(initiator)) {
                return;
            }
            policy = engine.getPolicy();
            if (!extension.isThrottlingEnabled()
                    || policy == null
                    || !InitiatorScope.shouldThrottle(policy, initiator)
                    || policy.isHostExcluded(host)
                    || (policy.onlyInScope && !extension.isInScope(msg))) {
                return;
            }
            if (reservation == null) {
                reservation = engine.reserveSlotToken(host);
                if (reservation.waitMs() <= 0) {
                    return;
                }
                deadline = engine.currentTimeMillis() + reservation.waitMs();
                if (LOGGER.isDebugEnabled()) {
                    LOGGER.debug(
                            "Pacing {} for initiator {}: waiting {} ms",
                            host,
                            initiator,
                            reservation.waitMs());
                }
            }

            long remaining = deadline - engine.currentTimeMillis();
            if (remaining <= 0) {
                return;
            }
            engine.awaitReservationChange(host, reservation, Math.min(remaining, WAIT_SLICE_MS));
            if (Thread.currentThread().isInterrupted()) {
                // A cancelled scan interrupted the sender thread; let the request proceed.
                LOGGER.debug("Pacing wait interrupted");
                return;
            }
            if (!extension.isThrottlingEnabled()) {
                return;
            }
            if (!engine.isReservationValid(host, reservation)) {
                // State changed (new cooldown, decay, policy, pause, reset, exclusion): reserve
                // again instead of sleeping on a stale deadline.
                reservation = null;
            }
        }
    }

    @Override
    public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
        SendContext context = sendContext.get();
        sendContext.remove();
        if (msg == null || msg.getResponseHeader() == null) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine == null) {
            return;
        }
        ThrottlePolicy policy = engine.getPolicy();
        if (policy == null) {
            return;
        }
        if (!InitiatorScope.shouldDetect(policy, initiator)) {
            return;
        }

        String host = extension.hostKey(msg);
        if (ExtensionCrimsonRateLimit.UNKNOWN_HOST.equals(host)
                || policy.isHostExcluded(host)) {
            return;
        }
        long now = engine.currentTimeMillis();
        long sentAt = context != null && host.equals(context.host) ? context.sentAt : now;

        String body = bodyForRules(msg, policy);
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        msg.getResponseHeader(),
                        policy.triggerRules,
                        now,
                        body,
                        policy.triggerOnRetryAfter,
                        policy.triggerOnRateLimitHeaders);

        boolean successEligible = InitiatorScope.countsForRecovery(policy, initiator);
        engine.onResponse(host, signal, sentAt, successEligible);

        if (policy.predictiveHeadersEnabled
                && extension.isThrottlingEnabled()
                && !policy.isHostExcluded(host)
                && signal.outcome() != RateLimitSignal.Outcome.NEUTRAL) {
            RateLimitHeaders.QuotaInfo quota =
                    RateLimitHeaders.parse(msg.getResponseHeader(), now);
            if (quota != null && quota.remaining() >= 0) {
                engine.onQuotaHint(
                        host, quota.limit(), quota.remaining(), quota.resetMillis());
            }
        }

        boolean isProbe = initiator == InitiatorScope.PROBE_INITIATOR;
        if (!isProbe && msg.getHistoryRef() != null) {
            engine.noteHistoryReference(host, msg.getHistoryRef().getHistoryId());
        }

        CrimsonRateLimitParam config = extension.getParam();
        if (!isProbe
                && signal.rateLimited()
                && extension.isThrottlingEnabled()
                && config != null) {
            if (config.isTagHistory()) {
                tagHistory(msg, host, true);
            }
            if (config.isZapAlertsEnabled()) {
                CrimsonAlertHelper.maybeRaise(
                        msg, signal, engine.snapshot(host), host, true);
            }
        }
    }

    private static String bodyForRules(HttpMessage msg, ThrottlePolicy policy) {
        boolean needsBody = false;
        for (TriggerRule rule : policy.triggerRules) {
            if (rule.needsBody()) {
                needsBody = true;
                break;
            }
        }
        if (!needsBody) {
            return null;
        }
        try {
            String body = msg.getResponseBody().toString();
            if (body != null
                    && body.length() > ResponseClassifier.MAX_BODY_INSPECTION_CHARS) {
                return body.substring(0, ResponseClassifier.MAX_BODY_INSPECTION_CHARS);
            }
            return body;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private void tagHistory(HttpMessage msg, String host, boolean allowDeferredRetry) {
        try {
            if (msg.getHistoryRef() != null) {
                if (!msg.getHistoryRef().getTags().contains(HISTORY_TAG)) {
                    msg.getHistoryRef().addTag(HISTORY_TAG);
                }
                RateLimitEngine engine = extension.getEngine();
                if (engine != null) {
                    engine.noteHistoryReference(host, msg.getHistoryRef().getHistoryId());
                }
                return;
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Could not tag history entry", e);
            return;
        }
        if (allowDeferredRetry) {
            // Some ZAP components attach the history reference just after the response
            // listener runs; retry once on the EDT so the tag is not lost for scan traffic.
            EventQueue.invokeLater(() -> tagHistory(msg, host, false));
        }
    }

}
