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

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.RateLimitHeaders;
import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import com.crimsonwall.crimsonratelimit.detect.ResponseClassifier;
import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.throttle.InitiatorScope;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.ConnectionParam;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/**
 * Opt-in active preflight probing.
 *
 * <p>When explicitly enabled by the operator, sends a bounded, low-impact series of requests
 * (default: 6 HEAD requests, 200 ms apart) to discover rate limiting before a scan starts. The
 * probe stops immediately at the first signal/429/exhausted quota, honours scope/exclusions, and
 * can optionally apply learned pacing to the host. It is never enabled by default.
 */
public final class PreflightProbe {

    private static final Logger LOGGER = LogManager.getLogger(PreflightProbe.class);

    /** Executes one probe request (injectable for tests). */
    @FunctionalInterface
    public interface ProbeSender {
        /**
         * Sends the request and populates the response on the message.
         *
         * @param msg the request/response message
         * @throws Exception when the request cannot be sent or response parsed
         */
        void send(HttpMessage msg) throws Exception;
    }

    private PreflightProbe() {}

    /**
     * Runs a bounded preflight probe against a URL using ZAP's HttpSender.
     *
     * @param extension the parent extension
     * @param url the target URL (http/https)
     * @return the probe result (never null)
     */
    public static ProbeResult run(ExtensionCrimsonRateLimit extension, String url) {
        return run(extension, url, null);
    }

    /**
     * Runs a bounded preflight probe with an injectable sender.
     *
     * @param extension the parent extension
     * @param url the target URL (http/https)
     * @param customSender optional custom sender; null uses ZAP's HttpSender
     * @return the probe result (never null)
     */
    public static ProbeResult run(
            ExtensionCrimsonRateLimit extension, String url, ProbeSender customSender) {
        long startedAt = System.currentTimeMillis();
        CrimsonRateLimitParam param = extension != null ? extension.getParam() : null;
        RateLimitEngine engine = extension != null ? extension.getEngine() : null;
        if (param == null || engine == null) {
            return errorResult(url, "", "", 0, 1, startedAt, "Extension not available");
        }
        String method = param.getProbeMethod();
        int maxAttempts = Math.max(1, Math.min(25, param.getProbeRequests()));
        if (!param.isProbeEnabled()) {
            return errorResult(url, "", method, 0, maxAttempts, startedAt, "Probing is disabled");
        }
        if (!extension.isThrottlingEnabled()) {
            return errorResult(
                    url, "", method, 0, maxAttempts, startedAt, "Throttling is disabled");
        }
        Control.Mode mode = extension.getZapMode();
        if (mode == Control.Mode.safe) {
            return errorResult(url, "", method, 0, maxAttempts, startedAt, "ZAP is in Safe mode");
        }

        URI uri;
        try {
            uri = new URI(url == null ? "" : url.trim());
        } catch (URISyntaxException e) {
            return errorResult(url, "", method, 0, maxAttempts, startedAt, "Invalid URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme) || uri.getHost() == null) {
            return errorResult(url, "", method, 0, maxAttempts, startedAt, "Unsupported URL");
        }
        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            path = path + "?" + uri.getRawQuery();
        }
        String authority = uri.getHost();
        if (authority.contains(":") && !authority.startsWith("[")) {
            authority = "[" + authority + "]";
        }
        if (uri.getPort() != -1) {
            authority = authority + ":" + uri.getPort();
        }
        String normalizedUrl = scheme + "://" + authority + path;

        String hostKey = "";
        int attempts = 0;
        int firstSignalAttempt = 0;
        int lastStatusCode = 0;
        long retryAfterMs = -1L;
        long limit = -1L;
        long remaining = -1L;
        long resetMillis = -1L;
        long suggestedDelayMs = 0L;
        long cooldownMs = 0L;
        boolean rateLimited = false;
        String error = null;

        ProbeSender sender =
                customSender != null
                        ? customSender
                        : msg -> new HttpSender(InitiatorScope.PROBE_INITIATOR).sendAndReceive(msg);
        long interval = Math.max(0L, Math.min(60_000L, param.getProbeIntervalMs()));
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            if (!param.isProbeEnabled() || !extension.isThrottlingEnabled()) {
                break;
            }
            ThrottlePolicy policy = engine.getPolicy();
            if (policy == null) {
                break;
            }
            if (!hostKey.isEmpty() && policy.isHostExcluded(hostKey)) {
                error = "Host excluded";
                break;
            }
            if (attempt > 1 && interval > 0) {
                try {
                    Thread.sleep(interval);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    error = "Interrupted";
                    break;
                }
            }
            if (!param.isProbeEnabled() || !extension.isThrottlingEnabled()) {
                break;
            }
            policy = engine.getPolicy();
            if (policy == null) {
                break;
            }

            HttpMessage msg = new HttpMessage();
            try {
                String userAgent = defaultUserAgent();
                StringBuilder raw = new StringBuilder();
                raw.append(method)
                        .append(' ')
                        .append(normalizedUrl)
                        .append(" HTTP/1.1\r\nHost: ")
                        .append(authority)
                        .append("\r\nAccept: */*\r\nConnection: close\r\n");
                if (userAgent != null && !userAgent.isEmpty()) {
                    raw.append("User-Agent: ").append(userAgent).append("\r\n");
                }
                raw.append("\r\n");
                msg.setRequestHeader(raw.toString());
            } catch (Exception e) {
                error = "Could not build request";
                break;
            }

            String requestHost = extension.hostKey(msg);
            if (requestHost == null || requestHost.isEmpty()) {
                error = "Unknown host";
                break;
            }
            hostKey = requestHost;
            if (policy.isHostExcluded(hostKey)) {
                error = "Host excluded";
                break;
            }
            boolean needsScope =
                    policy.onlyInScope || extension.getZapMode() == Control.Mode.protect;
            if (extension.getZapMode() == Control.Mode.safe) {
                error = "ZAP is in Safe mode";
                break;
            }
            if (needsScope && !extension.isInScope(msg)) {
                error = "URL outside ZAP scope";
                break;
            }

            attempts = attempt;
            try {
                sender.send(msg);
            } catch (Exception e) {
                error = e.getMessage() == null ? "Request failed" : e.getMessage();
                break;
            }
            long now = System.currentTimeMillis();
            if (msg.getResponseHeader() == null) {
                error = "No response";
                break;
            }
            lastStatusCode = msg.getResponseHeader().getStatusCode();
            String body = bodyForRules(msg, policy);
            RateLimitSignal signal =
                    ResponseClassifier.classify(
                            msg.getResponseHeader(),
                            policy.triggerRules,
                            now,
                            body,
                            policy.triggerOnRetryAfter,
                            policy.triggerOnRateLimitHeaders);
            RateLimitHeaders.QuotaInfo quota =
                    RateLimitHeaders.parse(msg.getResponseHeader(), now);
            if (quota != null) {
                if (quota.limit() >= 0) {
                    limit = quota.limit();
                }
                if (quota.remaining() >= 0) {
                    remaining = quota.remaining();
                }
                if (quota.resetMillis() >= 0) {
                    resetMillis = quota.resetMillis();
                }
            }
            if (signal.retryAfterMillis() >= 0) {
                retryAfterMs = signal.retryAfterMillis();
            } else if (quota != null && quota.resetMillis() >= 0) {
                retryAfterMs = quota.resetMillis();
            }

            boolean hit =
                    signal.rateLimited()
                            || lastStatusCode == 429
                            || (quota != null && quota.remaining() == 0);
            if (hit) {
                rateLimited = true;
                firstSignalAttempt = attempt;
                HostState.HostSnapshot snapshot = engine.snapshot(hostKey);
                suggestedDelayMs =
                        snapshot != null && snapshot.currentDelayMs() > 0
                                ? snapshot.currentDelayMs()
                                : policy.clampDelay(policy.initialDelayMs);
                long rawCooldown =
                        retryAfterMs >= 0 ? retryAfterMs : policy.fallbackCooldownMs;
                cooldownMs =
                        policy.cooldownCapMs > 0
                                ? Math.min(Math.max(0L, rawCooldown), policy.cooldownCapMs)
                                : 0L;
                break;
            }

            // Even without a 429, a low advertised remaining quota can yield a proactive delay.
            if (quota != null && quota.remaining() > 0 && quota.resetMillis() > 0) {
                long lowThreshold =
                        quota.limit() > 0 ? Math.max(1L, quota.limit() / 5L) : 5L;
                if (quota.remaining() <= lowThreshold) {
                    long recommended =
                            Math.round(
                                    quota.resetMillis()
                                            / (double) quota.remaining()
                                            * 1.05d);
                    suggestedDelayMs =
                            Math.max(suggestedDelayMs, policy.clampDelay(recommended));
                }
            }
            if (quota != null && quota.remaining() == 0) {
                break;
            }
        }

        if (rateLimited && param.isProbeAutoPace() && !hostKey.isEmpty()) {
            engine.applyProbePacing(hostKey, suggestedDelayMs, cooldownMs);
            LOGGER.info(
                    "Preflight probe detected rate limiting on {}: attempt={}/{} status={} "
                            + "delay={}ms cooldown={}ms",
                    hostKey,
                    firstSignalAttempt,
                    maxAttempts,
                    lastStatusCode,
                    suggestedDelayMs,
                    cooldownMs);
        } else if (!rateLimited
                && suggestedDelayMs > 0
                && param.isProbeAutoPace()
                && !hostKey.isEmpty()) {
            engine.applyProbePacing(hostKey, suggestedDelayMs, 0L);
            LOGGER.info(
                    "Preflight probe learned low quota on {}: remaining={} delay={}ms",
                    hostKey,
                    remaining,
                    suggestedDelayMs);
        }

        ProbeResult result =
                new ProbeResult(
                        normalizedUrl,
                        hostKey,
                        method,
                        attempts,
                        maxAttempts,
                        rateLimited,
                        firstSignalAttempt,
                        lastStatusCode,
                        retryAfterMs,
                        limit,
                        remaining,
                        resetMillis,
                        suggestedDelayMs,
                        cooldownMs,
                        System.currentTimeMillis() - startedAt,
                        error);
        extension.publishProbeResult(result);
        return result;
    }

    @SuppressWarnings("deprecation")
    private static String defaultUserAgent() {
        try {
            Model model = Model.getSingleton();
            if (model != null
                    && model.getOptionsParam() != null
                    && model.getOptionsParam().getConnectionParam() != null) {
                String ua = model.getOptionsParam().getConnectionParam().getDefaultUserAgent();
                if (ua != null && !ua.isEmpty()) {
                    return ua;
                }
            }
        } catch (RuntimeException e) {
            // Fall through to default constant.
        }
        return ConnectionParam.DEFAULT_USER_AGENT;
    }

    private static ProbeResult errorResult(
            String url,
            String host,
            String method,
            int attempts,
            int max,
            long startedAt,
            String error) {
        return new ProbeResult(
                url,
                host,
                method,
                attempts,
                max,
                false,
                0,
                0,
                -1L,
                -1L,
                -1L,
                -1L,
                0L,
                0L,
                System.currentTimeMillis() - startedAt,
                error);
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
}
