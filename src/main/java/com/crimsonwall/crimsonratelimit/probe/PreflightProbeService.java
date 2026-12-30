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
import com.crimsonwall.crimsonratelimit.throttle.InitiatorScope;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.awt.EventQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Coordinates opt-in preflight probes: explicit async UI/API probes and optional auto-probing of
 * hosts on their first automated request. All probing remains disabled unless the operator turns
 * it on in options/API.
 */
public class PreflightProbeService {

    private static final Logger LOGGER = LogManager.getLogger(PreflightProbeService.class);

    private final ExtensionCrimsonRateLimit extension;
    private final Set<String> probedHosts = ConcurrentHashMap.newKeySet();
    private final ExecutorService executor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread thread = new Thread(r, "crimsonratelimit-probe");
                        thread.setDaemon(true);
                        return thread;
                    });

    /**
     * Creates the service.
     *
     * @param extension the parent extension
     */
    public PreflightProbeService(ExtensionCrimsonRateLimit extension) {
        this.extension = extension;
    }

    /**
     * Runs a probe synchronously.
     *
     * @param url the target URL
     * @return the result
     */
    public ProbeResult run(String url) {
        return PreflightProbe.run(extension, url);
    }

    /**
     * Runs a probe on the background probe thread and invokes the callback on the EDT.
     *
     * @param url the target URL
     * @param callback optional callback invoked on the EDT with the result
     */
    public void runAsync(String url, Consumer<ProbeResult> callback) {
        executor.submit(
                () -> {
                    ProbeResult result = run(url);
                    if (callback != null) {
                        EventQueue.invokeLater(() -> callback.accept(result));
                    }
                });
    }

    /**
     * Auto-probes a host on its first automated request when both probing and auto-probe are
     * explicitly enabled. Runs synchronously so the first request can benefit from learned pacing.
     *
     * @param msg the first request message (provides the exact URL to probe)
     * @param host the host key
     * @param policy the active policy
     * @param initiator the ZAP initiator id
     */
    public void maybeAutoProbe(
            HttpMessage msg, String host, ThrottlePolicy policy, int initiator) {
        if (initiator == InitiatorScope.PROBE_INITIATOR || !extension.isThrottlingEnabled()) {
            return;
        }
        CrimsonRateLimitParam param = extension.getParam();
        if (param == null || !param.isProbeEnabled() || !param.isProbeAuto()) {
            return;
        }
        if (policy == null
                || policy.isHostExcluded(host)
                || !InitiatorScope.shouldThrottle(policy, initiator)) {
            return;
        }
        if (!probedHosts.add(host)) {
            return;
        }
        String url = requestUrl(msg);
        if (url == null) {
            return;
        }
        try {
            PreflightProbe.run(extension, url);
        } catch (RuntimeException e) {
            LOGGER.debug("Auto preflight probe failed for {}: {}", url, e.getMessage());
        }
    }

    /**
     * Returns whether the host was already auto-probed in this session.
     *
     * @param host host key
     * @return true if already probed
     */
    public boolean wasProbed(String host) {
        return probedHosts.contains(host);
    }

    /** Clears probed-host tracking (used on session changes). */
    public void clear() {
        probedHosts.clear();
    }

    /** Shuts down the probe executor (called on unload). */
    public void shutdown() {
        probedHosts.clear();
        executor.shutdownNow();
    }

    private static String requestUrl(HttpMessage msg) {
        try {
            if (msg == null || msg.getRequestHeader() == null
                    || msg.getRequestHeader().getURI() == null) {
                return null;
            }
            return msg.getRequestHeader().getURI().toString();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
