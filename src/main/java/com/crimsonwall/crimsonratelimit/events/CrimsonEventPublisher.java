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
package com.crimsonwall.crimsonratelimit.events;

import com.crimsonwall.crimsonratelimit.probe.ProbeResult;
import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.EngineListener;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventPublisher;

/**
 * Publishes CrimsonRateLimit state transitions on ZAP's event bus so scripts, add-ons and the
 * automation framework can react to throttling/probing without polling the API.
 *
 * <p>Publisher name: {@code crimsonratelimit}. Event types are {@code host.<type>} lower-case
 * (for example {@code host.armed}, {@code host.cooldown}, {@code host.disarm}, {@code host.quota},
 * {@code host.override}) plus {@code policy.changed}, {@code hosts.cleared} and
 * {@code probe.completed}.
 */
public class CrimsonEventPublisher implements EventPublisher, EngineListener {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonEventPublisher.class);

    /** ZAP EventBus publisher name. */
    public static final String PUBLISHER_NAME = "crimsonratelimit";

    /** Event published when a preflight probe finishes. */
    public static final String PROBE_COMPLETED = "probe.completed";

    private static final String[] EVENT_TYPES = buildEventTypes();

    private volatile boolean registered;

    private static String[] buildEventTypes() {
        List<String> types = new ArrayList<>();
        for (EngineEvent.Type type : EngineEvent.Type.values()) {
            types.add(eventName(type));
        }
        types.add(PROBE_COMPLETED);
        return types.toArray(new String[0]);
    }

    /**
     * Maps an engine event type to a stable lower-case event-bus name.
     *
     * @param type the event type
     * @return the event-bus event type
     */
    public static String eventName(EngineEvent.Type type) {
        if (type == EngineEvent.Type.CLEAR) {
            return "hosts.cleared";
        }
        if (type == EngineEvent.Type.POLICY) {
            return "policy.changed";
        }
        return "host." + type.name().toLowerCase(Locale.ROOT);
    }

    /** Registers the publisher on ZAP's event bus. */
    public void register() {
        try {
            if (ZAP.getEventBus() != null) {
                ZAP.getEventBus().registerPublisher(this, EVENT_TYPES);
                registered = true;
            }
        } catch (Throwable t) {
            LOGGER.debug("Could not register Crimson Rate Limit event publisher: {}", t.getMessage());
        }
    }

    /** Unregisters the publisher from ZAP's event bus. */
    public void unregister() {
        if (!registered) {
            return;
        }
        try {
            if (ZAP.getEventBus() != null) {
                ZAP.getEventBus().unregisterPublisher(this);
            }
        } catch (Throwable t) {
            LOGGER.debug("Could not unregister event publisher: {}", t.getMessage());
        }
        registered = false;
    }

    /**
     * Returns whether the publisher is currently registered.
     *
     * @return true when registered
     */
    public boolean isRegistered() {
        return registered;
    }

    @Override
    public String getPublisherName() {
        return PUBLISHER_NAME;
    }

    @Override
    public void hostUpdated(HostState.HostSnapshot snapshot) {
        // Detailed transitions are published through eventRecorded.
    }

    @Override
    public void hostRemoved(String host) {
        // Detailed transitions are published through eventRecorded.
    }

    @Override
    public void hostsCleared() {
        // hostsCleared is also emitted as an EngineEvent CLEAR by the engine.
    }

    @Override
    public void eventRecorded(EngineEvent event) {
        publish(event);
    }

    /**
     * Publishes an engine event.
     *
     * @param event the event
     */
    public void publish(EngineEvent event) {
        if (!registered || event == null) {
            return;
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put("host", event.host());
        params.put("type", event.type().name());
        params.put("timestamp", String.valueOf(event.timestamp()));
        params.put("statusCode", String.valueOf(event.statusCode()));
        params.put("retryAfterMs", String.valueOf(event.retryAfterMs()));
        params.put("vendor", event.vendor());
        params.put("delayMs", String.valueOf(event.delayMs()));
        params.put("cooldownRemainingMs", String.valueOf(event.cooldownRemainingMs()));
        params.put("detail", event.detail());
        publishEvent(eventName(event.type()), params);
    }

    /**
     * Publishes a completed preflight probe result.
     *
     * @param result the probe result
     */
    public void publishProbe(ProbeResult result) {
        if (!registered || result == null) {
            return;
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put("url", result.url() == null ? "" : result.url());
        params.put("host", result.host() == null ? "" : result.host());
        params.put("method", result.method() == null ? "" : result.method());
        params.put("attempts", String.valueOf(result.attempts()));
        params.put("maxAttempts", String.valueOf(result.maxAttempts()));
        params.put("rateLimited", String.valueOf(result.rateLimited()));
        params.put("firstSignalAttempt", String.valueOf(result.firstSignalAttempt()));
        params.put("lastStatusCode", String.valueOf(result.lastStatusCode()));
        params.put("retryAfterMs", String.valueOf(result.retryAfterMs()));
        params.put("limit", String.valueOf(result.limit()));
        params.put("remaining", String.valueOf(result.remaining()));
        params.put("resetMillis", String.valueOf(result.resetMillis()));
        params.put("suggestedDelayMs", String.valueOf(result.suggestedDelayMs()));
        params.put("cooldownMs", String.valueOf(result.cooldownMs()));
        params.put("elapsedMs", String.valueOf(result.elapsedMs()));
        params.put("error", result.error() == null ? "" : result.error());
        publishEvent(PROBE_COMPLETED, params);
    }

    private void publishEvent(String eventType, Map<String, String> params) {
        try {
            if (ZAP.getEventBus() != null) {
                ZAP.getEventBus()
                        .publishSyncEvent(this, new Event(this, eventType, null, params));
            }
        } catch (Throwable t) {
            LOGGER.debug("Could not publish Crimson Rate Limit event {}: {}", eventType, t.getMessage());
        }
    }
}
