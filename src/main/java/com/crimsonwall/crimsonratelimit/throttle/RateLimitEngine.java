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

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Central adaptive throttling engine.
 *
 * <p>Owns one {@link HostState} per host key, applies a swappable {@link ThrottlePolicy}, and
 * notifies {@link EngineListener}s of state changes. The sender listener reserves a send slot
 * (with a state version), waits in short re-validating chunks via {@link #reserveSlotToken}, and
 * feeds every classified response through {@link #onResponse}.
 *
 * <p>Host states are created lazily on the first rate-limit signal. Idle states (armed or not)
 * are relaxed/evicted after the policy's idle horizon so a host left throttled by an abandoned
 * scan does not stay throttled forever.
 */
public final class RateLimitEngine {

    private static final Logger LOGGER = LogManager.getLogger(RateLimitEngine.class);

    /** Sweep runs whenever the response counter wraps this mask (every 1024 responses). */
    private static final int SWEEP_MASK = 0x3FF;

    /** Maximum number of recent diagnostic events retained. */
    private static final int MAX_EVENTS = 500;

    /** Source of the current time; injectable for tests. */
    public interface TimeSource {

        /**
         * Returns the current epoch milliseconds.
         *
         * @return the current time
         */
        long nowMillis();
    }

    /** Default time source backed by the system clock. */
    public static final TimeSource SYSTEM_TIME = System::currentTimeMillis;

    /** A reserved send slot with the host-state version needed to validate it while waiting. */
    public record SlotReservation(long waitMs, long version, boolean tracked) {}

    private final Map<String, HostState> hosts = new ConcurrentHashMap<>();
    private final List<EngineListener> listeners = new CopyOnWriteArrayList<>();
    private final TimeSource timeSource;
    private final AtomicLong responseCounter = new AtomicLong();
    private final Object eventsLock = new Object();
    private final Deque<EngineEvent> recentEvents = new ArrayDeque<>();

    private volatile ThrottlePolicy policy;

    /**
     * Creates the engine.
     *
     * @param policy the initial policy
     * @param timeSource the clock used for all timing decisions
     */
    public RateLimitEngine(ThrottlePolicy policy, TimeSource timeSource) {
        this.policy = policy;
        this.timeSource = timeSource;
    }

    /**
     * Atomically replaces the active policy, reconciles live host state and wakes pending waiters.
     *
     * @param newPolicy the new policy
     */
    public void updatePolicy(ThrottlePolicy newPolicy) {
        if (newPolicy == null) {
            return;
        }
        this.policy = newPolicy;
        long now = timeSource.nowMillis();
        for (Map.Entry<String, HostState> entry : hosts.entrySet()) {
            String host = entry.getKey();
            HostState state = entry.getValue();
            if (newPolicy.isHostExcluded(host)) {
                if (hosts.remove(host, state)) {
                    state.signalWaiters();
                    recordEvent(
                            EngineEvent.simple(
                                    now, host, EngineEvent.Type.EXCLUDED, "Host excluded by policy"));
                    fireHostRemoved(host);
                }
                continue;
            }
            state.applyPolicy(newPolicy, now);
            fireHostUpdated(state.snapshot(host, now));
        }
        recordEvent(
                EngineEvent.simple(
                        now,
                        "*",
                        EngineEvent.Type.POLICY,
                        "Policy updated (observeOnly=" + newPolicy.observeOnly + ")"));
        firePolicyChanged(newPolicy);
        LOGGER.debug("Policy updated: {}", newPolicy);
    }

    /**
     * Returns the active policy.
     *
     * @return the policy
     */
    public ThrottlePolicy getPolicy() {
        return policy;
    }

    /**
     * Returns the engine's current time in epoch milliseconds.
     *
     * @return the current time
     */
    public long currentTimeMillis() {
        return timeSource.nowMillis();
    }

    /**
     * Reserves the next send slot for a request to the given host.
     *
     * @param host the host key
     * @return how long the caller should sleep before sending, in milliseconds (0 = send now)
     */
    public long reserveSlot(String host) {
        return reserveSlotToken(host).waitMs();
    }

    /**
     * Reserves the next send slot together with the host-state version. The caller can poll
     * {@link #isReservationValid(String, SlotReservation)} while sleeping and re-reserve when the
     * host state changes (new cooldown, decay, policy update, reset, pause).
     *
     * @param host the host key
     * @return the reservation
     */
    public SlotReservation reserveSlotToken(String host) {
        long now = timeSource.nowMillis();
        HostState state = hosts.get(host);
        if (state == null) {
            return new SlotReservation(0L, 0L, false);
        }
        if (pruneIfIdle(host, state, now)) {
            return new SlotReservation(0L, 0L, false);
        }
        HostState.SlotResult result = state.acquireSlotResult(policy, now);
        return new SlotReservation(result.waitMs(), result.version(), true);
    }

    /**
     * Returns whether a reservation is still valid: the host still exists and its state version
     * has not changed since the reservation was made.
     *
     * @param host the host key
     * @param reservation the reservation
     * @return {@code true} when the reservation may continue to be awaited
     */
    public boolean isReservationValid(String host, SlotReservation reservation) {
        if (reservation == null || !reservation.tracked()) {
            return false;
        }
        HostState state = hosts.get(host);
        return state != null && state.version() == reservation.version();
    }

    /**
     * Waits (wakeably) until a reservation's state version changes, the host is removed, or the
     * timeout elapses. Used by the sender listener to avoid pure polling while remaining
     * responsive to cooldown/signal/policy/reset changes.
     *
     * @param host the host key
     * @param reservation the reservation being awaited
     * @param timeoutMillis maximum wait in milliseconds
     * @return {@code true} when state changed/interrupted/removed, {@code false} on timeout
     */
    public boolean awaitReservationChange(
            String host, SlotReservation reservation, long timeoutMillis) {
        if (reservation == null || !reservation.tracked()) {
            return true;
        }
        HostState state = hosts.get(host);
        if (state == null) {
            return true;
        }
        return state.awaitVersionChange(reservation.version(), timeoutMillis);
    }

    /**
     * Feeds a classified response for a host (legacy entry point: no request-generation
     * coalescing and all healthy responses count toward decay).
     *
     * @param host the host key
     * @param signal the classified response
     */
    public void onResponse(String host, RateLimitSignal signal) {
        handleResponse(host, signal, 0L, false, true);
    }

    /**
     * Feeds a classified response for a host with request-generation and initiator information.
     *
     * @param host the host key
     * @param signal the classified response
     * @param requestSentAt epoch milliseconds when the request was sent (0 when unknown)
     * @param successEligible whether this response's initiator is subject to throttling and may
     *        therefore count as a healthy success
     */
    public void onResponse(
            String host, RateLimitSignal signal, long requestSentAt, boolean successEligible) {
        handleResponse(host, signal, requestSentAt, true, successEligible);
    }

    /**
     * Returns whether an error status shows that the server accepted the request rate. A scan
     * gets mostly 404, 400 or 401, so these must let the delay decay. 403, 408, 425 and 429 can
     * mean a block. A 5xx status can mean overload. The configured trigger codes are left out.
     */
    private boolean isOrdinaryError(int status) {
        if (policy.triggerCodes.contains(status)) {
            return false;
        }
        return status >= 400 && status < 500
                && status != 403 && status != 408 && status != 425 && status != 429;
    }

    private void handleResponse(
            String host,
            RateLimitSignal signal,
            long requestSentAt,
            boolean coalesce,
            boolean successEligible) {
        if (host == null || signal == null) {
            return;
        }
        long now = timeSource.nowMillis();
        if (signal.rateLimited()) {
            HostState state = hosts.computeIfAbsent(host, h -> new HostState());
            HostState.HostSnapshot before = state.snapshot(host, now);
            long sentAt = coalesce ? requestSentAt : Long.MAX_VALUE;
            state.recordSignal(policy, signal, now, sentAt);
            HostState.HostSnapshot after = state.snapshot(host, now);
            if (before.currentDelayMs() == 0 && after.currentDelayMs() > 0) {
                LOGGER.info(
                        "Armed host {}: code={} retryAfter={}ms vendor={} delay={}ms cooldown={}ms",
                        host,
                        signal.statusCode(),
                        signal.retryAfterMillis(),
                        signal.vendor(),
                        after.currentDelayMs(),
                        after.cooldownRemainingMs());
                recordEvent(
                        signalEvent(
                                now, host, EngineEvent.Type.ARMED, signal, after, "Host armed"));
            } else if (after.cooldownRemainingMs() > before.cooldownRemainingMs()) {
                LOGGER.info(
                        "Cooldown updated for {}: remaining={}ms delay={}ms",
                        host,
                        after.cooldownRemainingMs(),
                        after.currentDelayMs());
                recordEvent(
                        signalEvent(
                                now,
                                host,
                                EngineEvent.Type.COOLDOWN,
                                signal,
                                after,
                                "Cooldown started/extended"));
            } else {
                recordEvent(
                        signalEvent(
                                now,
                                host,
                                EngineEvent.Type.SIGNAL,
                                signal,
                                after,
                                after.currentDelayMs() == before.currentDelayMs()
                                        ? "Coalesced signal"
                                        : "Backoff increased"));
            }
            if (LOGGER.isDebugEnabled()) {
                LOGGER.debug(
                        "Rate-limit signal for {}: code={} retryAfter={}ms vendor={} delay={}ms",
                        host,
                        signal.statusCode(),
                        signal.retryAfterMillis(),
                        signal.vendor(),
                        after.currentDelayMs());
            }
            fireHostUpdated(after);
        } else if (signal.outcome() == RateLimitSignal.Outcome.SUCCESS
                || isOrdinaryError(signal.statusCode())) {
            if (!successEligible) {
                sweepIfDue();
                return;
            }
            HostState state = hosts.get(host);
            if (state != null) {
                HostState.HostSnapshot before = state.snapshot(host, now);
                long sentAt = coalesce ? requestSentAt : Long.MAX_VALUE;
                state.recordSuccess(policy, now, sentAt);
                HostState.HostSnapshot after = state.snapshot(host, now);
                if (before.status() != HostState.Status.FREE
                        && after.status() == HostState.Status.FREE) {
                    LOGGER.info("Disarmed host {} after clean responses", host);
                    recordEvent(
                            new EngineEvent(
                                    now,
                                    host,
                                    EngineEvent.Type.DISARM,
                                    signal.statusCode(),
                                    signal.retryAfterMillis(),
                                    after.lastVendor(),
                                    0L,
                                    0L,
                                    "Host returned to full speed"));
                } else if (after.currentDelayMs() < before.currentDelayMs()) {
                    recordEvent(
                            new EngineEvent(
                                    now,
                                    host,
                                    EngineEvent.Type.DECAY,
                                    signal.statusCode(),
                                    signal.retryAfterMillis(),
                                    after.lastVendor(),
                                    after.currentDelayMs(),
                                    after.cooldownRemainingMs(),
                                    "Delay decayed to " + after.currentDelayMs() + "ms"));
                }
                fireHostUpdated(after);
            }
        }
        // Other neutral responses (blocks, challenges, gateway errors) change nothing.
        sweepIfDue();
    }

    /**
     * Removes the state for one host (operator reset).
     *
     * @param host the host key
     */
    public void resetHost(String host) {
        if (host == null) {
            return;
        }
        HostState state = hosts.remove(host);
        if (state != null) {
            state.signalWaiters();
            LOGGER.info("Reset adaptive state for host {}", host);
            recordEvent(
                    EngineEvent.simple(
                            timeSource.nowMillis(),
                            host,
                            EngineEvent.Type.RESET,
                            "Host state reset"));
            fireHostRemoved(host);
        }
    }

    /**
     * Applies an operator override of the adaptive delay and cooldown for one host.
     *
     * @param host the host key
     * @param delayMs requested delay in milliseconds (0 disarms pacing)
     * @param cooldownMs requested cooldown in milliseconds
     * @return {@code true} when the host exists and was updated
     */
    public boolean forceHostOverride(String host, long delayMs, long cooldownMs) {
        if (host == null || delayMs < 0 || cooldownMs < 0) {
            return false;
        }
        HostState state = hosts.get(host);
        if (state == null) {
            return false;
        }
        long now = timeSource.nowMillis();
        state.forceBackoff(delayMs, cooldownMs, now, policy);
        HostState.HostSnapshot after = state.snapshot(host, now);
        recordEvent(
                new EngineEvent(
                        now,
                        host,
                        EngineEvent.Type.OVERRIDE,
                        0,
                        -1L,
                        after.lastVendor(),
                        after.currentDelayMs(),
                        after.cooldownRemainingMs(),
                        "Manual override delay="
                                + after.currentDelayMs()
                                + "ms cooldown="
                                + after.cooldownRemainingMs()
                                + "ms"));
        fireHostUpdated(after);
        return true;
    }

    /**
     * Applies a predictive pacing hint parsed from RateLimit / X-RateLimit budget headers.
     * Only active when {@link ThrottlePolicy#predictiveHeadersEnabled} is opt-in enabled.
     *
     * @param host the host key
     * @param limit advertised total quota (-1 when unknown)
     * @param remaining advertised remaining quota
     * @param resetMillis time until quota reset/window end (-1 when unknown)
     * @return {@code true} when the host pacing state changed
     */
    public boolean onQuotaHint(String host, long limit, long remaining, long resetMillis) {
        if (host == null || policy == null || !policy.predictiveHeadersEnabled) {
            return false;
        }
        boolean lowQuota =
                remaining <= 0
                        || (limit > 0 ? remaining <= Math.max(1L, limit / 5L) : remaining <= 5L);
        if (!lowQuota) {
            return false;
        }
        HostState state = hosts.computeIfAbsent(host, h -> new HostState());
        long now = timeSource.nowMillis();
        boolean changed = state.applyQuotaHint(policy, limit, remaining, resetMillis, now);
        if (changed) {
            HostState.HostSnapshot after = state.snapshot(host, now);
            recordEvent(
                    new EngineEvent(
                            now,
                            host,
                            EngineEvent.Type.QUOTA,
                            0,
                            -1L,
                            after.lastVendor(),
                            after.currentDelayMs(),
                            after.cooldownRemainingMs(),
                            "Quota hint limit="
                                    + limit
                                    + " remaining="
                                    + remaining
                                    + " reset="
                                    + resetMillis
                                    + "ms"));
            fireHostUpdated(after);
        }
        return changed;
    }

    /**
     * Applies pacing learned by an explicit preflight probe, creating host state if necessary.
     *
     * @param host the host key
     * @param delayMs delay learned/suggested by the probe (0 leaves no delay)
     * @param cooldownMs cooldown learned/suggested by the probe
     */
    public void applyProbePacing(String host, long delayMs, long cooldownMs) {
        if (host == null || policy == null || policy.isHostExcluded(host)) {
            return;
        }
        if (delayMs <= 0 && cooldownMs <= 0) {
            return;
        }
        HostState state = hosts.computeIfAbsent(host, h -> new HostState());
        long now = timeSource.nowMillis();
        state.forceBackoff(delayMs, cooldownMs, now, policy);
        HostState.HostSnapshot after = state.snapshot(host, now);
        recordEvent(
                new EngineEvent(
                        now,
                        host,
                        EngineEvent.Type.OVERRIDE,
                        0,
                        -1L,
                        after.lastVendor(),
                        after.currentDelayMs(),
                        after.cooldownRemainingMs(),
                        "Preflight probe applied pacing"));
        fireHostUpdated(after);
    }

    /**
     * Associates a ZAP history entry id with a tracked host's latest signal for the
     * jump-to-history action.
     *
     * @param host the host key
     * @param historyId the history id
     */
    public void noteHistoryReference(String host, int historyId) {
        if (host == null || historyId <= 0) {
            return;
        }
        HostState state = hosts.get(host);
        if (state == null) {
            return;
        }
        state.noteHistoryReference(historyId);
        fireHostUpdated(state.snapshot(host, timeSource.nowMillis()));
    }

    /**
     * Pauses or resumes pacing for one host. Detection continues to record signals.
     *
     * @param host the host key
     * @param paused {@code true} to pause pacing
     * @return {@code true} when the host exists and was updated
     */
    public boolean setHostPaused(String host, boolean paused) {
        if (host == null) {
            return false;
        }
        HostState state = hosts.get(host);
        if (state == null) {
            return false;
        }
        state.setPaused(paused);
        long now = timeSource.nowMillis();
        recordEvent(
                EngineEvent.simple(
                        now,
                        host,
                        paused ? EngineEvent.Type.PAUSED : EngineEvent.Type.RESUMED,
                        paused ? "Pacing paused" : "Pacing resumed"));
        fireHostUpdated(state.snapshot(host, now));
        return true;
    }

    /**
     * Removes all host states.
     */
    public void clearAll() {
        boolean hadHosts = !hosts.isEmpty();
        for (HostState state : hosts.values()) {
            state.signalWaiters();
        }
        hosts.clear();
        if (hadHosts) {
            recordEvent(
                    EngineEvent.simple(
                            timeSource.nowMillis(),
                            "*",
                            EngineEvent.Type.CLEAR,
                            "All host state cleared"));
        }
        fireHostsCleared();
    }

    /**
     * Returns the recent diagnostic events (oldest first), optionally filtered to one host.
     *
     * @param host host key to filter, or null/empty for all events
     * @param limit maximum number of events to return (newest events are kept if limited)
     * @return immutable list of events
     */
    public List<EngineEvent> events(String host, int limit) {
        synchronized (eventsLock) {
            List<EngineEvent> result = new ArrayList<>();
            for (EngineEvent event : recentEvents) {
                if (host == null || host.isEmpty() || host.equals(event.host())) {
                    result.add(event);
                }
            }
            if (limit > 0 && result.size() > limit) {
                return List.copyOf(result.subList(result.size() - limit, result.size()));
            }
            return List.copyOf(result);
        }
    }

    /**
     * Returns snapshots of all tracked hosts, after pruning idle states.
     *
     * @return the snapshots, ordered by host key
     */
    public List<HostState.HostSnapshot> snapshot() {
        long now = timeSource.nowMillis();
        sweep(now);
        List<HostState.HostSnapshot> result = new ArrayList<>(hosts.size());
        hosts.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(entry -> result.add(entry.getValue().snapshot(entry.getKey(), now)));
        return result;
    }

    /**
     * Returns the snapshot for one host.
     *
     * @param host the host key
     * @return the snapshot, or null when the host is not tracked
     */
    public HostState.HostSnapshot snapshot(String host) {
        if (host == null) {
            return null;
        }
        HostState state = hosts.get(host);
        if (state == null) {
            return null;
        }
        long now = timeSource.nowMillis();
        if (pruneIfIdle(host, state, now)) {
            return null;
        }
        return state.snapshot(host, now);
    }

    /**
     * Returns the number of tracked hosts.
     *
     * @return the count
     */
    public int hostCount() {
        return hosts.size();
    }

    /**
     * Returns the number of currently armed hosts.
     *
     * @return the count
     */
    public int armedHostCount() {
        long now = timeSource.nowMillis();
        return (int)
                hosts.values().stream()
                        .filter(s -> !s.isPaused() && s.status(now) != HostState.Status.FREE)
                        .count();
    }

    /**
     * Registers a listener.
     *
     * @param listener the listener
     */
    public void addListener(EngineListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    /**
     * Removes a listener.
     *
     * @param listener the listener
     */
    public void removeListener(EngineListener listener) {
        listeners.remove(listener);
    }

    /**
     * Runs an idle sweep immediately (mostly useful for tests and diagnostics).
     */
    public void sweep() {
        sweep(timeSource.nowMillis());
    }

    private void sweep(long now) {
        long horizon = policy.idleEvictionMs;
        List<String> removed = new ArrayList<>();
        hosts.entrySet()
                .removeIf(
                        entry -> {
                            if (entry.getValue().isIdle(now, horizon)) {
                                entry.getValue().signalWaiters();
                                removed.add(entry.getKey());
                                return true;
                            }
                            return false;
                        });
        for (String host : removed) {
            recordEvent(
                    EngineEvent.simple(
                            now, host, EngineEvent.Type.EVICTED, "Idle host state evicted"));
            fireHostRemoved(host);
        }
    }

    private boolean pruneIfIdle(String host, HostState state, long now) {
        if (!state.isIdle(now, policy.idleEvictionMs)) {
            return false;
        }
        if (hosts.remove(host, state)) {
            state.signalWaiters();
            recordEvent(
                    EngineEvent.simple(
                            now, host, EngineEvent.Type.EVICTED, "Idle host state evicted"));
            fireHostRemoved(host);
            return true;
        }
        return false;
    }

    private static EngineEvent signalEvent(
            long now,
            String host,
            EngineEvent.Type type,
            RateLimitSignal signal,
            HostState.HostSnapshot snapshot,
            String detail) {
        return new EngineEvent(
                now,
                host,
                type,
                signal.statusCode(),
                signal.retryAfterMillis(),
                signal.vendor(),
                snapshot.currentDelayMs(),
                snapshot.cooldownRemainingMs(),
                detail);
    }

    private void recordEvent(EngineEvent event) {
        synchronized (eventsLock) {
            recentEvents.addLast(event);
            while (recentEvents.size() > MAX_EVENTS) {
                recentEvents.removeFirst();
            }
        }
        fireEventRecorded(event);
    }

    private void fireEventRecorded(EngineEvent event) {
        for (EngineListener listener : listeners) {
            try {
                listener.eventRecorded(event);
            } catch (RuntimeException e) {
                LOGGER.warn("Engine listener failed", e);
            }
        }
    }

    private void fireHostUpdated(HostState.HostSnapshot snapshot) {
        for (EngineListener listener : listeners) {
            try {
                listener.hostUpdated(snapshot);
            } catch (RuntimeException e) {
                LOGGER.warn("Engine listener failed", e);
            }
        }
    }

    private void fireHostRemoved(String host) {
        for (EngineListener listener : listeners) {
            try {
                listener.hostRemoved(host);
            } catch (RuntimeException e) {
                LOGGER.warn("Engine listener failed", e);
            }
        }
    }

    private void fireHostsCleared() {
        for (EngineListener listener : listeners) {
            try {
                listener.hostsCleared();
            } catch (RuntimeException e) {
                LOGGER.warn("Engine listener failed", e);
            }
        }
    }

    private void firePolicyChanged(ThrottlePolicy newPolicy) {
        for (EngineListener listener : listeners) {
            try {
                listener.policyChanged(newPolicy);
            } catch (RuntimeException e) {
                LOGGER.warn("Engine listener failed", e);
            }
        }
    }

    private void sweepIfDue() {
        if ((responseCounter.incrementAndGet() & SWEEP_MASK) != 0) {
            return;
        }
        sweep(timeSource.nowMillis());
    }
}
