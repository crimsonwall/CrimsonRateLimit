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
import java.util.concurrent.ThreadLocalRandom;

/**
 * Adaptive pacing state for a single host.
 *
 * <p>Lifecycle: a host starts <em>unarmed</em>. The first rate-limit signal arms it with the
 * policy's initial delay and (if announced) a cooldown window; each further non-coalesced signal
 * multiplies the delay up to a cap; consecutive healthy responses decay the delay back down after
 * any cooldown has expired, and reaching the floor disarms the host again.
 *
 * <p>Request pacing uses slot reservation with a state version. Callers reserve a slot and sleep
 * in short chunks; if a signal, cooldown, policy update, pause or reset changes the host state,
 * the version changes (or the state is removed), so the caller re-reserves instead of sending
 * with a stale wait.
 *
 * <p>All methods take {@code now} explicitly, keeping the class pure arithmetic and unit-testable.
 */
public final class HostState {

    /** Coarse state shown in the UI. */
    public enum Status {
        /** Not throttled — full speed. */
        FREE,

        /** Spacing active — requests are being delayed. */
        THROTTLED,

        /** Inside a hard cooldown window (penalty box / mitigation timeout). */
        COOLING
    }

    /** Result of a slot reservation: wait duration and state version at reservation time. */
    public record SlotResult(long waitMs, long version) {}

    private final Object lock = new Object();

    private long currentDelayMs;
    private long nextAllowedAt;
    private long banUntil;
    private int successStreak;
    private int signals;
    private int gatedRequests;
    private long lastSignalAt;
    private long lastActivityAt;
    private long lastRetryAfterMs = RateLimitSignal.NO_RETRY_AFTER;
    private int lastStatusCode;
    private int lastHistoryId;
    private String lastVendor = "";
    private boolean paused;
    private long version;

    /** Creates an unarmed host state. */
    public HostState() {
        // Fields default to unarmed / zero.
    }

    /**
     * Reserves the next send slot and returns how long the caller must wait.
     *
     * @param policy the active policy
     * @param now the current epoch milliseconds
     * @return the wait in milliseconds (0 when the host is unarmed, paused or the slot is
     *         immediate)
     */
    public long acquireSlot(ThrottlePolicy policy, long now) {
        return acquireSlotResult(policy, now).waitMs();
    }

    /**
     * Reserves the next send slot together with the state version used to validate the
     * reservation while waiting.
     *
     * @param policy the active policy
     * @param now the current epoch milliseconds
     * @return the slot result
     */
    public SlotResult acquireSlotResult(ThrottlePolicy policy, long now) {
        synchronized (lock) {
            lastActivityAt = now;
            if (paused) {
                return new SlotResult(0L, version);
            }
            if (currentDelayMs <= 0 && banUntil <= now) {
                return new SlotResult(0L, version);
            }

            long start = Math.max(now, Math.max(nextAllowedAt, banUntil));
            long spacing = spacing(policy, currentDelayMs);
            nextAllowedAt = start + spacing;
            if (start > now) {
                gatedRequests++;
            }
            return new SlotResult(start - now, version);
        }
    }

    /**
     * Returns the current state version. Changes whenever a pending reservation should be
     * re-evaluated (signal, decay, cooldown, pause, policy update).
     *
     * @return the version
     */
    public long version() {
        synchronized (lock) {
            return version;
        }
    }

    /**
     * Wakes all threads waiting on this host state (signal, decay, policy, pause, reset, clear).
     */
    public void signalWaiters() {
        synchronized (lock) {
            lock.notifyAll();
        }
    }

    /**
     * Waits until the state version changes or the timeout elapses. Used by the sender listener
     * for wakeable, cancellable waits instead of pure polling.
     *
     * @param expectedVersion the version observed at reservation time
     * @param timeoutMillis maximum wait in milliseconds
     * @return {@code true} when the version changed (or the wait was interrupted), {@code false}
     *         on timeout
     */
    public boolean awaitVersionChange(long expectedVersion, long timeoutMillis) {
        synchronized (lock) {
            if (version != expectedVersion) {
                return true;
            }
            if (timeoutMillis <= 0) {
                return false;
            }
            try {
                lock.wait(timeoutMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return true;
            }
            return version != expectedVersion;
        }
    }

    /**
     * Applies a rate-limit signal (legacy entry point: always grows the backoff).
     *
     * @param policy the active policy
     * @param signal the classified response
     * @param now the current epoch milliseconds
     */
    public void recordSignal(ThrottlePolicy policy, RateLimitSignal signal, long now) {
        recordSignal(policy, signal, now, Long.MAX_VALUE);
    }

    /**
     * Applies a rate-limit signal.
     *
     * <p>Signals arriving from requests that were already in flight when the previous signal was
     * recorded are counted/displayed but do not multiply the delay or extend the cooldown again;
     * this prevents a concurrent 429 burst from exploding the backoff.
     *
     * @param policy the active policy
     * @param signal the classified response
     * @param now the current epoch milliseconds
     * @param requestSentAt epoch milliseconds when the request was sent, or Long.MAX_VALUE for
     *        callers that do not track request generations
     */
    public void recordSignal(
            ThrottlePolicy policy, RateLimitSignal signal, long now, long requestSentAt) {
        synchronized (lock) {
            lastActivityAt = now;
            boolean allowGrowth =
                    lastSignalAt == 0
                            || requestSentAt <= 0
                            || requestSentAt == Long.MAX_VALUE
                            || requestSentAt > lastSignalAt;

            signals++;
            if (now > lastSignalAt) {
                lastSignalAt = now;
            }
            if (signal.vendor() != null && !signal.vendor().isEmpty()) {
                lastVendor = signal.vendor();
            }
            lastStatusCode = signal.statusCode();
            lastRetryAfterMs = signal.retryAfterMillis();
            successStreak = 0;

            if (!allowGrowth) {
                return;
            }

            // Grow the delay: arm on first signal, multiply afterwards.
            if (currentDelayMs <= 0) {
                currentDelayMs = policy.clampDelay(policy.initialDelayMs);
            } else {
                currentDelayMs = policy.clampDelay(Math.round(currentDelayMs * policy.multiplier));
            }

            // Cooldown window: honor a usable Retry-After, else the fallback.
            long cooldown = cooldownFor(policy, signal);
            if (cooldown > 0) {
                banUntil = Math.max(banUntil, now + cooldown);
            }
            spaceQueue(now);
            version++;
            lock.notifyAll();
        }
    }

    /**
     * Applies a clean response (legacy entry point).
     *
     * @param policy the active policy
     * @param now the current epoch milliseconds
     */
    public void recordSuccess(ThrottlePolicy policy, long now) {
        recordSuccess(policy, now, Long.MAX_VALUE);
    }

    /**
     * Applies a healthy response: counts toward the success streak and decays the delay once the
     * threshold is reached. Responses from requests sent before the latest signal, and responses
     * observed while the host is still inside a hard cooldown, are ignored.
     *
     * @param policy the active policy
     * @param now the current epoch milliseconds
     * @param requestSentAt epoch milliseconds when the request was sent, or Long.MAX_VALUE for
     *        callers that do not track request generations
     */
    public void recordSuccess(ThrottlePolicy policy, long now, long requestSentAt) {
        synchronized (lock) {
            lastActivityAt = now;
            if (paused) {
                return;
            }
            if (currentDelayMs <= 0 && banUntil <= now) {
                return;
            }
            // Never decay or cancel a ban while the cooldown is still active.
            if (banUntil > now) {
                return;
            }
            // Responses to requests sent before the latest signal are stale/in-flight.
            if (lastSignalAt > 0
                    && requestSentAt > 0
                    && requestSentAt != Long.MAX_VALUE
                    && requestSentAt <= lastSignalAt) {
                return;
            }
            if (currentDelayMs <= 0) {
                // Only a leftover expired ban; clear it.
                banUntil = 0;
                version++;
                lock.notifyAll();
                return;
            }

            successStreak++;
            if (successStreak < policy.successThreshold) {
                return;
            }
            successStreak = 0;

            long decayed = Math.round(currentDelayMs / policy.decayDivisor);
            if (decayed <= policy.minDelayMs) {
                // Full recovery: disarm and clear all windows.
                currentDelayMs = 0;
                nextAllowedAt = 0;
                banUntil = 0;
            } else {
                currentDelayMs = policy.clampDelay(decayed);
                // Compress the next reserved slot to the recovered spacing instead of leaving
                // stale, far-future reservations queued under the old delay.
                if (nextAllowedAt > now) {
                    nextAllowedAt = Math.min(nextAllowedAt, now + currentDelayMs);
                }
            }
            version++;
            lock.notifyAll();
        }
    }

    /**
     * Reconciles this host with a new policy: clamps the delay and remaining cooldown into the
     * new bounds and invalidates pending waits so they re-evaluate the new policy.
     *
     * @param policy the new policy
     * @param now the current epoch milliseconds
     * @return {@code true} when the visible state changed
     */
    public boolean applyPolicy(ThrottlePolicy policy, long now) {
        synchronized (lock) {
            long oldDelay = currentDelayMs;
            long oldBanUntil = banUntil;
            long oldNextAllowedAt = nextAllowedAt;

            if (currentDelayMs > 0) {
                currentDelayMs = policy.clampDelay(currentDelayMs);
            }
            if (banUntil > now) {
                long remaining = banUntil - now;
                if (policy.cooldownCapMs <= 0) {
                    banUntil = 0;
                } else if (remaining > policy.cooldownCapMs) {
                    banUntil = now + policy.cooldownCapMs;
                }
            } else if (banUntil != 0) {
                banUntil = 0;
            }
            if (currentDelayMs <= 0 && banUntil <= now) {
                nextAllowedAt = 0;
            } else if (currentDelayMs > 0 && nextAllowedAt > now) {
                nextAllowedAt = Math.min(nextAllowedAt, now + currentDelayMs);
            }
            version++;
            lock.notifyAll();
            return oldDelay != currentDelayMs
                    || oldBanUntil != banUntil
                    || oldNextAllowedAt != nextAllowedAt;
        }
    }

    /**
     * Applies an operator override of the adaptive delay and cooldown window.
     *
     * @param policy the active policy (used to clamp the delay)
     * @param delayMs requested delay in milliseconds (0 disarms pacing)
     * @param cooldownMs requested cooldown in milliseconds (0 clears cooldown, capped at 24h)
     * @param now the current epoch milliseconds
     * @return {@code true} when the visible state changed
     */
    public boolean forceBackoff(long delayMs, long cooldownMs, long now, ThrottlePolicy policy) {
        synchronized (lock) {
            long oldDelay = currentDelayMs;
            long oldBanUntil = banUntil;
            long oldNextAllowedAt = nextAllowedAt;

            currentDelayMs = delayMs <= 0 ? 0 : policy.clampDelay(delayMs);
            long cooldown = Math.max(0, Math.min(cooldownMs, 86_400_000L));
            banUntil = cooldown <= 0 ? 0 : now + cooldown;
            // Waiting threads reserve again, so drop their old slots.
            nextAllowedAt = Math.max(now, banUntil);
            if (currentDelayMs <= 0 && banUntil <= now) {
                nextAllowedAt = 0;
            }
            successStreak = 0;
            lastActivityAt = now;
            version++;
            lock.notifyAll();
            return oldDelay != currentDelayMs
                    || oldBanUntil != banUntil
                    || oldNextAllowedAt != nextAllowedAt;
        }
    }

    /**
     * Applies predictive pacing from standard/vendor rate-limit budget headers. Only activates
     * when the advertised remaining quota is low/zero to avoid slowing hosts with ample quota.
     *
     * @param policy the active policy
     * @param limit total quota (-1 when unknown)
     * @param remaining available quota
     * @param resetMillis time until quota reset/window end (-1 when unknown)
     * @param now the current epoch milliseconds
     * @return {@code true} when the host pacing state changed
     */
    public boolean applyQuotaHint(
            ThrottlePolicy policy, long limit, long remaining, long resetMillis, long now) {
        synchronized (lock) {
            if (paused) {
                return false;
            }
            if (remaining <= 0) {
                long delay =
                        currentDelayMs > 0
                                ? currentDelayMs
                                : policy.clampDelay(policy.initialDelayMs);
                long cooldown =
                        resetMillis > 0 ? resetMillis : policy.fallbackCooldownMs;
                if (policy.cooldownCapMs > 0) {
                    cooldown = Math.min(cooldown, policy.cooldownCapMs);
                } else {
                    cooldown = 0;
                }
                boolean changed = false;
                if (currentDelayMs != delay) {
                    currentDelayMs = delay;
                    changed = true;
                }
                if (cooldown > 0 && banUntil < now + cooldown) {
                    banUntil = Math.max(banUntil, now + cooldown);
                    changed = true;
                }
                successStreak = 0;
                lastActivityAt = now;
                if (changed) {
                    spaceQueue(now);
                    version++;
                    lock.notifyAll();
                }
                return changed;
            }

            boolean lowQuota =
                    limit > 0 ? remaining <= Math.max(1L, limit / 5L) : remaining <= 5L;
            if (!lowQuota || resetMillis <= 0) {
                return false;
            }
            long recommended =
                    Math.round(resetMillis / (double) Math.max(1L, remaining) * 1.05d);
            recommended = policy.clampDelay(recommended);
            if (currentDelayMs <= 0 || recommended > currentDelayMs) {
                currentDelayMs = recommended;
                spaceQueue(now);
                lastActivityAt = now;
                version++;
                lock.notifyAll();
                return true;
            }
            return false;
        }
    }

    /**
     * Records the ZAP history entry id associated with the latest rate-limit signal.
     *
     * @param historyId the history id (ignored when &lt;= 0)
     */
    public void noteHistoryReference(int historyId) {
        synchronized (lock) {
            if (historyId > 0) {
                lastHistoryId = historyId;
            }
        }
    }

    /**
     * Pauses or resumes pacing for this host. Detection still records signals; only pacing is
     * suspended.
     *
     * @param paused {@code true} to pause pacing
     */
    public void setPaused(boolean paused) {
        synchronized (lock) {
            if (this.paused == paused) {
                return;
            }
            this.paused = paused;
            if (paused) {
                nextAllowedAt = 0;
            }
            version++;
            lock.notifyAll();
        }
    }

    /**
     * Returns whether pacing is paused for this host.
     *
     * @return {@code true} when paused
     */
    public boolean isPaused() {
        synchronized (lock) {
            return paused;
        }
    }

    /**
     * Returns the current coarse status.
     *
     * @param now the current epoch milliseconds
     * @return the status
     */
    public Status status(long now) {
        synchronized (lock) {
            if (paused) {
                return Status.FREE;
            }
            if (currentDelayMs <= 0 && banUntil <= now) {
                return Status.FREE;
            }
            if (banUntil > now) {
                return Status.COOLING;
            }
            return Status.THROTTLED;
        }
    }

    /**
     * Returns whether the host is currently armed (pacing active).
     *
     * @return {@code true} when armed
     */
    public boolean isArmed() {
        synchronized (lock) {
            return !paused && (currentDelayMs > 0 || banUntil > 0);
        }
    }

    /**
     * Returns whether the host is idle beyond the supplied horizon.
     *
     * @param now the current epoch milliseconds
     * @param horizonMs the idle horizon
     * @return {@code true} when the host has been idle longer than the horizon
     */
    public boolean isIdle(long now, long horizonMs) {
        synchronized (lock) {
            return lastActivityAt > 0 && now - lastActivityAt > horizonMs;
        }
    }

    /**
     * Returns a UI/API snapshot of this state.
     *
     * @param host the host key this state belongs to
     * @param now the current epoch milliseconds
     * @return the snapshot
     */
    public HostSnapshot snapshot(String host, long now) {
        synchronized (lock) {
            return new HostSnapshot(
                    host,
                    status(now),
                    currentDelayMs,
                    Math.max(0L, banUntil - now),
                    signals,
                    gatedRequests,
                    lastSignalAt,
                    lastVendor,
                    successStreak,
                    lastStatusCode,
                    lastRetryAfterMs,
                    paused,
                    lastHistoryId);
        }
    }

    /**
     * Returns the epoch of the last activity (request or response), for eviction sweeps.
     *
     * @return the epoch milliseconds, 0 when never active
     */
    public long lastActivityAt() {
        synchronized (lock) {
            return lastActivityAt;
        }
    }

    // Waiting threads reserve again after a change. Keep one spacing before the first new slot.
    // A slot at "now" would let one waiter go after each response. The caller holds the lock.
    private void spaceQueue(long now) {
        nextAllowedAt =
                nextAllowedAt > now
                        ? Math.max(banUntil, now + currentDelayMs)
                        : Math.max(nextAllowedAt, banUntil);
    }

    private long cooldownFor(ThrottlePolicy policy, RateLimitSignal signal) {
        if (policy.cooldownCapMs <= 0) {
            return 0;
        }
        double cooldown;
        if (policy.honorRetryAfter && signal.retryAfterMillis() >= 0) {
            cooldown = signal.retryAfterMillis() * policy.retryAfterMultiplier;
        } else {
            cooldown = policy.fallbackCooldownMs;
        }
        if (cooldown <= 0 || Double.isNaN(cooldown)) {
            return 0;
        }
        return Math.min(Math.round(Math.min(cooldown, policy.cooldownCapMs)), policy.cooldownCapMs);
    }

    private static long spacing(ThrottlePolicy policy, long delayMs) {
        if (delayMs <= 0) {
            return 1L;
        }
        if (policy.jitterPercent <= 0) {
            return delayMs;
        }
        double fraction = policy.jitterPercent / 100.0d;
        double uniform = ThreadLocalRandom.current().nextDouble(-fraction, fraction);
        long jittered = Math.round(delayMs * (1.0d + uniform));
        return Math.max(1L, jittered);
    }

    /**
     * Immutable per-host snapshot for the status panel and the ZAP API.
     *
     * @param host the host key
     * @param status the coarse status
     * @param currentDelayMs the current adaptive delay in milliseconds (0 when unarmed)
     * @param cooldownRemainingMs remaining hard-cooldown time in milliseconds
     * @param signals total rate-limit signals observed
     * @param gatedRequests total requests that were actually delayed
     * @param lastSignalAt epoch milliseconds of the last signal (0 when none)
     * @param lastVendor vendor identified on the last signal ("" when none)
     * @param successStreak consecutive clean responses since the last signal
     * @param lastStatusCode HTTP status code of the last observed signal (0 when none)
     * @param lastRetryAfterMs Retry-After value of the last signal in ms (-1 when none)
     * @param paused whether pacing is paused for this host
     * @param lastHistoryId ZAP history id of the latest triggering message (0 when none)
     */
    public record HostSnapshot(
            String host,
            Status status,
            long currentDelayMs,
            long cooldownRemainingMs,
            int signals,
            int gatedRequests,
            long lastSignalAt,
            String lastVendor,
            int successStreak,
            int lastStatusCode,
            long lastRetryAfterMs,
            boolean paused,
            int lastHistoryId) {}
}
