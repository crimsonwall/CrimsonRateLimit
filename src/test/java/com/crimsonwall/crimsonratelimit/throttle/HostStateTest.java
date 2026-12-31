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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.Test;

/** Tests for the per-host AIMD state machine. */
class HostStateTest {

    private static final ThrottlePolicy POLICY =
            new ThrottlePolicy.Builder()
                    .initialDelayMs(100)
                    .multiplier(2.0d)
                    .maxDelayMs(1_000)
                    .minDelayMs(50)
                    .successThreshold(3)
                    .decayDivisor(2.0d)
                    .honorRetryAfter(true)
                    .retryAfterMultiplier(1.0d)
                    .cooldownCapMs(60_000)
                    .fallbackCooldownMs(2_000)
                    .jitterPercent(0)
                    .build();

    private static RateLimitSignal signal429(long retryAfterMs) {
        return RateLimitSignal.limited(429, retryAfterMs, "Test");
    }

    @Test
    void unarmedHostPaysNothing() {
        HostState state = new HostState();
        assertEquals(0, state.acquireSlot(POLICY, 1_000));
        assertEquals(HostState.Status.FREE, state.status(1_000));
        assertFalse(state.isArmed());
    }

    @Test
    void firstSignalArmsWithInitialDelay() {
        HostState state = new HostState();
        // Retry-After: 0 -> no cooldown window, so the host is THROTTLED rather than COOLING.
        state.recordSignal(POLICY, signal429(0), 1_000);

        assertTrue(state.isArmed());
        assertEquals(HostState.Status.THROTTLED, state.status(1_000));
        assertEquals(100, state.snapshot("h", 1_000).currentDelayMs());
    }

    @Test
    void delayGrowsMultiplicativelyAndCapsAtMax() {
        HostState state = new HostState();
        long now = 1_000;
        for (int i = 0; i < 8; i++) {
            state.recordSignal(POLICY, signal429(RateLimitSignal.NO_RETRY_AFTER), now);
        }
        // 100 -> 200 -> 400 -> 800 -> 1000 (capped)
        assertEquals(1_000, state.snapshot("h", now).currentDelayMs());
    }

    @Test
    void retryAfterOpensHardCooldown() {
        HostState state = new HostState();
        state.recordSignal(POLICY, signal429(5_000), 1_000);

        HostState.HostSnapshot snapshot = state.snapshot("h", 1_500);
        assertEquals(HostState.Status.COOLING, snapshot.status());
        assertEquals(4_500, snapshot.cooldownRemainingMs());
    }

    @Test
    void retryAfterIsCappedByCooldownCap() {
        ThrottlePolicy smallCap = new ThrottlePolicy.Builder().cooldownCapMs(10_000).build();
        HostState state = new HostState();
        state.recordSignal(smallCap, signal429(3_600_000), 1_000);

        assertEquals(10_000, state.snapshot("h", 1_000).cooldownRemainingMs());
    }

    @Test
    void fallbackCooldownUsedWithoutRetryAfter() {
        HostState state = new HostState();
        state.recordSignal(POLICY, signal429(RateLimitSignal.NO_RETRY_AFTER), 1_000);

        HostState.HostSnapshot snapshot = state.snapshot("h", 1_000);
        assertEquals(HostState.Status.COOLING, snapshot.status());
        assertEquals(2_000, snapshot.cooldownRemainingMs());
    }

    @Test
    void cooldownZeroWhenCapIsZero() {
        ThrottlePolicy noCooldown =
                new ThrottlePolicy.Builder().cooldownCapMs(0).fallbackCooldownMs(0).build();
        HostState state = new HostState();
        state.recordSignal(noCooldown, signal429(5_000), 1_000);

        HostState.HostSnapshot snapshot = state.snapshot("h", 1_000);
        assertEquals(HostState.Status.THROTTLED, snapshot.status());
        assertEquals(0, snapshot.cooldownRemainingMs());
    }

    @Test
    void successStreakDecaysDelayAndDisarmsAtFloor() {
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(POLICY, signal429(0), now);
        state.recordSignal(POLICY, signal429(0), now);
        // Delay is now 200 (no cooldown because Retry-After is 0).

        // Two clean responses: not enough for a decay step (threshold 3).
        state.recordSuccess(POLICY, now);
        state.recordSuccess(POLICY, now);
        assertEquals(200, state.snapshot("h", now).currentDelayMs());

        // Third clean response: 200 / 2 = 100.
        state.recordSuccess(POLICY, now);
        assertEquals(100, state.snapshot("h", now).currentDelayMs());

        // Three more: 100 / 2 = 50 <= minDelay -> disarm.
        state.recordSuccess(POLICY, now);
        state.recordSuccess(POLICY, now);
        state.recordSuccess(POLICY, now);
        assertFalse(state.isArmed());
        assertEquals(HostState.Status.FREE, state.status(now));
        assertEquals(0, state.snapshot("h", now).currentDelayMs());
    }

    @Test
    void signalResetsSuccessStreak() {
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(POLICY, signal429(0), now);

        state.recordSuccess(POLICY, now);
        state.recordSuccess(POLICY, now);
        state.recordSignal(POLICY, signal429(0), now);
        state.recordSuccess(POLICY, now);
        state.recordSuccess(POLICY, now);

        // Streak was reset by the signal, so no decay happened yet: delay still 200.
        assertEquals(200, state.snapshot("h", now).currentDelayMs());
    }

    @Test
    void acquireSlotReturnsZeroWhileUnarmed() {
        HostState state = new HostState();
        assertEquals(0, state.acquireSlot(POLICY, 5_000));
        assertEquals(0, state.acquireSlot(POLICY, 6_000));
    }

    @Test
    void armedSlotReservationSpacesConsecutiveCallers() {
        HostState state = new HostState();
        long now = 10_000;
        state.recordSignal(POLICY, signal429(RateLimitSignal.NO_RETRY_AFTER), now);

        long wait1 = state.acquireSlot(POLICY, now);
        long wait2 = state.acquireSlot(POLICY, now);
        long wait3 = state.acquireSlot(POLICY, now);

        // First is immediate (past cooldown), each next reserves a future slot 100ms apart.
        assertEquals(2_000, wait1); // fallback cooldown from the signal
        assertEquals(2_000 + 100, wait2);
        assertEquals(2_000 + 200, wait3);
    }

    @Test
    void concurrentAcquisitionsGetStrictlyIncreasingSlots() throws Exception {
        HostState state = new HostState();
        long now = 100_000;
        state.recordSignal(POLICY, signal429(RateLimitSignal.NO_RETRY_AFTER), now);

        int threads = 16;
        java.util.List<Long> slots = java.util.Collections.synchronizedList(new ArrayList<>());
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch done = new CountDownLatch(threads);

        for (int i = 0; i < threads; i++) {
            Thread t =
                    new Thread(
                            () -> {
                                ready.countDown();
                                try {
                                    ready.await();
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                    return;
                                }
                                slots.add(now + state.acquireSlot(POLICY, now));
                                done.countDown();
                            });
            t.start();
        }
        done.await();

        // Every thread must hold a distinct slot, and the set must be gap-free from the first:
        // spacing 100ms with no jitter -> consecutive absolute slots.
        assertEquals(threads, slots.size());
        List<Long> sorted = new ArrayList<>(slots);
        java.util.Collections.sort(sorted);
        for (int i = 1; i < sorted.size(); i++) {
            long spacing = sorted.get(i) - sorted.get(i - 1);
            assertEquals(100L, spacing, "slots must be exactly one spacing apart");
        }
    }

    @Test
    void cleanSuccessIsIgnoredDuringActiveCooldown() {
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(POLICY, signal429(5_000), now);
        HostState.HostSnapshot before = state.snapshot("h", now);
        assertEquals(100, before.currentDelayMs());
        assertEquals(5_000, before.cooldownRemainingMs());

        // Clean responses arriving during the ban must not decay or cancel it.
        for (int i = 0; i < 10; i++) {
            state.recordSuccess(POLICY, now + 1_000);
        }
        HostState.HostSnapshot during = state.snapshot("h", now + 1_000);
        assertEquals(HostState.Status.COOLING, during.status());
        assertEquals(100, during.currentDelayMs());
        assertEquals(4_000, during.cooldownRemainingMs());
        assertEquals(0, during.successStreak());

        // After the cooldown expires, successes decay normally.
        long later = now + 6_000;
        state.recordSuccess(POLICY, later);
        state.recordSuccess(POLICY, later);
        state.recordSuccess(POLICY, later);
        assertFalse(state.isArmed());
    }

    @Test
    void staleInFlightSuccessIsIgnored() {
        HostState state = new HostState();
        state.recordSignal(POLICY, signal429(0), 1_000, 500);
        state.recordSuccess(POLICY, 1_100, 600); // sent before the signal
        assertEquals(0, state.snapshot("h", 1_100).successStreak());

        state.recordSuccess(POLICY, 1_200, 1_150); // sent after the signal
        assertEquals(1, state.snapshot("h", 1_200).successStreak());
    }

    @Test
    void coalescedConcurrentSignalDoesNotMultiplyBackoff() {
        HostState state = new HostState();
        state.recordSignal(POLICY, signal429(0), 1_000, 500);
        assertEquals(100, state.snapshot("h", 1_000).currentDelayMs());

        // A second 429 from a request sent at the same time is part of the same burst.
        state.recordSignal(POLICY, signal429(0), 1_000, 500);
        assertEquals(100, state.snapshot("h", 1_000).currentDelayMs());
        assertEquals(2, state.snapshot("h", 1_000).signals());

        // A later request (sent after the first signal) grows the delay again.
        state.recordSignal(POLICY, signal429(0), 1_200, 1_100);
        assertEquals(200, state.snapshot("h", 1_200).currentDelayMs());
    }

    @Test
    void policyUpdateReclampsDelayAndCooldownAndInvalidatesWaiters() {
        ThrottlePolicy original =
                new ThrottlePolicy.Builder()
                        .initialDelayMs(100)
                        .multiplier(2.0d)
                        .maxDelayMs(1_000)
                        .minDelayMs(25)
                        .cooldownCapMs(60_000)
                        .build();
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(original, signal429(5_000), now);
        state.recordSignal(original, signal429(5_000), now);
        assertEquals(200, state.snapshot("h", now).currentDelayMs());
        long versionBefore = state.version();

        ThrottlePolicy tighter =
                new ThrottlePolicy.Builder()
                        .initialDelayMs(100)
                        .multiplier(2.0d)
                        .maxDelayMs(150)
                        .minDelayMs(25)
                        .cooldownCapMs(1_000)
                        .build();
        assertTrue(state.applyPolicy(tighter, now));
        HostState.HostSnapshot snapshot = state.snapshot("h", now);
        assertEquals(150, snapshot.currentDelayMs());
        assertEquals(1_000, snapshot.cooldownRemainingMs());
        assertTrue(state.version() > versionBefore);
    }

    @Test
    void pausedHostDoesNotPaceUntilResumed() {
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(POLICY, signal429(0), now);
        state.setPaused(true);
        assertTrue(state.snapshot("h", now).paused());
        assertEquals(HostState.Status.FREE, state.status(now));
        assertEquals(0, state.acquireSlot(POLICY, now));

        state.setPaused(false);
        long first = state.acquireSlot(POLICY, now);
        long second = state.acquireSlot(POLICY, now);
        assertEquals(0, first);
        assertEquals(100, second);
    }

    @Test
    void forceBackoffOverridesDelayAndCooldown() {
        HostState state = new HostState();
        long now = 5_000;
        assertTrue(state.forceBackoff(2_000, 4_000, now, POLICY));
        HostState.HostSnapshot snapshot = state.snapshot("h", now);
        assertEquals(1_000, snapshot.currentDelayMs()); // clamped to max 1000
        assertEquals(4_000, snapshot.cooldownRemainingMs());
        assertEquals(HostState.Status.COOLING, snapshot.status());

        long later = now + 5_000;
        assertTrue(state.forceBackoff(0, 0, later, POLICY));
        assertEquals(HostState.Status.FREE, state.status(later));
        assertFalse(state.isArmed());
    }

    @Test
    void shippedPresetsDoNotDisarmAfterOneDecayStep() {
        for (String name :
                new String[] {
                    Profiles.BALANCED, Profiles.PENALTY_BOX, Profiles.SLIDING_WINDOW,
                    Profiles.LEAKY_BUCKET
                }) {
            ThrottlePolicy preset = Profiles.get(name);
            HostState state = new HostState();
            long now = 10_000;
            state.recordSignal(preset, signal429(0), now);
            for (int i = 0; i < preset.successThreshold; i++) {
                state.recordSuccess(preset, now);
            }
            assertTrue(state.isArmed(), name + " must not disarm after one decay step");
            assertTrue(
                    state.snapshot("h", now).currentDelayMs() > 0,
                    name + " delay must remain positive");
        }
    }

    @Test
    void jitterKeepsSpacingWithinBounds() {
        ThrottlePolicy jittered =
                new ThrottlePolicy.Builder()
                        .initialDelayMs(1_000)
                        .multiplier(2.0d)
                        .maxDelayMs(10_000)
                        .minDelayMs(50)
                        .jitterPercent(20)
                        .build();
        HostState state = new HostState();
        long now = 1_000;
        state.recordSignal(jittered, signal429(RateLimitSignal.NO_RETRY_AFTER), now);

        long previousSlot = -1;
        for (int i = 0; i < 200; i++) {
            long wait = state.acquireSlot(jittered, now);
            long slot = now + wait;
            if (previousSlot >= 0) {
                long spacing = slot - previousSlot;
                assertTrue(spacing >= 800, "spacing below -20% jitter: " + spacing);
                assertTrue(spacing <= 1_200, "spacing above +20% jitter: " + spacing);
            }
            previousSlot = slot;
        }
    }

    // A falling quota must not give a waiting thread a slot at once.
    @Test
    void aGrowingQuotaDelayKeepsTheSpacingOfTheQueue() {
        ThrottlePolicy policy =
                new ThrottlePolicy.Builder().jitterPercent(0).predictiveHeadersEnabled(true).build();
        HostState state = new HostState();
        state.applyQuotaHint(policy, 100, 20, 10_000, 1_000);
        state.acquireSlot(policy, 1_000);
        state.acquireSlot(policy, 1_000);
        state.applyQuotaHint(policy, 100, 10, 10_000, 1_050);
        long delay = state.snapshot("crimsonwall.com:443", 1_050).currentDelayMs();
        assertEquals(delay, state.acquireSlot(policy, 1_050));
        assertEquals(2 * delay, state.acquireSlot(policy, 1_050));
    }

    @Test
    void waitingThreadsDoNotBurstWhileTheQuotaFalls() throws Exception {
        ThrottlePolicy policy =
                new ThrottlePolicy.Builder().jitterPercent(0).predictiveHeadersEnabled(true).build();
        RateLimitEngine engine = new RateLimitEngine(policy, RateLimitEngine.SYSTEM_TIME);
        String host = "crimsonwall.com:443";
        java.util.concurrent.atomic.AtomicInteger remaining =
                new java.util.concurrent.atomic.AtomicInteger(20);
        java.util.concurrent.atomic.AtomicInteger sent =
                new java.util.concurrent.atomic.AtomicInteger();
        engine.onQuotaHint(host, 100, remaining.get(), 10_000);
        long end = System.currentTimeMillis() + 2_000;
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            Thread thread =
                    new Thread(
                            () -> {
                                while (System.currentTimeMillis() < end) {
                                    RateLimitEngine.SlotReservation slot =
                                            engine.reserveSlotToken(host);
                                    long deadline = System.currentTimeMillis() + slot.waitMs();
                                    while (System.currentTimeMillis() < deadline
                                            && engine.isReservationValid(host, slot)) {
                                        engine.awaitReservationChange(host, slot, 20);
                                    }
                                    if (!engine.isReservationValid(host, slot)) {
                                        continue;
                                    }
                                    if (System.currentTimeMillis() >= end) {
                                        return;
                                    }
                                    sent.incrementAndGet();
                                    try {
                                        Thread.sleep(50);
                                    } catch (InterruptedException e) {
                                        return;
                                    }
                                    engine.onQuotaHint(host, 100, remaining.decrementAndGet(), 10_000);
                                }
                            });
            thread.setDaemon(true);
            threads.add(thread);
            thread.start();
        }
        for (Thread thread : threads) {
            thread.join(10_000);
        }
        // The delay is 525 ms or more, so 2 seconds give about 4 requests.
        assertTrue(sent.get() <= 6, "sent " + sent.get());
    }
}
