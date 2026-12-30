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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** Tests for the engine: host isolation, lazy tracking, reset, eviction, and notifications. */
class RateLimitEngineTest {

    /** Deterministic clock the tests can advance by hand. */
    private static final class FakeClock implements RateLimitEngine.TimeSource {

        private long now = 1_000_000;

        void advance(long millis) {
            now += millis;
        }

        @Override
        public long nowMillis() {
            return now;
        }
    }

    private static RateLimitSignal limited429() {
        return RateLimitSignal.limited(429, 0, "");
    }

    @Test
    void untrackedHostGetsNoWait() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        assertEquals(0, engine.reserveSlot("example.com:443"));
        assertEquals(0, engine.hostCount());
    }

    @Test
    void signalCreatesStateAndCleanResponsesUpdateIt() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        engine.onResponse("example.com:443", limited429());
        assertEquals(1, engine.hostCount());
        assertNotNull(engine.snapshot("example.com:443"));
        assertTrue(engine.snapshot("example.com:443").currentDelayMs() > 0);

        // Clean responses for an untracked host must not create state.
        engine.onResponse("other.com:80", RateLimitSignal.clean(200));
        assertEquals(1, engine.hostCount());
        assertNull(engine.snapshot("other.com:80"));
    }

    @Test
    void hostsAreIsolated() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        engine.onResponse("a.com:443", limited429());
        engine.onResponse("b.com:443", limited429());
        engine.onResponse("b.com:443", limited429());

        long aDelay = engine.snapshot("a.com:443").currentDelayMs();
        long bDelay = engine.snapshot("b.com:443").currentDelayMs();
        assertTrue(bDelay > aDelay, "second signal must grow b's delay beyond a's");
    }

    @Test
    void resetHostRemovesOnlyThatHost() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        engine.onResponse("a.com:443", limited429());
        engine.onResponse("b.com:443", limited429());

        engine.resetHost("a.com:443");
        assertNull(engine.snapshot("a.com:443"));
        assertNotNull(engine.snapshot("b.com:443"));
    }

    @Test
    void clearAllRemovesEverythingAndNotifies() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);
        AtomicInteger cleared = new AtomicInteger();
        engine.addListener(new EngineListener() {
            @Override
            public void hostUpdated(HostState.HostSnapshot snapshot) {
                // Ignored.
            }

            @Override
            public void hostRemoved(String host) {
                // Ignored.
            }

            @Override
            public void hostsCleared() {
                cleared.incrementAndGet();
            }
        });

        engine.onResponse("a.com:443", limited429());
        engine.clearAll();

        assertEquals(0, engine.hostCount());
        assertEquals(1, cleared.get());
    }

    @Test
    void armedHostCountTracksState() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        engine.onResponse("a.com:443", limited429());
        engine.onResponse("b.com:443", limited429());
        assertEquals(2, engine.armedHostCount());

        // Delay decayed to the floor disarms a host: use threshold 1 and a huge divisor.
        RateLimitEngine quick =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(100)
                                .minDelayMs(90)
                                .successThreshold(1)
                                .decayDivisor(10.0d)
                                .build(),
                        clock);
        quick.onResponse("c.com:443", limited429());
        quick.onResponse("c.com:443", RateLimitSignal.clean(200));
        assertEquals(0, quick.armedHostCount());
    }

    @Test
    void snapshotIsSortedByHost() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().build(), clock);

        engine.onResponse("z.com:443", limited429());
        engine.onResponse("a.com:443", limited429());
        engine.onResponse("m.com:443", limited429());

        List<HostState.HostSnapshot> snapshots = engine.snapshot();
        assertEquals("a.com:443", snapshots.get(0).host());
        assertEquals("m.com:443", snapshots.get(1).host());
        assertEquals("z.com:443", snapshots.get(2).host());
    }

    @Test
    void policyUpdateTakesEffectForNewDecisions() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().initialDelayMs(1_000).build(), clock);

        engine.onResponse("a.com:443", limited429());
        assertEquals(1_000, engine.snapshot("a.com:443").currentDelayMs());

        engine.updatePolicy(new ThrottlePolicy.Builder().initialDelayMs(50).build());
        engine.onResponse("b.com:443", limited429());
        assertEquals(50, engine.snapshot("b.com:443").currentDelayMs());
        assertEquals(1_000, engine.snapshot("a.com:443").currentDelayMs());
    }

    @Test
    void idleUnarmedHostsAreEvictedBySweep() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().idleEvictionMs(60_000).build(), clock);

        engine.onResponse("idle.com:443", limited429());
        // Decay it to disarm: threshold 1, divisor 10, min 90 -> one success disarms.
        engine.updatePolicy(
                new ThrottlePolicy.Builder()
                        .initialDelayMs(100)
                        .minDelayMs(90)
                        .successThreshold(1)
                        .decayDivisor(10.0d)
                        .idleEvictionMs(60_000)
                        .build());
        engine.onResponse("idle.com:443", RateLimitSignal.clean(200));
        assertFalse(engine.snapshot("idle.com:443").status() == HostState.Status.COOLING);

        // Advance past the horizon and push >1024 responses to trigger the sweep.
        clock.advance(120_000);
        for (int i = 0; i < 1_100; i++) {
            engine.onResponse("noise" + (i % 4) + ".com:80", RateLimitSignal.clean(200));
        }

        assertNull(engine.snapshot("idle.com:443"));
    }

    @Test
    void neutralResponsesDoNotDecayOrDisarm() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .successThreshold(1)
                                .build(),
                        clock);

        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""));
        engine.onResponse("h:443", RateLimitSignal.neutral(403));
        engine.onResponse("h:443", RateLimitSignal.neutral(500));
        assertEquals(300, engine.snapshot("h:443").currentDelayMs());
        assertEquals(0, engine.snapshot("h:443").successStreak());
        assertEquals(
                HostState.Status.THROTTLED, engine.snapshot("h:443").status());
    }

    @Test
    void unthrottledInitiatorSuccessesDoNotDecayState() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(40)
                                .minDelayMs(25)
                                .fallbackCooldownMs(0)
                                .successThreshold(1)
                                .build(),
                        clock);

        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""), 1_000_000, true);
        engine.onResponse("h:443", RateLimitSignal.success(200), 1_000_001, false);
        assertEquals(40, engine.snapshot("h:443").currentDelayMs());
        engine.onResponse("h:443", RateLimitSignal.success(200), 1_000_002, true);
        assertEquals(0, engine.snapshot("h:443").currentDelayMs());
    }

    @Test
    void concurrentBurstIsCoalescedByRequestGeneration() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder().fallbackCooldownMs(0).jitterPercent(0).build(),
                        clock);

        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""), 999, true);
        assertEquals(300, engine.snapshot("h:443").currentDelayMs());
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""), 999, true);
        assertEquals(300, engine.snapshot("h:443").currentDelayMs());

        clock.advance(500);
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""), 1_000_100, true);
        assertEquals(600, engine.snapshot("h:443").currentDelayMs());
    }

    @Test
    void resetRemovesHostAndInvalidatesReservationTokens() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder().fallbackCooldownMs(0).jitterPercent(0).build(),
                        clock);
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""));

        RateLimitEngine.SlotReservation first = engine.reserveSlotToken("h:443");
        RateLimitEngine.SlotReservation second = engine.reserveSlotToken("h:443");
        assertEquals(0, first.waitMs());
        assertEquals(300, second.waitMs());
        assertTrue(engine.isReservationValid("h:443", second));

        engine.resetHost("h:443");
        assertFalse(engine.isReservationValid("h:443", second));
        assertEquals(0, engine.reserveSlotToken("h:443").waitMs());
    }

    @Test
    void policyUpdateClampsExistingStateAndNotifiesListeners() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(1_000)
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        clock);
        AtomicInteger policyEvents = new AtomicInteger();
        engine.addListener(
                new EngineListener() {
                    @Override
                    public void hostUpdated(HostState.HostSnapshot snapshot) {
                        // Ignored.
                    }

                    @Override
                    public void hostRemoved(String host) {
                        // Ignored.
                    }

                    @Override
                    public void hostsCleared() {
                        // Ignored.
                    }

                    @Override
                    public void policyChanged(ThrottlePolicy policy) {
                        policyEvents.incrementAndGet();
                    }
                });

        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""));
        RateLimitEngine.SlotReservation token = engine.reserveSlotToken("h:443");
        assertEquals(1_000, engine.snapshot("h:443").currentDelayMs());

        engine.updatePolicy(
                new ThrottlePolicy.Builder()
                        .initialDelayMs(200)
                        .maxDelayMs(500)
                        .minDelayMs(25)
                        .build());
        assertEquals(1, policyEvents.get());
        assertEquals(500, engine.snapshot("h:443").currentDelayMs());
        assertFalse(engine.isReservationValid("h:443", token));
    }

    @Test
    void idleArmedHostsAreEvictedAndNotified() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .idleEvictionMs(60_000)
                                .build(),
                        clock);
        AtomicInteger removed = new AtomicInteger();
        engine.addListener(
                new EngineListener() {
                    @Override
                    public void hostUpdated(HostState.HostSnapshot snapshot) {
                        // Ignored.
                    }

                    @Override
                    public void hostRemoved(String host) {
                        removed.incrementAndGet();
                    }

                    @Override
                    public void hostsCleared() {
                        // Ignored.
                    }
                });

        engine.onResponse("idle:443", RateLimitSignal.limited(429, 0, ""));
        assertTrue(engine.snapshot("idle:443").currentDelayMs() > 0);
        clock.advance(120_000);

        // A new request to the idle host is no longer throttled and the host is removed.
        assertEquals(0, engine.reserveSlot("idle:443"));
        assertNull(engine.snapshot("idle:443"));
        assertEquals(1, removed.get());
    }

    @Test
    void pausingHostSuspendsPacingButKeepsDetectionState() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder().fallbackCooldownMs(0).jitterPercent(0).build(),
                        clock);
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""));
        assertEquals(0, engine.reserveSlot("h:443"));
        assertEquals(300, engine.reserveSlot("h:443"));

        assertTrue(engine.setHostPaused("h:443", true));
        assertTrue(engine.snapshot("h:443").paused());
        assertEquals(0, engine.reserveSlot("h:443"));
        assertEquals(0, engine.armedHostCount());
        assertFalse(engine.setHostPaused("missing:443", true));
    }

    @Test
    void predictiveQuotaHintSpacesLowQuotaAndCapsCooldown() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .predictiveHeadersEnabled(true)
                                .initialDelayMs(100)
                                .minDelayMs(25)
                                .maxDelayMs(5_000)
                                .fallbackCooldownMs(1_000)
                                .cooldownCapMs(30_000)
                                .jitterPercent(0)
                                .build(),
                        clock);

        assertFalse(engine.onQuotaHint("h:443", 1_000, 500, 10_000));
        assertEquals(0, engine.hostCount(), "ample quota must not create state");

        assertTrue(engine.onQuotaHint("h:443", 1_000, 10, 10_000));
        HostState.HostSnapshot snapshot = engine.snapshot("h:443");
        assertNotNull(snapshot);
        assertEquals(HostState.Status.THROTTLED, snapshot.status());
        assertTrue(snapshot.currentDelayMs() > 0);
        assertTrue(
                engine.events("h:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.QUOTA));

        assertTrue(engine.onQuotaHint("h:443", 1_000, 0, 20_000));
        HostState.HostSnapshot cooled = engine.snapshot("h:443");
        assertEquals(HostState.Status.COOLING, cooled.status());
        assertEquals(20_000L, cooled.cooldownRemainingMs());

        RateLimitEngine disabled =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .predictiveHeadersEnabled(false)
                                .build(),
                        clock);
        assertFalse(disabled.onQuotaHint("h:443", 100, 0, 1_000));
    }

    @Test
    void forceHostOverrideUpdatesStateAndRecordsEvent() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .maxDelayMs(5_000)
                                .build(),
                        clock);
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, "Vendor"));
        assertTrue(engine.forceHostOverride("h:443", 500, 2_000));
        HostState.HostSnapshot snapshot = engine.snapshot("h:443");
        assertEquals(500, snapshot.currentDelayMs());
        assertEquals(2_000, snapshot.cooldownRemainingMs());
        assertTrue(
                engine.events("h:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.OVERRIDE));
        assertFalse(engine.forceHostOverride("missing:443", 100, 0));
        assertFalse(engine.forceHostOverride("h:443", -1, 0));
    }

    @Test
    void recordsDiagnosticEventsForTransitions() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .initialDelayMs(40)
                                .minDelayMs(25)
                                .fallbackCooldownMs(0)
                                .successThreshold(1)
                                .build(),
                        clock);

        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, "Cloudflare"));
        assertTrue(
                engine.events("h:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.ARMED));
        engine.onResponse("h:443", RateLimitSignal.success(200));
        assertTrue(
                engine.events("h:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.DISARM));
        engine.resetHost("h:443");
        assertTrue(
                engine.events("h:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.RESET));
        assertEquals(
                1,
                engine.events("h:443", 1).size(),
                "limit returns newest events");
    }

    @Test
    void excludedHostsAreRemovedWhenPolicyChanges() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder().fallbackCooldownMs(0).build(), clock);
        AtomicInteger removed = new AtomicInteger();
        engine.addListener(
                new EngineListener() {
                    @Override
                    public void hostUpdated(HostState.HostSnapshot snapshot) {}

                    @Override
                    public void hostRemoved(String host) {
                        removed.incrementAndGet();
                    }

                    @Override
                    public void hostsCleared() {}
                });

        engine.onResponse("keep.example:443", RateLimitSignal.limited(429, 0, ""));
        engine.onResponse("skip.example:443", RateLimitSignal.limited(429, 0, ""));
        engine.updatePolicy(
                new ThrottlePolicy.Builder()
                        .fallbackCooldownMs(0)
                        .excludedHosts(java.util.Set.of("skip.example"))
                        .build());

        assertNotNull(engine.snapshot("keep.example:443"));
        assertNull(engine.snapshot("skip.example:443"));
        assertEquals(1, removed.get());
        assertTrue(
                engine.events("skip.example:443", 10).stream()
                        .anyMatch(e -> e.type() == EngineEvent.Type.EXCLUDED));
    }

    @Test
    void awaitReservationChangeWakesOnStateChangeOrReset() throws Exception {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .jitterPercent(0)
                                .build(),
                        clock);
        engine.onResponse("h:443", RateLimitSignal.limited(429, 0, ""));
        engine.reserveSlotToken("h:443");
        RateLimitEngine.SlotReservation reservation = engine.reserveSlotToken("h:443");

        Thread waiter =
                new Thread(
                        () -> {
                            clock.advance(10);
                            engine.updatePolicy(
                                    new ThrottlePolicy.Builder()
                                            .fallbackCooldownMs(0)
                                            .jitterPercent(0)
                                            .initialDelayMs(100)
                                            .build());
                        });
        long start = System.nanoTime();
        waiter.start();
        boolean changed = engine.awaitReservationChange("h:443", reservation, 5_000);
        waiter.join(2_000);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue(changed);
        assertTrue(elapsedMs < 1_000, "await should wake promptly on policy change");
    }

    @Test
    void reserveSlotReturnsZeroForCleanUntrackedThenWaitsAfterSignal() {
        FakeClock clock = new FakeClock();
        RateLimitEngine engine = new RateLimitEngine(
                new ThrottlePolicy.Builder().fallbackCooldownMs(0).jitterPercent(0).build(),
                clock);

        assertEquals(0, engine.reserveSlot("h.com:443"));
        engine.onResponse("h.com:443", limited429());
        // No cooldown (fallback 0, Retry-After 0): first slot is immediate, the next is spaced.
        assertEquals(0, engine.reserveSlot("h.com:443"));
        assertEquals(300, engine.reserveSlot("h.com:443"));
    }
}
