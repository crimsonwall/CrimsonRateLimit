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

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.detect.RateLimitSignal;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/** Concurrency smoke test: reserve/response/policy/reset operations must remain thread-safe. */
class RateLimitEngineConcurrencyTest {

    @Test
    void concurrentOperationsDoNotThrowAndEventHistoryStaysBounded() throws Exception {
        AtomicLong clock = new AtomicLong(1_000_000L);
        RateLimitEngine engine =
                new RateLimitEngine(
                        new ThrottlePolicy.Builder()
                                .fallbackCooldownMs(0)
                                .jitterPercent(10)
                                .idleEvictionMs(60_000)
                                .build(),
                        clock::get);

        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            final int worker = t;
            futures.add(
                    pool.submit(
                            () -> {
                                for (int i = 0; i < 250; i++) {
                                    long now = clock.addAndGet(3);
                                    String host = "host" + (i % 3) + ".example:443";
                                    switch ((i + worker) % 8) {
                                        case 0 -> engine.reserveSlotToken(host);
                                        case 1 ->
                                                engine.onResponse(
                                                        host,
                                                        RateLimitSignal.limited(429, 0, "Test"),
                                                        now - 50,
                                                        true);
                                        case 2 ->
                                                engine.onResponse(
                                                        host,
                                                        RateLimitSignal.success(200),
                                                        now,
                                                        true);
                                        case 3 ->
                                                engine.onResponse(
                                                        host, RateLimitSignal.neutral(403));
                                        case 4 -> engine.snapshot();
                                        case 5 -> engine.setHostPaused(host, i % 2 == 0);
                                        case 6 -> {
                                            if (i % 25 == 0) {
                                                engine.resetHost(host);
                                            } else {
                                                engine.snapshot(host);
                                            }
                                        }
                                        default -> {
                                            if (i % 40 == 0) {
                                                engine.updatePolicy(
                                                        new ThrottlePolicy.Builder()
                                                                .fallbackCooldownMs(0)
                                                                .jitterPercent(10)
                                                                .maxDelayMs(30_000)
                                                                .build());
                                            }
                                        }
                                    }
                                }
                            }));
        }
        for (Future<?> future : futures) {
            future.get(15, TimeUnit.SECONDS);
        }
        pool.shutdownNow();

        assertTrue(engine.events(null, 0).size() <= 500);
        assertTrue(engine.armedHostCount() >= 0);
    }
}
