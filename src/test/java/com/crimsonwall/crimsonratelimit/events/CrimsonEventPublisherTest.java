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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import org.junit.jupiter.api.Test;

/** Tests for event-bus naming/publishing safety. */
class CrimsonEventPublisherTest {

    @Test
    void mapsEngineEventsToStableLowercaseEventBusNames() {
        assertEquals("host.armed", CrimsonEventPublisher.eventName(EngineEvent.Type.ARMED));
        assertEquals("host.cooldown", CrimsonEventPublisher.eventName(EngineEvent.Type.COOLDOWN));
        assertEquals("host.quota", CrimsonEventPublisher.eventName(EngineEvent.Type.QUOTA));
        assertEquals("hosts.cleared", CrimsonEventPublisher.eventName(EngineEvent.Type.CLEAR));
        assertEquals("policy.changed", CrimsonEventPublisher.eventName(EngineEvent.Type.POLICY));
        assertEquals("probe.completed", CrimsonEventPublisher.PROBE_COMPLETED);
    }

    @Test
    void publishingWhenUnregisteredOrUnavailableIsSafe() {
        CrimsonEventPublisher publisher = new CrimsonEventPublisher();
        assertEquals("crimsonratelimit", publisher.getPublisherName());
        // Must not throw even if ZAP's event bus is unavailable in unit tests.
        publisher.publish(
                EngineEvent.simple(
                        1_000, "h:443", EngineEvent.Type.ARMED, "Host armed"));
        publisher.register();
        publisher.unregister();
    }
}
