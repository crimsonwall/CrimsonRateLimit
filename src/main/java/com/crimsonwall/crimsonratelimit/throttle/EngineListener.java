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

/**
 * Observer for engine state changes, used by the status panel to refresh rows.
 *
 * <p>Callbacks fire on ZAP sender threads; implementations must marshal to the Swing EDT
 * themselves.
 */
public interface EngineListener {

    /**
     * A host's state changed (armed, grew, decayed, disarmed, paused).
     *
     * @param snapshot the host's new snapshot
     */
    void hostUpdated(HostState.HostSnapshot snapshot);

    /**
     * A host was removed by an explicit reset or idle eviction.
     *
     * @param host the host key
     */
    void hostRemoved(String host);

    /** All host states were cleared (reset or session change). */
    void hostsCleared();

    /**
     * The active policy was replaced or a configuration flag changed.
     *
     * @param policy the new policy
     */
    default void policyChanged(ThrottlePolicy policy) {
        // Optional for existing listeners.
    }

    /**
     * A significant state transition was recorded (signal, arming, cooldown, decay, reset, ...).
     *
     * @param event the event
     */
    default void eventRecorded(EngineEvent event) {
        // Optional for existing listeners.
    }
}
