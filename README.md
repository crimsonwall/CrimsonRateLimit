# Crimson Rate Limit

A [ZAP](https://www.zaproxy.org/) add-on that detects rate-limit responses (HTTP 429 and
configurable conditional rules) and **adaptively increases the spacing between automated scan
requests — per host — until the rate limiting clears**, then relaxes back to full speed.

Part of the CrimsonWall plugin family (`crimsonsocks`, `crimsonjwt`, `crimsoncaptcha`, …).

## Why

Active scans, spiders and fuzzers generate far more traffic than a human browser. WAFs and API
gateways respond by throttling (429), banning, or silently degrading the scan — results turn to
garbage and, on aggressive WAFs, the source IP can end up banned for the rest of the engagement.
Crimson Rate Limit keeps scans alive by backing off automatically and recovering automatically.

Nothing is paced until a rate-limit response is actually observed: an unthrottled scan runs at
full speed with effectively zero overhead.

## How it works

1. **Detect** — every response is classified as a signal, a healthy success (2xx/3xx) or neutral.
   Neutral responses never trigger throttling. Ordinary client errors such as 400, 401 and 404
   count toward recovery. 403, 408, 425, 429, 5xx and Cloudflare challenges (`cf-mitigated`) do
   not. Conditional rules can require a header or body substring (e.g.
   `403 + x-amzn-waf-action: block`, `503 + Server: nginx`), and `RateLimit-Remaining: 0` can
   trigger proactive pacing.
2. **Arm / coalesce** — the first signal on a host arms it with the initial delay and, when
   present, a `Retry-After` cooldown. Concurrent 429s from requests already in flight are
   coalesced into one backoff step so a burst cannot multiply the delay per response.
3. **Back off** — each further non-coalesced signal multiplies the delay up to a cap.
4. **Pace** — before each automated request the sender thread reserves the next send slot for that
   host and waits in short re-validating slices. If a new cooldown, decay, policy change, pause,
   reset or disable invalidates the reservation, the wait is recalculated instead of sending with
   a stale delay. Slot reservation paces a multi-threaded scanner as one client.
5. **Recover** — clean responses from requests sent after the last signal count toward the
   success streak; during an active cooldown they are ignored. After N successes the delay decays
   one step; reaching the floor disarms the host. Idle hosts are relaxed and evicted after the
   idle eviction horizon.

## Firewall behavior and presets

Different firewalls implement rate limiting with fundamentally different timing models. Presets
bundle timing values **and** vendor-appropriate conditional trigger rules:

| Model | Vendors | Behavior | Preset |
|---|---|---|---|
| Fixed penalty box | Cloudflare (mitigation timeout), F5 DoS (prevention duration), Imperva | Every request is blocked for the announced period; wait out `Retry-After` | **Penalty Box** — 429 + 403/503 with `error code: 1015`, a rate limit page or `Retry-After` |
| Sliding window | AWS WAF (60–600 s trailing window, default 403), API Gateway | Block persists while the trailing rate stays over threshold; recovery must stay slow long enough | **Sliding Window** — 429 + `403/x-amzn-waf-action` + API Gateway rules |
| Leaky/token bucket | nginx `limit_req` (default 503), F5 rate-limit policies, API Gateway | Excess drains steadily; a small, fast backoff recovers quickly | **Leaky Bucket** — 429 + `503/Server: nginx` + API Gateway rules |
| Unknown / mixed | — | Middle-ground defaults | **Balanced** — 429 |

Phantom 429s: some anti-bot systems (notably Akamai) return 429 even at low request rates as a
fingerprint block. No amount of waiting clears it — the backoff is capped, so the scan degrades
but continues instead of stalling permanently.

## Configuration (Tools → Options → Crimson Rate Limit)

Organised into tabs with descriptions, previews and strict validation:

- **General** — enable, observe-only mode (detect/tag without pacing), timing preset with
  description, "matches/customised" status, confirmation before replacing custom values, live
  preset-rules preview, reset-to-preset/defaults, settings import/export (`.properties`), history
  tagging, optional ZAP informational alerts and optional non-modal notifications.
- **Detection** — unconditional status codes with quick-add buttons, custom conditional rules
  (`CODE`, `CODE|Header|value`, `CODE|body|text`), vendor preset-rule toggle, Retry-After trigger,
  RateLimit-Remaining trigger, opt-in predictive pacing from `RateLimit`/`X-RateLimit` budget
  headers, manual/proxy detection toggle.
- **Targets** — scanners, spiders, manual/proxy/scripts, scope-only pacing and a persistent
  excluded-host list (`host:port`, hostname, or `*.example.com`). Authentication, update checks
  and OAST callbacks are intentionally never paced.
- **Timing & Recovery** — initial/max/min delay (with human-readable previews), backoff
  multiplier, successes-before-decay, decay divisor and a live backoff timeline preview.
- **Cooldown** — honor `Retry-After` (multiplier, cap, fallback; `Retry-After` delta-seconds and
  HTTP-date including legacy forms), jitter; dependent controls disable automatically.
- **Active Probing** — explicit opt-in bounded preflight probe (disabled by default):
  enable/auto-probe, method (`HEAD`/`OPTIONS`/`GET`), request budget, interval, and whether to
  apply learned pacing automatically. A warning explains the extra traffic/authorization
  requirement.
- **Advanced** — idle eviction horizon.

All values persist in ZAP's `config.xml` via `AbstractParam`.

## Status panel

The **Crimson Rate Limit** tab shows summary cards (tracked hosts, throttled, cooling, signals,
paced requests) and one row per host: colored state badge (Not throttled / Throttled / Cooling /
Paused), current delay, countdown cooldown, recovery progress, signal and paced-request counts,
relative last-signal time, vendor (with suggested preset tooltip) and last status code. A timer
keeps countdowns and relative times live.

Below the table, a **persistent live host-detail and timeline pane** shows the selected host's
metrics, a painted adaptive-delay timeline with hoverable event markers, and a live recent-events
list, with quick pause/reset/override/probe/history actions. The context menu also offers
**Run Preflight Probe (active)** and **Show Triggering Message in History**.

Actions: enable/disable toggle, search and state filters with a Clear Filters button,
pause/resume or reset selected hosts (multi-select), exclude hosts persistently, force a manual
delay/cooldown override, clear all with confirmation, context menu (pause/reset/override/
exclude/copy host/show details), double-click details with recent per-host event history, export
CSV/JSON with overwrite confirmation, and helpful empty states for both no hosts and no filter
matches. Evicted hosts disappear automatically, and the timer only refreshes visible panels.
Pacing waits are wakeable (state changes/resets wake sleeping sender threads immediately rather
than waiting for a poll slice).

Optional **ZAP informational alerts** can be raised for rate-limit signals (deduplicated per
host) and optional **non-modal notifications** appear as a transient status-panel banner and a
short-lived ZAP footer message. Both are configurable in Options → General and via the API.

UI messages are localized into English, Spanish, French and German, with fallback to English for
untranslated keys.

## ZAP API (prefix `crimsonratelimit`)

- Views: `status`, `hosts`, `host?host=`, `config`, `events?host=` (recent transitions, optional
  host filter)
- Actions: `setEnabled?enabled=`, `setObserveOnly?observeOnly=`, `resetHost?host=`,
  `resetAll`, `setHostPaused?host=&paused=`, `setHostOverride?host=&delayMs=&cooldownMs=`,
  `setProfile?profile=`, `setTriggerCodes?codes=`, `probeUrl?url=` (requires `probeEnabled`),
  `setOption?name=&value=` (sets any option exposed by the `config` view, including
  `excludedHosts`, `zapAlertsEnabled`, `notificationsEnabled`, `predictiveHeadersEnabled` and
  the `probe*` settings)

Crimson Rate Limit also publishes state transitions and probe results on ZAP's event bus under the
publisher name `crimsonratelimit` (`host.armed`, `host.cooldown`, `host.signals`, `host.quota`,
`host.override`, `policy.changed`, `hosts.cleared`, `probe.completed`, …) so scripts, add-ons and
automation can react without polling.

## Relationship to ZAP's static Rate Limits

The `network` add-on ships static per-host request-rate caps (Network → Rate Limits).
Crimson Rate Limit is complementary: it changes nothing until a rate-limit signal is observed, then
auto-tunes per host. If both are configured, both apply (the effective rate is the slower of the
two).

## Building

```
./gradlew jarZapAddOn
```

Produces `build/zapAddOn/bin/crimsonratelimit-beta-<version>.zap`. Requires Java 17 and network
access to Maven Central for the first build.

## Testing

```
./gradlew test
```

Unit tests cover the AIMD state machine (arming, growth, cap, cooldown exclusion, stale in-flight
successes, coalesced bursts, policy re-clamping, pause, overrides, preset floors, jitter bounds,
concurrent slot reservation), the engine (host isolation, request-generation coalescing, eviction
and notifications, reset/token invalidation, policy updates, pausing, exclusions, diagnostic
events, wakeable waits, concurrent stress), `Retry-After` parsing (delta-seconds, HTTP-date and
legacy date formats, garbage, overflow), response classification (outcomes, challenge neutral
handling, conditional header/body rules, vendor presets, proactive rate-limit headers, vendor
fingerprints), trigger-rule parsing, trigger-code validation, RateLimit/X-RateLimit header parsing and
predictive pacing, opt-in preflight probing, event-bus naming, settings export/import, API
views/actions, alert construction/notification formatting, localization bundles, listener
behaviour and the presets.

## License

Apache License 2.0 — Renico Koen / Crimson Wall / 2026.
