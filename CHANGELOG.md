# Changelog

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.

## [0.1.2] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson Rate Limit" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Fixed

- The options page loads, and the ZAP Options **OK** button works. Both failed with a `ClassCastException`.
- The options page fits the options window. Long text wraps and tabs scroll.
- The scanner list moved from the check box label to the text below it.
- The empty host table text shows as formatted text, not as HTML source.
- The add-on loads in the ZAP desktop app. The options panel stopped the load with a `ClassCastException`.
- The **Override** dialog applies its values. It failed with the same `ClassCastException`.
- A stopped active scan no longer releases waiting threads in Attack mode.
- Predictive pacing keeps the spacing when the quota falls. Waiting threads no longer go one by one at once.
- A stopped scan releases waiting threads only when no other scan of the same type runs.
- Safe mode releases only active scan and spider threads. Proxied traffic keeps its pacing.

## [0.1.1] - 2026-12-30

### Fixed

- The delay now grows with many scan threads. The send time is taken after the pacing wait.
- A rate limit reset header alone is no longer a signal. Only `Retry-After` arms that trigger.
- The Penalty Box preset needs a block marker or `Retry-After` for 403 and 503.
- Client errors such as 400, 401 and 404 now let the delay decay.
- A stopped active scan or spider, and Safe mode, end the pacing waits.
- A delay change no longer leaves old slots in the queue.
- The preflight probe refuses Safe mode and requires scope in Protected mode.
- Smaller fixes: no error log in daemon mode, probe scheme for HTTPS hosts, alert reset on a new session, recovery shown in observe-only mode.

- Deep ZAP integration/detection pass: ZAP event-bus publisher (`crimsonratelimit` publisher with
  host/probe events), Jump-to-History for latest triggering message, opt-in predictive pacing
  from RateLimit/X-RateLimit budget headers, opt-in bounded active preflight probing (manual,
  auto and API) with safety gates, history-id tracking, and research document
  `rate-limit-research.md`.
- Added a persistent live host-detail/timeline pane (delay chart with event markers and hover
  tooltips, live recent-events list, quick actions), optional ZAP informational alerts, optional
  non-modal status-panel/footer notifications, and Spanish/French/German localization bundles
  with MessageFormat placeholder tests.
- Further improvements: settings import/export (.properties), per-host manual delay/cooldown
  override (context menu + API `setHostOverride`), strict compiler warnings (`-Xlint:all`,
  `-Werror`) and concurrency/API/settings tests.
- Follow-up improvements: wakeable condition-based pacing waits (immediate reaction to
  signal/cooldown/decay/policy/pause/reset/exclusion), bounded diagnostic event log with per-host
  recent events in the details dialog and new `events` API view, persistent excluded-host list
  with wildcard support and context-menu Exclude Host action, and API tests.
- Second UI/usability pass: filter-aware empty states, removed duplicate active filter, clear
  filters action, dynamic context-menu pause/resume label, disabled actions with no hosts, export
  overwrite confirmation, accessible names, hidden-panel timer pause, reduced table churn,
  preset-change confirmation, live preset-rules preview, deterministic quick-add codes, decay
  divisor minimum fix and disabled reset-to-preset for Custom profile.
- Fixed cooldown enforcement for already-waiting requests: waits are re-validated in short
  slices and recalculated when a signal/cooldown, decay, policy change, pause, reset, disable or
  idle eviction invalidates the reservation.
- Added three-way response outcomes (signal / healthy success / neutral): errors, Cloudflare
  challenges and unrelated 4xx/5xx no longer decay or cancel cooldowns; in-flight responses and
  unthrottled initiator responses cannot erase a signal; clean responses never decay during an
  active cooldown.
- Coalesced concurrent 429 bursts by request generation so one burst causes one backoff step.
- Fixed preset delay floors (min delay is now genuinely below initial delay; leaky bucket no
  longer disarms on its first decay step) and re-clamp live state on policy changes.
- Added conditional trigger rules (`CODE|Header|value`, `CODE|body|text`), vendor-specific preset
  rules (AWS WAF 403, nginx 503, Cloudflare 403/503), strict validation, RateLimit-Reset fallback,
  Retry-After-as-signal and RateLimit-Remaining proactive detection, legacy HTTP-date parsing,
  expanded vendor fingerprinting with suggested presets.
- Added observe-only mode, scope-only pacing, manual/proxy detection toggle, idle armed-host
  eviction and notification, per-host pause/resume, volatile config flags, history-tagging gating
  and deferred retry, unload/session-listener cleanup and stale-panel-update protection.
- Redesigned the status panel: live timer refresh, summary cards, colored state badges, human
  timestamps/durations, recovery and last-code columns, enable toggle, search/filter, multi-select
  pause/reset/clear-with-confirmation, context menu, details dialog, CSV/JSON export, header
  tooltips, correct INSERT/DELETE table events and an empty state.
- Redesigned the options panel into tabs with preset descriptions/status, unit-aware previews,
  backoff timeline preview, dependency-aware enablement, strict validation, quick code buttons,
  custom rules, reset defaults and logical grouping.
- Expanded the ZAP API with config view and setObserveOnly/setHostPaused/setProfile/
  setTriggerCodes/setOption actions, proper unknown-host errors and API message descriptions.
- Added logging on arm/cooldown/disarm/reset transitions and expanded unit tests.

## 0.1.0 (2026-09-17)

Initial release.

- Adaptive per-host request pacing for automated initiators (active scan, spiders, fuzzer,
  forced browse, param digger, token generator, access control), driven by observed rate-limit
  responses (429 by default; configurable trigger codes).
- AIMD controller: arm on first signal, multiplicative backoff with cap, staged decay after a
  success streak, full disarm at the floor.
- Hard cooldown windows honoring `Retry-After` (delta-seconds and HTTP-date forms) with
  multiplier and cap, plus a fallback cooldown for responses without the header.
- Vendor-researched timing presets: Balanced, Penalty Box (Cloudflare/F5 DoS), Sliding Window
  (AWS WAF), Leaky Bucket (nginx/F5 token bucket).
- Cloudflare challenge pages (`cf-mitigated`) excluded from rate-limit classification.
- Vendor fingerprinting (Cloudflare, AWS WAF, Imperva, Akamai, CloudFront, F5) surfaced in the
  status panel, logs, and API.
- Slot-reservation pacing that serializes multi-threaded scanners into one paced client, with
  configurable jitter.
- Status panel with per-host state table, reset/clear actions, and history tagging of
  rate-limited entries.
- ZAP API: `status`/`hosts`/`host` views; `setEnabled`/`resetHost`/`resetAll` actions.
- Session changes clear all adaptive state; idle unarmed hosts are evicted automatically.
