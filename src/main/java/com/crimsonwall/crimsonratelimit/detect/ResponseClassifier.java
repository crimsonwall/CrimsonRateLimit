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
package com.crimsonwall.crimsonratelimit.detect;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/**
 * Classifies HTTP responses as rate-limit signals, healthy successes, or neutral responses.
 *
 * <p>A response is a rate-limit signal when it matches one of the configured {@link TriggerRule}s
 * (status code plus optional header/body predicate) or, when enabled, carries a usable
 * {@code Retry-After} header on an error response. Responses carrying {@code cf-mitigated} are
 * Cloudflare challenge pages: waiting does not clear a bot challenge, so they are classified as
 * neutral rather than as signals or successes.
 *
 * <p>Successes (2xx/3xx that are not rate-limit signals) count toward backoff decay. Client and
 * server errors that are not recognized signals are neutral and must not relax throttling.
 */
public final class ResponseClassifier {

    /** Maximum body size inspected for body-based rules. */
    public static final int MAX_BODY_INSPECTION_CHARS = 65_536;

    private ResponseClassifier() {
        // Static utility class.
    }

    /**
     * Backwards-compatible classifier using unconditional status-code rules.
     *
     * @param header the response header, may be null
     * @param triggerCodes the configured trigger status codes
     * @param nowMillis current epoch milliseconds
     * @return the signal, never null
     */
    public static RateLimitSignal classify(
            HttpResponseHeader header, Set<Integer> triggerCodes, long nowMillis) {
        return classify(header, rulesFromCodes(triggerCodes), nowMillis, null, false);
    }

    /**
     * Classifies a response against trigger rules.
     *
     * @param header the response header, may be null
     * @param rules the trigger rules
     * @param nowMillis current epoch milliseconds, used to resolve HTTP-date Retry-After
     * @param body response body text (may be null; only inspected when a rule needs it)
     * @param triggerOnRetryAfter whether a usable Retry-After on a 4xx/5xx response is a signal
     * @return the signal, never null
     */
    public static RateLimitSignal classify(
            HttpResponseHeader header,
            Collection<TriggerRule> rules,
            long nowMillis,
            String body,
            boolean triggerOnRetryAfter) {
        return classify(header, rules, nowMillis, body, triggerOnRetryAfter, false);
    }

    /**
     * Classifies a response against trigger rules with optional proactive rate-limit-header
     * detection.
     *
     * @param header the response header, may be null
     * @param rules the trigger rules
     * @param nowMillis current epoch milliseconds
     * @param body response body text (may be null)
     * @param triggerOnRetryAfter whether a usable Retry-After on an error response is a signal
     * @param triggerOnRateLimitHeaders whether {@code RateLimit-Remaining: 0} /
     *        {@code X-RateLimit-Remaining: 0} arms proactive pacing
     * @return the signal, never null
     */
    public static RateLimitSignal classify(
            HttpResponseHeader header,
            Collection<TriggerRule> rules,
            long nowMillis,
            String body,
            boolean triggerOnRetryAfter,
            boolean triggerOnRateLimitHeaders) {
        if (header == null) {
            return RateLimitSignal.neutral(0);
        }

        int statusCode = header.getStatusCode();

        // A challenge page is never treated as a rate limit (or a success), whatever its code.
        if (getHeader(header, "Cf-Mitigated") != null) {
            return RateLimitSignal.neutral(statusCode);
        }

        long retryAfter = RetryAfterParser.parse(getHeader(header, "Retry-After"), nowMillis);

        String inspectedBody = body;
        if (inspectedBody != null && inspectedBody.length() > MAX_BODY_INSPECTION_CHARS) {
            inspectedBody = inspectedBody.substring(0, MAX_BODY_INSPECTION_CHARS);
        }

        boolean matched = false;
        if (rules != null) {
            for (TriggerRule rule : rules) {
                if (rule != null && rule.matches(header, inspectedBody)) {
                    matched = true;
                    break;
                }
            }
        }
        boolean retryAfterSignal =
                triggerOnRetryAfter
                        && retryAfter != RateLimitSignal.NO_RETRY_AFTER
                        && statusCode >= 400
                        && statusCode <= 599;
        boolean quotaExhausted =
                triggerOnRateLimitHeaders
                        && (isZero(getHeader(header, "RateLimit-Remaining"))
                                || isZero(getHeader(header, "X-RateLimit-Remaining")));

        if (matched || retryAfterSignal || quotaExhausted) {
            // Many APIs send a reset header on every response. It only sets the wait length.
            if (retryAfter == RateLimitSignal.NO_RETRY_AFTER) {
                retryAfter = retryAfterFromResetHeaders(header, nowMillis);
            }
            return RateLimitSignal.limited(statusCode, retryAfter, identifyVendor(header));
        }

        if (statusCode >= 200 && statusCode < 400) {
            return RateLimitSignal.success(statusCode);
        }
        return RateLimitSignal.neutral(statusCode);
    }

    private static boolean isZero(String value) {
        return value != null && "0".equals(value.trim());
    }

    private static List<TriggerRule> rulesFromCodes(Set<Integer> codes) {
        List<TriggerRule> rules = new ArrayList<>();
        if (codes != null) {
            for (Integer code : codes) {
                if (code != null && code >= 100 && code <= 599) {
                    rules.add(TriggerRule.status(code));
                }
            }
        }
        return rules;
    }

    private static long retryAfterFromResetHeaders(HttpResponseHeader header, long nowMillis) {
        String value = getHeader(header, "RateLimit-Reset");
        if (value == null) {
            value = getHeader(header, "X-RateLimit-Reset");
        }
        if (value == null || value.trim().isEmpty()) {
            return RateLimitSignal.NO_RETRY_AFTER;
        }
        try {
            long parsed = Long.parseLong(value.trim());
            if (parsed < 0) {
                return RateLimitSignal.NO_RETRY_AFTER;
            }
            // Values larger than 1e9 are Unix epoch seconds (common for X-RateLimit-Reset),
            // smaller values are delta seconds.
            long wait;
            if (parsed > 1_000_000_000L) {
                wait = Math.max(0L, parsed * 1000L - nowMillis);
            } else {
                wait = parsed * 1000L;
            }
            long maxWait = Integer.MAX_VALUE * 1000L;
            return Math.min(wait, maxWait);
        } catch (NumberFormatException e) {
            return RateLimitSignal.NO_RETRY_AFTER;
        }
    }

    /**
     * Best-effort vendor identification from fingerprint headers.
     *
     * @param header the response header
     * @return the vendor name, or "" when unknown
     */
    public static String identifyVendor(HttpHeader header) {
        if (header == null) {
            return "";
        }
        if (getHeader(header, "Cf-Ray") != null) {
            return "Cloudflare";
        }
        if (getHeader(header, "X-Amzn-Waf-Action") != null) {
            return "AWS WAF";
        }
        String amznError = getHeader(header, "X-Amzn-ErrorType");
        if (amznError != null) {
            return "AWS API Gateway";
        }
        if (getHeader(header, "X-Iinfo") != null) {
            return "Imperva";
        }
        String cdn = getHeader(header, "X-CDN");
        if (cdn != null && cdn.toLowerCase(Locale.ROOT).contains("incapsula")) {
            return "Imperva";
        }
        if (getHeader(header, "X-Amz-Cf-Id") != null) {
            return "CloudFront";
        }
        if (getHeader(header, "X-Fastly-Request-Id") != null) {
            return "Fastly";
        }
        if (getHeader(header, "X-Azure-Ref") != null) {
            return "Azure Front Door";
        }
        String server = getHeader(header, "Server");
        if (server != null) {
            String lower = server.toLowerCase(Locale.ROOT);
            if (lower.contains("cloudflare")) {
                return "Cloudflare";
            }
            if (lower.contains("akamai")) {
                return "Akamai";
            }
            if (lower.contains("cloudfront")) {
                return "CloudFront";
            }
            if (lower.contains("bigip") || lower.contains("f5")) {
                return "F5";
            }
            if (lower.contains("fastly")) {
                return "Fastly";
            }
        }
        return "";
    }

    private static String getHeader(HttpHeader header, String name) {
        try {
            return header.getHeader(name);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
