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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Tests for response classification: trigger codes, challenge exclusion, vendor fingerprints. */
class ResponseClassifierTest {

    private static final Set<Integer> DEFAULT_CODES = Set.of(429);
    private static final long NOW = 1_000_000L;

    private static HttpResponseHeader header(String raw) {
        try {
            return new HttpResponseHeader(raw);
        } catch (HttpMalformedHeaderException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void nullHeaderIsClean() {
        RateLimitSignal signal = ResponseClassifier.classify(null, DEFAULT_CODES, NOW);
        assertFalse(signal.rateLimited());
    }

    @Test
    void default429IsALimit() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 429 Too Many Requests\r\n\r\n"),
                        DEFAULT_CODES,
                        NOW);
        assertTrue(signal.rateLimited());
        assertEquals(429, signal.statusCode());
        assertEquals(RateLimitSignal.NO_RETRY_AFTER, signal.retryAfterMillis());
    }

    @Test
    void nonTriggerCodeIsClean() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 200 OK\r\n\r\n"), DEFAULT_CODES, NOW);
        assertFalse(signal.rateLimited());
        assertEquals(200, signal.statusCode());
    }

    @Test
    void customTriggerCodesAreHonoured() {
        Set<Integer> codes = Set.of(429, 503);
        assertTrue(
                ResponseClassifier.classify(
                                header("HTTP/1.1 503 Service Unavailable\r\n\r\n"), codes, NOW)
                        .rateLimited());
        assertFalse(
                ResponseClassifier.classify(header("HTTP/1.1 404 Not Found\r\n\r\n"), codes, NOW)
                        .rateLimited());
    }

    @Test
    void retryAfterIsExtracted() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\r\n"),
                        DEFAULT_CODES,
                        NOW);
        assertEquals(30_000L, signal.retryAfterMillis());
    }

    @Test
    void cloudflareChallengeIsNeverALimit() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header(
                                "HTTP/1.1 403 Forbidden\r\n"
                                        + "Cf-Mitigated: challenge\r\n"
                                        + "Server: cloudflare\r\n"
                                        + "Cf-Ray: 8abc123\r\n\r\n"),
                        Set.of(429, 403),
                        NOW);
        assertFalse(signal.rateLimited(), "challenges must not be treated as rate limits");
    }

    @Test
    void vendorsAreIdentifiedFromFingerprints() throws HttpMalformedHeaderException {
        assertEquals(
                "Cloudflare",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nCf-Ray: abc\r\n\r\n")));
        assertEquals(
                "Cloudflare",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nServer: cloudflare\r\n\r\n")));
        assertEquals(
                "AWS WAF",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 403 x\r\nx-amzn-waf-action: block\r\n\r\n")));
        assertEquals(
                "Imperva",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nX-Iinfo: 14-abc\r\n\r\n")));
        assertEquals(
                "Akamai",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nServer: AkamaiGHost\r\n\r\n")));
        assertEquals(
                "CloudFront",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nServer: CloudFront\r\n\r\n")));
        assertEquals(
                "F5",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nServer: BigIP\r\n\r\n")));
        assertEquals(
                "",
                ResponseClassifier.identifyVendor(header("HTTP/1.1 429 x\r\nServer: nginx\r\n\r\n")));
    }

    @Test
    void limitCarriesVendor() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 429 x\r\nCf-Ray: abc\r\nRetry-After: 10\r\n\r\n"),
                        DEFAULT_CODES,
                        NOW);
        assertEquals("Cloudflare", signal.vendor());
        assertEquals(10_000L, signal.retryAfterMillis());
    }

    @Test
    void conditionalHeaderRulesAvoidFalsePositives() {
        java.util.List<TriggerRule> wafRules =
                com.crimsonwall.crimsonratelimit.throttle.Profiles.get(
                                com.crimsonwall.crimsonratelimit.throttle.Profiles.SLIDING_WINDOW)
                        .triggerRules;
        RateLimitSignal blocked =
                ResponseClassifier.classify(
                        header(
                                "HTTP/1.1 403 Forbidden\r\n"
                                        + "x-amzn-waf-action: block\r\n\r\n"),
                        wafRules,
                        NOW,
                        null,
                        false);
        assertTrue(blocked.rateLimited());
        assertEquals(RateLimitSignal.Outcome.SIGNAL, blocked.outcome());
        assertEquals("AWS WAF", blocked.vendor());

        RateLimitSignal ordinary403 =
                ResponseClassifier.classify(
                        header("HTTP/1.1 403 Forbidden\r\nServer: app\r\n\r\n"),
                        wafRules,
                        NOW,
                        null,
                        false);
        assertFalse(ordinary403.rateLimited());
        assertEquals(RateLimitSignal.Outcome.NEUTRAL, ordinary403.outcome());

        RateLimitSignal wrongValue =
                ResponseClassifier.classify(
                        header("HTTP/1.1 403 Forbidden\r\nx-amzn-waf-action: allow\r\n\r\n"),
                        wafRules,
                        NOW,
                        null,
                        false);
        assertFalse(wrongValue.rateLimited());

        java.util.List<TriggerRule> nginxRules =
                com.crimsonwall.crimsonratelimit.throttle.Profiles.get(
                                com.crimsonwall.crimsonratelimit.throttle.Profiles.LEAKY_BUCKET)
                        .triggerRules;
        assertTrue(
                ResponseClassifier.classify(
                                header("HTTP/1.1 503 Unavailable\r\nServer: nginx/1.25\r\n\r\n"),
                                nginxRules,
                                NOW,
                                null,
                                false)
                        .rateLimited());
        assertFalse(
                ResponseClassifier.classify(
                                header("HTTP/1.1 503 Unavailable\r\nServer: Apache\r\n\r\n"),
                                nginxRules,
                                NOW,
                                null,
                                false)
                        .rateLimited());
    }

    @Test
    void bodyRulesMatchWhenBodyInspectionEnabled() {
        java.util.List<TriggerRule> rules =
                java.util.List.of(TriggerRule.body(200, "Too Many Requests"));
        RateLimitSignal blocked =
                ResponseClassifier.classify(
                        header("HTTP/1.1 200 OK\r\n\r\n"),
                        rules,
                        NOW,
                        "{\"error\":\"too many requests\"}",
                        false);
        assertTrue(blocked.rateLimited());
        RateLimitSignal clean =
                ResponseClassifier.classify(
                        header("HTTP/1.1 200 OK\r\n\r\n"),
                        rules,
                        NOW,
                        "{\"ok\":true}",
                        false);
        assertFalse(clean.rateLimited());
        assertEquals(RateLimitSignal.Outcome.SUCCESS, clean.outcome());
    }

    @Test
    void retryAfterAloneCanBeConfiguredAsSignal() {
        HttpResponseHeader response =
                header("HTTP/1.1 503 Unavailable\r\nRetry-After: 10\r\n\r\n");
        RateLimitSignal withFeature =
                ResponseClassifier.classify(
                        response,
                        java.util.List.of(TriggerRule.status(429)),
                        NOW,
                        null,
                        true);
        assertTrue(withFeature.rateLimited());
        assertEquals(10_000L, withFeature.retryAfterMillis());

        RateLimitSignal withoutFeature =
                ResponseClassifier.classify(
                        response,
                        java.util.List.of(TriggerRule.status(429)),
                        NOW,
                        null,
                        false);
        assertFalse(withoutFeature.rateLimited());
        assertEquals(RateLimitSignal.Outcome.NEUTRAL, withoutFeature.outcome());
    }

    @Test
    void rateLimitResetHeaderSuppliesRetryAfterFallback() {
        RateLimitSignal signal =
                ResponseClassifier.classify(
                        header("HTTP/1.1 429 Too Many Requests\r\nRateLimit-Reset: 30\r\n\r\n"),
                        DEFAULT_CODES,
                        NOW);
        assertTrue(signal.rateLimited());
        assertEquals(30_000L, signal.retryAfterMillis());
    }

    @Test
    void challengeAndErrorsAreNeutralNotSuccesses() {
        RateLimitSignal challenge =
                ResponseClassifier.classify(
                        header("HTTP/1.1 403 Forbidden\r\nCf-Mitigated: challenge\r\n\r\n"),
                        Set.of(429, 403),
                        NOW);
        assertFalse(challenge.rateLimited());
        assertEquals(RateLimitSignal.Outcome.NEUTRAL, challenge.outcome());

        assertEquals(
                RateLimitSignal.Outcome.SUCCESS,
                ResponseClassifier.classify(
                                header("HTTP/1.1 200 OK\r\n\r\n"), DEFAULT_CODES, NOW)
                        .outcome());
        assertEquals(
                RateLimitSignal.Outcome.SUCCESS,
                ResponseClassifier.classify(
                                header("HTTP/1.1 302 Found\r\n\r\n"), DEFAULT_CODES, NOW)
                        .outcome());
        assertEquals(
                RateLimitSignal.Outcome.NEUTRAL,
                ResponseClassifier.classify(
                                header("HTTP/1.1 404 Not Found\r\n\r\n"), DEFAULT_CODES, NOW)
                        .outcome());
        assertEquals(
                RateLimitSignal.Outcome.NEUTRAL,
                ResponseClassifier.classify(
                                header("HTTP/1.1 500 Error\r\n\r\n"), DEFAULT_CODES, NOW)
                        .outcome());
    }

    @Test
    void rateLimitRemainingZeroCanTriggerProactivePacing() {
        HttpResponseHeader response =
                header(
                        "HTTP/1.1 200 OK\r\n"
                                + "X-RateLimit-Remaining: 0\r\n"
                                + "X-RateLimit-Reset: 45\r\n\r\n");
        RateLimitSignal proactive =
                ResponseClassifier.classify(
                        response,
                        java.util.List.of(TriggerRule.status(429)),
                        NOW,
                        null,
                        false,
                        true);
        assertTrue(proactive.rateLimited());
        assertEquals(45_000L, proactive.retryAfterMillis());

        RateLimitSignal disabled =
                ResponseClassifier.classify(
                        response,
                        java.util.List.of(TriggerRule.status(429)),
                        NOW,
                        null,
                        false,
                        false);
        assertFalse(disabled.rateLimited());
        assertEquals(RateLimitSignal.Outcome.SUCCESS, disabled.outcome());
    }

    @Test
    void additionalVendorsAreIdentified() {
        assertEquals(
                "AWS API Gateway",
                ResponseClassifier.identifyVendor(
                        header(
                                "HTTP/1.1 429 x\r\n"
                                        + "x-amzn-ErrorType: TooManyRequestsException\r\n\r\n")));
        assertEquals(
                "CloudFront",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nX-Amz-Cf-Id: abc\r\n\r\n")));
        assertEquals(
                "Fastly",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nX-Fastly-Request-Id: abc\r\n\r\n")));
        assertEquals(
                "Azure Front Door",
                ResponseClassifier.identifyVendor(
                        header("HTTP/1.1 429 x\r\nX-Azure-Ref: abc\r\n\r\n")));
    }
}
