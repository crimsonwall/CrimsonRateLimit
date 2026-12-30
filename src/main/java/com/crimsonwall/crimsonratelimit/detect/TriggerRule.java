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
import java.util.List;
import java.util.Locale;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/**
 * A rule that decides whether an HTTP response is a rate-limit signal.
 *
 * <p>A rule matches on a status code and, optionally, on a response header value and/or a body
 * substring. Header and body comparisons are case-insensitive and use "contains" semantics so
 * that rules stay robust across vendor variations. This allows vendor defaults such as AWS WAF's
 * {@code 403 + x-amzn-waf-action: block} or nginx's {@code 503 + Server: nginx} to be detected
 * without throttling every unrelated 403/503 response.
 *
 * @param statusCode the HTTP status code to match
 * @param headerName optional response header name ("" for no header condition)
 * @param headerValueContains optional case-insensitive substring the header must contain
 *        ("" means the header only has to be present when {@code headerName} is set)
 * @param bodyContains optional case-insensitive body substring ("" for no body condition)
 */
public record TriggerRule(
        int statusCode, String headerName, String headerValueContains, String bodyContains) {

    /** Compact constructor normalising and validating the rule. */
    public TriggerRule {
        if (statusCode < 100 || statusCode > 599) {
            throw new IllegalArgumentException("Invalid HTTP status code: " + statusCode);
        }
        headerName = headerName == null ? "" : headerName.trim();
        headerValueContains = headerValueContains == null ? "" : headerValueContains.trim();
        bodyContains = bodyContains == null ? "" : bodyContains.trim();
        if (headerName.isEmpty() && !headerValueContains.isEmpty()) {
            throw new IllegalArgumentException("Header value condition requires a header name");
        }
    }

    /**
     * Creates an unconditional status-code rule.
     *
     * @param statusCode the status code
     * @return the rule
     */
    public static TriggerRule status(int statusCode) {
        return new TriggerRule(statusCode, "", "", "");
    }

    /**
     * Creates a status-code rule qualified by a header value.
     *
     * @param statusCode the status code
     * @param headerName the response header name
     * @param valueContains case-insensitive substring the header value must contain; empty means
     *        only presence is required
     * @return the rule
     */
    public static TriggerRule header(int statusCode, String headerName, String valueContains) {
        return new TriggerRule(statusCode, headerName, valueContains, "");
    }

    /**
     * Creates a status-code rule qualified by a response-body substring.
     *
     * @param statusCode the status code
     * @param bodyContains case-insensitive substring the body must contain
     * @return the rule
     */
    public static TriggerRule body(int statusCode, String bodyContains) {
        return new TriggerRule(statusCode, "", "", bodyContains);
    }

    /**
     * Returns whether this rule has any condition beyond the status code.
     *
     * @return {@code true} when a header or body condition is present
     */
    public boolean isConditional() {
        return !headerName.isEmpty() || !bodyContains.isEmpty();
    }

    /**
     * Returns whether this rule needs the response body to be inspected.
     *
     * @return {@code true} when a body condition is present
     */
    public boolean needsBody() {
        return !bodyContains.isEmpty();
    }

    /**
     * Tests this rule against a response.
     *
     * @param header the response header
     * @param body the response body text, may be null when not needed
     * @return {@code true} when the response matches
     */
    public boolean matches(HttpResponseHeader header, String body) {
        if (header == null || header.getStatusCode() != statusCode) {
            return false;
        }
        if (!headerName.isEmpty()) {
            String value = getHeader(header, headerName);
            if (value == null) {
                return false;
            }
            if (!headerValueContains.isEmpty()
                    && !value.toLowerCase(Locale.ROOT)
                            .contains(headerValueContains.toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        if (!bodyContains.isEmpty()) {
            if (body == null
                    || !body.toLowerCase(Locale.ROOT)
                            .contains(bodyContains.toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns a human-readable description of this rule.
     *
     * @return the description
     */
    public String describe() {
        StringBuilder sb = new StringBuilder().append(statusCode);
        if (!headerName.isEmpty()) {
            sb.append(" with ").append(headerName);
            if (!headerValueContains.isEmpty()) {
                sb.append(" containing \"").append(headerValueContains).append('"');
            }
        }
        if (!bodyContains.isEmpty()) {
            sb.append(" with body containing \"").append(bodyContains).append('"');
        }
        return sb.toString();
    }

    /**
     * Parses a user-entered rule list. Entries are separated by newlines or semicolons. Each entry
     * is either a status code ({@code 429}), {@code code|Header|valueContains} for a header
     * condition ({@code 403|x-amzn-waf-action|block}), or {@code code|body|text} for a body
     * substring condition.
     *
     * @param spec the raw specification, may be null or empty
     * @return the parsed rules, in order
     * @throws IllegalArgumentException when an entry is malformed
     */
    public static List<TriggerRule> parseStrict(String spec) {
        List<TriggerRule> rules = new ArrayList<>();
        if (spec == null || spec.trim().isEmpty()) {
            return rules;
        }
        for (String rawEntry : spec.split("[;\\n\\r]+")) {
            String entry = rawEntry.trim();
            if (entry.isEmpty()) {
                continue;
            }
            String[] parts = entry.split("\\|", -1);
            if (parts.length == 1) {
                rules.add(status(parseCode(parts[0].trim())));
            } else if (parts.length == 3) {
                String headerName = parts[1].trim();
                if (headerName.isEmpty()) {
                    throw new IllegalArgumentException("Missing header name in rule: " + entry);
                }
                int code = parseCode(parts[0].trim());
                if ("body".equalsIgnoreCase(headerName)) {
                    String bodyText = parts[2].trim();
                    if (bodyText.isEmpty()) {
                        throw new IllegalArgumentException("Missing body text in rule: " + entry);
                    }
                    rules.add(body(code, bodyText));
                } else {
                    rules.add(header(code, headerName, parts[2].trim()));
                }
            } else {
                throw new IllegalArgumentException(
                        "Invalid rule \"" + entry + "\" (expected CODE or CODE|Header|value)");
            }
        }
        return rules;
    }

    private static int parseCode(String value) {
        try {
            int code = Integer.parseInt(value);
            if (code < 100 || code > 599) {
                throw new IllegalArgumentException("Status code out of range: " + value);
            }
            return code;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid status code: " + value);
        }
    }

    private static String getHeader(HttpHeader header, String name) {
        try {
            return header.getHeader(name);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
