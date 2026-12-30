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
package com.crimsonwall.crimsonratelimit.api;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.probe.PreflightProbeService;
import com.crimsonwall.crimsonratelimit.probe.ProbeResult;
import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.util.LinkedHashMap;
import java.util.Map;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * ZAP API implementor for the CrimsonRateLimit add-on.
 *
 * <p>Exposes adaptive throttling state and configuration so automation (packaged scans, CI
 * pipelines) can observe which hosts are being paced, tune the policy, pause/resume individual
 * hosts, and reset per-host state between scan jobs.
 */
public class CrimsonRateLimitAPI extends ApiImplementor {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonRateLimitAPI.class);

    private static final String PREFIX = "crimsonratelimit";

    private static final String VIEW_STATUS = "status";
    private static final String VIEW_HOSTS = "hosts";
    private static final String VIEW_HOST = "host";
    private static final String VIEW_CONFIG = "config";
    private static final String VIEW_EVENTS = "events";

    private static final String ACTION_SET_ENABLED = "setEnabled";
    private static final String ACTION_RESET_HOST = "resetHost";
    private static final String ACTION_RESET_ALL = "resetAll";
    private static final String ACTION_SET_OBSERVE_ONLY = "setObserveOnly";
    private static final String ACTION_SET_HOST_PAUSED = "setHostPaused";
    private static final String ACTION_SET_PROFILE = "setProfile";
    private static final String ACTION_SET_TRIGGER_CODES = "setTriggerCodes";
    private static final String ACTION_SET_OPTION = "setOption";
    private static final String ACTION_SET_HOST_OVERRIDE = "setHostOverride";
    private static final String ACTION_PROBE_URL = "probeUrl";

    private static final String PARAM_HOST = "host";
    private static final String PARAM_ENABLED = "enabled";
    private static final String PARAM_PAUSED = "paused";
    private static final String PARAM_OBSERVE_ONLY = "observeOnly";
    private static final String PARAM_PROFILE = "profile";
    private static final String PARAM_CODES = "codes";
    private static final String PARAM_NAME = "name";
    private static final String PARAM_VALUE = "value";
    private static final String PARAM_DELAY_MS = "delayMs";
    private static final String PARAM_COOLDOWN_MS = "cooldownMs";
    private static final String PARAM_URL = "url";

    private final ExtensionCrimsonRateLimit extension;

    /**
     * Creates the API implementor.
     *
     * @param extension the parent extension
     */
    @SuppressWarnings("this-escape")
    public CrimsonRateLimitAPI(ExtensionCrimsonRateLimit extension) {
        this.extension = extension;

        addApiView(new ApiView(VIEW_STATUS));
        addApiView(new ApiView(VIEW_HOSTS));
        addApiView(new ApiView(VIEW_HOST, new String[] {PARAM_HOST}));
        addApiView(new ApiView(VIEW_CONFIG));
        addApiView(new ApiView(VIEW_EVENTS, new String[] {}, new String[] {PARAM_HOST}));

        addApiAction(new ApiAction(ACTION_SET_ENABLED, new String[] {PARAM_ENABLED}));
        addApiAction(new ApiAction(ACTION_RESET_HOST, new String[] {PARAM_HOST}));
        addApiAction(new ApiAction(ACTION_RESET_ALL));
        addApiAction(new ApiAction(ACTION_SET_OBSERVE_ONLY, new String[] {PARAM_OBSERVE_ONLY}));
        addApiAction(
                new ApiAction(
                        ACTION_SET_HOST_PAUSED, new String[] {PARAM_HOST, PARAM_PAUSED}));
        addApiAction(new ApiAction(ACTION_SET_PROFILE, new String[] {PARAM_PROFILE}));
        addApiAction(new ApiAction(ACTION_SET_TRIGGER_CODES, new String[] {PARAM_CODES}));
        addApiAction(
                new ApiAction(
                        ACTION_SET_OPTION, new String[] {PARAM_NAME, PARAM_VALUE}));
        addApiAction(
                new ApiAction(
                        ACTION_SET_HOST_OVERRIDE,
                        new String[] {PARAM_HOST, PARAM_DELAY_MS, PARAM_COOLDOWN_MS}));
        addApiAction(new ApiAction(ACTION_PROBE_URL, new String[] {PARAM_URL}));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_STATUS:
                return handleViewStatus();
            case VIEW_HOSTS:
                return handleViewHosts();
            case VIEW_HOST:
                return handleViewHost(params);
            case VIEW_CONFIG:
                return handleViewConfig();
            case VIEW_EVENTS:
                return handleViewEvents(params);
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_SET_ENABLED:
                return handleActionSetEnabled(params);
            case ACTION_RESET_HOST:
                return handleActionResetHost(params);
            case ACTION_RESET_ALL:
                engine().clearAll();
                return ApiResponseElement.OK;
            case ACTION_SET_OBSERVE_ONLY:
                return handleActionSetObserveOnly(params);
            case ACTION_SET_HOST_PAUSED:
                return handleActionSetHostPaused(params);
            case ACTION_SET_PROFILE:
                return handleActionSetProfile(params);
            case ACTION_SET_TRIGGER_CODES:
                return handleActionSetTriggerCodes(params);
            case ACTION_SET_OPTION:
                return handleActionSetOption(params);
            case ACTION_SET_HOST_OVERRIDE:
                return handleActionSetHostOverride(params);
            case ACTION_PROBE_URL:
                return handleActionProbeUrl(params);
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    /**
     * Returns the engine, guarding against an in-flight call racing a dynamic unload.
     *
     * @return the engine
     * @throws ApiException when the extension has been unloaded
     */
    private RateLimitEngine engine() throws ApiException {
        RateLimitEngine engine = extension.getEngine();
        if (engine == null) {
            throw new ApiException(ApiException.Type.NO_IMPLEMENTOR);
        }
        return engine;
    }

    private CrimsonRateLimitParam config() throws ApiException {
        CrimsonRateLimitParam config = extension.getParam();
        if (config == null) {
            throw new ApiException(ApiException.Type.NO_IMPLEMENTOR);
        }
        return config;
    }

    private ApiResponse handleViewStatus() throws ApiException {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("enabled", String.valueOf(extension.isThrottlingEnabled()));
        fields.put("observeOnly", String.valueOf(config().isObserveOnly()));
        fields.put("hosts", String.valueOf(engine().hostCount()));
        fields.put("armedHosts", String.valueOf(engine().armedHostCount()));
        return new ApiResponseSet<>("status", fields);
    }

    private ApiResponse handleViewConfig() throws ApiException {
        CrimsonRateLimitParam config = config();
        ThrottlePolicy policy = engine().getPolicy();
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("enabled", String.valueOf(config.isEnabled()));
        fields.put("observeOnly", String.valueOf(config.isObserveOnly()));
        fields.put("profile", config.getProfile());
        fields.put("triggerCodes", config.getTriggerCodes());
        fields.put("triggerRules", config.getTriggerRules());
        fields.put("usePresetTriggerRules", String.valueOf(config.isUsePresetTriggerRules()));
        fields.put("triggerOnRetryAfter", String.valueOf(config.isTriggerOnRetryAfter()));
        fields.put(
                "triggerOnRateLimitHeaders",
                String.valueOf(config.isTriggerOnRateLimitHeaders()));
        fields.put("onlyInScope", String.valueOf(config.isOnlyInScope()));
        fields.put("excludedHosts", config.getExcludedHosts());
        fields.put("predictiveHeadersEnabled", String.valueOf(config.isPredictiveHeadersEnabled()));
        fields.put("probeEnabled", String.valueOf(config.isProbeEnabled()));
        fields.put("probeAuto", String.valueOf(config.isProbeAuto()));
        fields.put("probeMethod", config.getProbeMethod());
        fields.put("probeRequests", String.valueOf(config.getProbeRequests()));
        fields.put("probeIntervalMs", String.valueOf(config.getProbeIntervalMs()));
        fields.put("probeAutoPace", String.valueOf(config.isProbeAutoPace()));
        fields.put("throttleScanners", String.valueOf(config.isThrottleScanners()));
        fields.put("throttleSpiders", String.valueOf(config.isThrottleSpiders()));
        fields.put("throttleManualAndProxy", String.valueOf(config.isThrottleManualAndProxy()));
        fields.put("detectManualAndProxy", String.valueOf(config.isDetectManualAndProxy()));
        fields.put("initialDelayMs", String.valueOf(policy.initialDelayMs));
        fields.put("multiplier", String.valueOf(policy.multiplier));
        fields.put("maxDelayMs", String.valueOf(policy.maxDelayMs));
        fields.put("minDelayMs", String.valueOf(policy.minDelayMs));
        fields.put("successThreshold", String.valueOf(policy.successThreshold));
        fields.put("decayDivisor", String.valueOf(policy.decayDivisor));
        fields.put("honorRetryAfter", String.valueOf(policy.honorRetryAfter));
        fields.put("retryAfterMultiplier", String.valueOf(policy.retryAfterMultiplier));
        fields.put("cooldownCapMs", String.valueOf(policy.cooldownCapMs));
        fields.put("fallbackCooldownMs", String.valueOf(policy.fallbackCooldownMs));
        fields.put("jitterPercent", String.valueOf(policy.jitterPercent));
        fields.put("idleEvictionMs", String.valueOf(policy.idleEvictionMs));
        fields.put("tagHistory", String.valueOf(config.isTagHistory()));
        fields.put("zapAlertsEnabled", String.valueOf(config.isZapAlertsEnabled()));
        fields.put("notificationsEnabled", String.valueOf(config.isNotificationsEnabled()));
        return new ApiResponseSet<>("config", fields);
    }

    private ApiResponse handleViewHosts() throws ApiException {
        ApiResponseList list = new ApiResponseList("hosts");
        for (HostState.HostSnapshot snapshot : engine().snapshot()) {
            list.addItem(toResponse(snapshot));
        }
        return list;
    }

    private ApiResponse handleViewEvents(JSONObject params) throws ApiException {
        String host = params.has(PARAM_HOST) ? params.getString(PARAM_HOST) : null;
        ApiResponseList list = new ApiResponseList("events");
        for (EngineEvent event : engine().events(host, 200)) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("timestamp", String.valueOf(event.timestamp()));
            fields.put("host", event.host());
            fields.put("type", event.type().name());
            fields.put("statusCode", String.valueOf(event.statusCode()));
            fields.put("retryAfterMs", String.valueOf(event.retryAfterMs()));
            fields.put("vendor", event.vendor());
            fields.put("delayMs", String.valueOf(event.delayMs()));
            fields.put("cooldownRemainingMs", String.valueOf(event.cooldownRemainingMs()));
            fields.put("detail", event.detail());
            list.addItem(new ApiResponseSet<>("event", fields));
        }
        return list;
    }

    private ApiResponse handleViewHost(JSONObject params) throws ApiException {
        String host = params.getString(PARAM_HOST);
        HostState.HostSnapshot snapshot = engine().snapshot(host);
        if (snapshot == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST);
        }
        return toResponse(snapshot);
    }

    private ApiResponse handleActionSetEnabled(JSONObject params) throws ApiException {
        boolean enabled = params.getBoolean(PARAM_ENABLED);
        config().setEnabled(enabled);
        extension.applyPolicy();
        LOGGER.info("Adaptive throttling {} via API", enabled ? "enabled" : "disabled");
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionSetObserveOnly(JSONObject params) throws ApiException {
        boolean observeOnly = params.getBoolean(PARAM_OBSERVE_ONLY);
        config().setObserveOnly(observeOnly);
        extension.applyPolicy();
        LOGGER.info("Observe-only mode {} via API", observeOnly ? "enabled" : "disabled");
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionResetHost(JSONObject params) throws ApiException {
        String host = params.getString(PARAM_HOST);
        RateLimitEngine engine = engine();
        HostState.HostSnapshot snapshot = engine.snapshot(host);
        if (snapshot == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST);
        }
        engine.resetHost(host);
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionSetHostPaused(JSONObject params) throws ApiException {
        String host = params.getString(PARAM_HOST);
        boolean paused = params.getBoolean(PARAM_PAUSED);
        if (!engine().setHostPaused(host, paused)) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST);
        }
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionSetProfile(JSONObject params) throws ApiException {
        String profile = params.getString(PARAM_PROFILE);
        if (!Profiles.exists(profile)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, profile);
        }
        config().applyProfile(profile);
        extension.applyPolicy();
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionSetTriggerCodes(JSONObject params) throws ApiException {
        String codes = params.getString(PARAM_CODES);
        try {
            CrimsonRateLimitParam.strictParseTriggerCodes(codes);
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
        config().setTriggerCodes(codes);
        extension.applyPolicy();
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionSetHostOverride(JSONObject params) throws ApiException {
        String host = params.getString(PARAM_HOST);
        long delayMs;
        long cooldownMs;
        try {
            delayMs = parseLong(params.getString(PARAM_DELAY_MS));
            cooldownMs = parseLong(params.getString(PARAM_COOLDOWN_MS));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
        if (delayMs < 0 || cooldownMs < 0) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER, "Delay and cooldown must be >= 0");
        }
        if (!engine().forceHostOverride(host, delayMs, cooldownMs)) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST);
        }
        return ApiResponseElement.OK;
    }

    private ApiResponse handleActionProbeUrl(JSONObject params) throws ApiException {
        if (!config().isProbeEnabled()) {
            throw new ApiException(ApiException.Type.DISABLED);
        }
        PreflightProbeService service = extension.getProbeService();
        if (service == null) {
            throw new ApiException(ApiException.Type.NO_IMPLEMENTOR);
        }
        String url = params.getString(PARAM_URL);
        ProbeResult result = service.run(url);
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("url", result.url());
        fields.put("host", result.host());
        fields.put("method", result.method());
        fields.put("attempts", String.valueOf(result.attempts()));
        fields.put("maxAttempts", String.valueOf(result.maxAttempts()));
        fields.put("rateLimited", String.valueOf(result.rateLimited()));
        fields.put("firstSignalAttempt", String.valueOf(result.firstSignalAttempt()));
        fields.put("lastStatusCode", String.valueOf(result.lastStatusCode()));
        fields.put("retryAfterMs", String.valueOf(result.retryAfterMs()));
        fields.put("limit", String.valueOf(result.limit()));
        fields.put("remaining", String.valueOf(result.remaining()));
        fields.put("resetMillis", String.valueOf(result.resetMillis()));
        fields.put("suggestedDelayMs", String.valueOf(result.suggestedDelayMs()));
        fields.put("cooldownMs", String.valueOf(result.cooldownMs()));
        fields.put("elapsedMs", String.valueOf(result.elapsedMs()));
        fields.put("error", result.error() == null ? "" : result.error());
        return new ApiResponseSet<>("probe", fields);
    }

    private ApiResponse handleActionSetOption(JSONObject params) throws ApiException {
        String name = params.getString(PARAM_NAME);
        String value = params.getString(PARAM_VALUE);
        CrimsonRateLimitParam config = config();
        try {
            switch (name == null ? "" : name.trim().toLowerCase(java.util.Locale.ROOT)) {
                case "enabled" -> config.setEnabled(parseBoolean(value));
                case "observeonly" -> config.setObserveOnly(parseBoolean(value));
                case "onlyinscope" -> config.setOnlyInScope(parseBoolean(value));
                case "excludedhosts" -> config.setExcludedHosts(value);
                case "profile" -> {
                    if (!Profiles.exists(value)) {
                        throw new IllegalArgumentException("Unknown profile: " + value);
                    }
                    config.applyProfile(value);
                }
                case "triggercodes" -> {
                    CrimsonRateLimitParam.strictParseTriggerCodes(value);
                    config.setTriggerCodes(value);
                }
                case "triggerrules" -> {
                    com.crimsonwall.crimsonratelimit.detect.TriggerRule.parseStrict(value);
                    config.setTriggerRules(value);
                }
                case "usepresetrules" -> config.setUsePresetTriggerRules(parseBoolean(value));
                case "triggeronretryafter" -> config.setTriggerOnRetryAfter(parseBoolean(value));
                case "triggeronratelimitheaders" ->
                        config.setTriggerOnRateLimitHeaders(parseBoolean(value));
                case "predictiveheadersenabled" ->
                        config.setPredictiveHeadersEnabled(parseBoolean(value));
                case "probeenabled" -> config.setProbeEnabled(parseBoolean(value));
                case "probeauto" -> config.setProbeAuto(parseBoolean(value));
                case "probemethod" -> {
                    String method = value == null ? "" : value.trim().toUpperCase(java.util.Locale.ROOT);
                    if (!"HEAD".equals(method)
                            && !"OPTIONS".equals(method)
                            && !"GET".equals(method)) {
                        throw new IllegalArgumentException("Unsupported probe method: " + value);
                    }
                    config.setProbeMethod(method);
                }
                case "proberequests" -> config.setProbeRequests((int) parseLong(value));
                case "probeintervalms" -> config.setProbeIntervalMs(parseLong(value));
                case "probeautopace" -> config.setProbeAutoPace(parseBoolean(value));
                case "throttlescanners" -> config.setThrottleScanners(parseBoolean(value));
                case "throttlespiders" -> config.setThrottleSpiders(parseBoolean(value));
                case "throttlemanualandproxy" ->
                        config.setThrottleManualAndProxy(parseBoolean(value));
                case "detectmanualandproxy" -> config.setDetectManualAndProxy(parseBoolean(value));
                case "taghistory" -> config.setTagHistory(parseBoolean(value));
                case "zapalertsenabled" -> config.setZapAlertsEnabled(parseBoolean(value));
                case "notificationsenabled" -> config.setNotificationsEnabled(parseBoolean(value));
                case "initialdelayms" -> config.setInitialDelayMs(parseLong(value));
                case "multiplier" -> config.setMultiplier(parseDouble(value));
                case "maxdelayms" -> config.setMaxDelayMs(parseLong(value));
                case "mindelayms" -> config.setMinDelayMs(parseLong(value));
                case "successthreshold" -> config.setSuccessThreshold(
                        (int) parseLong(value));
                case "decaydivisor" -> config.setDecayDivisor(parseDouble(value));
                case "honorretryafter" -> config.setHonorRetryAfter(parseBoolean(value));
                case "retryaftermultiplier" ->
                        config.setRetryAfterMultiplier(parseDouble(value));
                case "cooldowncapms" -> config.setCooldownCapMs(parseLong(value));
                case "fallbackcooldownms" -> config.setFallbackCooldownMs(parseLong(value));
                case "jitterpercent" -> config.setJitterPercent((int) parseLong(value));
                case "idleevictionms" -> config.setIdleEvictionMs(parseLong(value));
                default -> throw new IllegalArgumentException("Unknown option: " + name);
            }
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
        extension.applyPolicy();
        return ApiResponseElement.OK;
    }

    private static boolean parseBoolean(String value) {
        if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value)) {
            throw new IllegalArgumentException("Expected true or false, got: " + value);
        }
        return Boolean.parseBoolean(value);
    }

    private static long parseLong(String value) {
        try {
            return Long.parseLong(value.trim());
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Expected an integer, got: " + value);
        }
    }

    private static double parseDouble(String value) {
        try {
            return Double.parseDouble(value.trim());
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Expected a number, got: " + value);
        }
    }

    private static ApiResponseSet<String> toResponse(HostState.HostSnapshot snapshot) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("host", snapshot.host());
        fields.put("status", snapshot.status().name());
        fields.put("paused", String.valueOf(snapshot.paused()));
        fields.put("currentDelayMs", String.valueOf(snapshot.currentDelayMs()));
        fields.put("cooldownRemainingMs", String.valueOf(snapshot.cooldownRemainingMs()));
        fields.put("signals", String.valueOf(snapshot.signals()));
        fields.put("gatedRequests", String.valueOf(snapshot.gatedRequests()));
        fields.put("lastSignalAt", String.valueOf(snapshot.lastSignalAt()));
        fields.put("lastVendor", snapshot.lastVendor());
        fields.put("lastStatusCode", String.valueOf(snapshot.lastStatusCode()));
        fields.put("lastRetryAfterMs", String.valueOf(snapshot.lastRetryAfterMs()));
        fields.put("lastHistoryId", String.valueOf(snapshot.lastHistoryId()));
        fields.put("successStreak", String.valueOf(snapshot.successStreak()));
        return new ApiResponseSet<>("host", fields);
    }
}
