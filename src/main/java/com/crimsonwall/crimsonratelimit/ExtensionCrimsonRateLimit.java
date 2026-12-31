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
package com.crimsonwall.crimsonratelimit;

import com.crimsonwall.crimsonratelimit.alert.CrimsonAlertHelper;
import com.crimsonwall.crimsonratelimit.api.CrimsonRateLimitAPI;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.events.CrimsonEventPublisher;
import com.crimsonwall.crimsonratelimit.listener.RateLimitSenderListener;
import com.crimsonwall.crimsonratelimit.notify.CrimsonNotifier;
import com.crimsonwall.crimsonratelimit.probe.PreflightProbeService;
import com.crimsonwall.crimsonratelimit.probe.ProbeResult;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import com.crimsonwall.crimsonratelimit.ui.CrimsonRateLimitPanel;
import com.crimsonwall.crimsonratelimit.ui.OptionsCrimsonRateLimitPanel;
import java.net.URI;
import java.net.URL;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.swing.ImageIcon;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.extension.OptionsChangedListener;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.EventConsumer;
import org.zaproxy.zap.model.ScanController;
import org.zaproxy.zap.model.ScanEventPublisher;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Main extension class for the CrimsonRateLimit add-on.
 *
 * <p>Wires a {@link RateLimitSenderListener} into ZAP's {@link HttpSender} pipeline, owns the
 * {@link RateLimitEngine}, and registers the options panel, status panel, session listener, and
 * ZAP API. Options changes are applied by building a fresh {@link ThrottlePolicy} and swapping it
 * into the engine atomically.
 */
public class ExtensionCrimsonRateLimit extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonRateLimit.class);

    public static final String NAME = "ExtensionCrimsonRateLimit";

    /** Host key used when a message URI cannot be resolved. */
    public static final String UNKNOWN_HOST = "unknown";

    private static final String ASCAN_PUBLISHER =
            "org.zaproxy.zap.extension.ascan.ActiveScanEventPublisher";
    private static final String SPIDER_PUBLISHER =
            "org.zaproxy.addon.spider.SpiderEventPublisher";
    private static final String ASCAN_EXTENSION = "ExtensionActiveScan";
    private static final String SPIDER_EXTENSION = "ExtensionSpider2";
    private static final int MAX_SCHEMES = 10_000;

    // Scheme by host key, for the probe action in the panel.
    private final Map<String, String> schemes = new ConcurrentHashMap<>();
    private volatile EventConsumer scanStopConsumer;

    /** The i18n prefix. */
    protected static final String PREFIX = "crimsonratelimit";

    private volatile ExtensionHook extensionHookRef;
    private volatile SessionChangedListener sessionListener;
    private volatile OptionsChangedListener optionsChangedListener;
    private volatile CrimsonRateLimitParam param;
    private volatile RateLimitEngine engine;
    private volatile RateLimitSenderListener senderListener;
    private volatile OptionsCrimsonRateLimitPanel optionsPanel;
    private volatile CrimsonRateLimitPanel statusPanel;
    private volatile CrimsonRateLimitAPI apiImplementor;
    private volatile CrimsonNotifier notifier;
    private volatile PreflightProbeService probeService;
    private volatile CrimsonEventPublisher eventPublisher;

    /** Creates the extension and sets the i18n prefix. */
    @SuppressWarnings("this-escape")
    public ExtensionCrimsonRateLimit() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    /**
     * Registers the configuration, sender listener, UI panels, session listener, and API.
     *
     * @param extensionHook the ZAP extension hook
     */
    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        this.param = new CrimsonRateLimitParam();
        extensionHook.addOptionsParamSet(param);

        this.engine = new RateLimitEngine(param.buildPolicy(), RateLimitEngine.SYSTEM_TIME);
        this.notifier = new CrimsonNotifier(this);
        this.engine.addListener(notifier);
        this.probeService = new PreflightProbeService(this);
        this.eventPublisher = new CrimsonEventPublisher();
        this.engine.addListener(eventPublisher);
        this.eventPublisher.register();

        this.senderListener = new RateLimitSenderListener(this);
        extensionHook.addHttpSenderListener(senderListener);
        this.extensionHookRef = extensionHook;
        registerScanStopConsumer();

        // Reset all per-host state when the session changes.
        this.sessionListener =
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        RateLimitEngine current = engine;
                        if (current != null) {
                            current.clearAll();
                        }
                        PreflightProbeService probes = probeService;
                        if (probes != null) {
                            probes.clear();
                        }
                        schemes.clear();
                        CrimsonAlertHelper.resetDeduplication();
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        RateLimitEngine current = engine;
                        if (current != null) {
                            current.clearAll();
                        }
                        PreflightProbeService probes = probeService;
                        if (probes != null) {
                            probes.clear();
                        }
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // No action: per-host pacing state does not depend on scope.
                    }

                    @Override
                    public void sessionModeChanged(Control.Mode mode) {
                        // The listener reads the mode in its wait loop.
                    }
                };
        extensionHook.addSessionListener(sessionListener);

        this.optionsChangedListener =
                options ->
                        javax.swing.SwingUtilities.invokeLater(
                                () -> {
                                    applyPolicy();
                                    CrimsonRateLimitPanel panel = statusPanel;
                                    if (panel != null) {
                                        panel.refreshFromEngine();
                                    }
                                });
        extensionHook.addOptionsChangedListener(optionsChangedListener);

        if (hasView()) {
            addViewComponents(extensionHook);
        }

        try {
            this.apiImplementor = new CrimsonRateLimitAPI(this);
            extensionHook.addApiImplementor(apiImplementor);
            LOGGER.info("Crimson Rate Limit API registered");
        } catch (RuntimeException e) {
            LOGGER.warn("Failed to register API", e);
        }

        LOGGER.info("Crimson Rate Limit extension hooked successfully");
    }

    // Builds all user interface parts. A test calls this method without a window.
    void addViewComponents(ExtensionHook extensionHook) {
        extensionHook.getHookView().addStatusPanel(getStatusPanel());
        extensionHook.getHookView().addOptionPanel(getOptionsPanel());
        engine.addListener(getStatusPanel());
    }

    /** Ends the pacing waits of a scan when ZAP reports that the scan stopped. */
    private void registerScanStopConsumer() {
        scanStopConsumer =
                event -> {
                    RateLimitSenderListener listener = senderListener;
                    if (listener != null) {
                        onScanStopped(
                                listener,
                                event.getPublisher().getPublisherName(),
                                event.getParameters());
                    }
                };
        for (String publisher : new String[] {ASCAN_PUBLISHER, SPIDER_PUBLISHER}) {
            ZAP.getEventBus()
                    .registerConsumer(
                            scanStopConsumer, publisher, ScanEventPublisher.SCAN_STOPPED_EVENT);
        }
    }

    /**
     * Releases the waiting threads of a stopped scan. A waiting thread does not know its scan. The
     * threads are released only when no other scan of the same type runs.
     *
     * @param listener the listener that holds the waiting threads
     * @param publisher the name of the event publisher
     * @param parameters the event parameters, or {@code null}
     */
    public void onScanStopped(
            RateLimitSenderListener listener, String publisher, Map<String, String> parameters) {
        boolean activeScan = publisher.startsWith(ASCAN_PUBLISHER);
        // Attack mode has its own scanner. The scan list does not include it.
        // Thus a release could send its waiting requests into a ban.
        if (activeScan && getZapMode() == Control.Mode.attack) {
            return;
        }
        String id = parameters == null ? null : parameters.get(ScanEventPublisher.SCAN_ID);
        if (otherScanRuns(activeScan ? ASCAN_EXTENSION : SPIDER_EXTENSION, id)) {
            return;
        }
        if (activeScan) {
            listener.releaseScannerWaits();
        } else {
            listener.releaseSpiderWaits();
        }
    }

    /**
     * Returns whether a scan other than the stopped scan runs. Without an answer it returns
     * {@code true}, because a release could send requests into a ban.
     *
     * @param extensionName the extension that controls the scans
     * @param stoppedId the ID of the stopped scan, or {@code null}
     * @return {@code true} when another scan can have waiting threads
     */
    protected boolean otherScanRuns(String extensionName, String stoppedId) {
        Control control = Control.getSingleton();
        if (control == null
                || !(control.getExtensionLoader().getExtension(extensionName)
                        instanceof ScanController<?> controller)) {
            return true;
        }
        return otherScanRuns(controller, stoppedId);
    }

    // Returns whether the controller has a scan that runs and has a different ID.
    static boolean otherScanRuns(ScanController<?> controller, String stoppedId) {
        return controller.getActiveScans().stream()
                .anyMatch(
                        scan ->
                                !String.valueOf(scan.getScanId()).equals(stoppedId)
                                        && !scan.isStopped());
    }

    /**
     * Returns the current ZAP mode.
     *
     * @return the mode, or {@code null} when ZAP is not running
     */
    public Control.Mode getZapMode() {
        Control control = Control.getSingleton();
        return control != null ? control.getMode() : null;
    }

    /**
     * Returns the URL scheme that was last used for a host key.
     *
     * @param host the host key
     * @return "http" or "https"
     */
    public String getScheme(String host) {
        return schemes.getOrDefault(host, host.endsWith(":443") ? "https" : "http");
    }

    /**
     * Applies the persisted configuration once the options framework has loaded it.
     */
    @Override
    public void postInit() {
        super.postInit();
        applyPolicy();
    }

    /**
     * Indicates this extension supports dynamic unload.
     *
     * @return {@code true}
     */
    @Override
    public boolean canUnload() {
        return true;
    }

    /**
     * Detaches the sender listener and releases state when the extension is unloaded.
     */
    @Override
    public void unload() {
        super.unload();

        CrimsonRateLimitPanel panel = statusPanel;
        if (panel != null) {
            panel.disposePanel();
        }
        ExtensionHook hook = extensionHookRef;
        if (hook != null) {
            if (sessionListener != null) {
                hook.getSessionListenerList().remove(sessionListener);
            }
            if (optionsChangedListener != null) {
                hook.getOptionsChangedListenerList().remove(optionsChangedListener);
            }
        }
        if (senderListener != null) {
            HttpSender.removeListener(senderListener);
        }
        if (scanStopConsumer != null) {
            ZAP.getEventBus().unregisterConsumer(scanStopConsumer);
        }
        RateLimitEngine currentEngine = engine;
        CrimsonNotifier currentNotifier = notifier;
        if (currentEngine != null) {
            if (panel != null) {
                currentEngine.removeListener(panel);
            }
            if (currentNotifier != null) {
                currentEngine.removeListener(currentNotifier);
            }
            CrimsonEventPublisher publisher = eventPublisher;
            if (publisher != null) {
                currentEngine.removeListener(publisher);
                publisher.unregister();
            }
            currentEngine.clearAll();
        }
        if (currentNotifier != null) {
            currentNotifier.uninstall();
        }
        PreflightProbeService currentProbes = probeService;
        if (currentProbes != null) {
            currentProbes.shutdown();
        }

        cachedIcon = null;
        notifier = null;
        probeService = null;
        eventPublisher = null;
        extensionHookRef = null;
        sessionListener = null;
        optionsChangedListener = null;
        senderListener = null;
        engine = null;
        optionsPanel = null;
        statusPanel = null;
        apiImplementor = null;
        param = null;

        LOGGER.info("Crimson Rate Limit extension unloaded");
    }

    /**
     * Returns the add-on author.
     *
     * @return the author string
     */
    @Override
    public String getAuthor() {
        return "Renico Koen / CrimsonWall";
    }

    /**
     * Returns the localized add-on description.
     *
     * @return the description string
     */
    @Override
    public String getDescription() {
        return getMessages().getString(PREFIX + ".desc");
    }

    /**
     * Returns the add-on URL.
     *
     * @return the project URL, or null on error
     */
    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonratelimit").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Rebuilds the policy from the current configuration and swaps it into the engine.
     */
    public void applyPolicy() {
        CrimsonRateLimitParam config = param;
        RateLimitEngine currentEngine = engine;
        if (config != null && currentEngine != null) {
            currentEngine.updatePolicy(config.buildPolicy());
        }
    }

    /**
     * Returns whether adaptive throttling is currently enabled in the configuration.
     *
     * <p>This is the user-facing feature toggle, deliberately not overriding {@code
     * Extension.isEnabled()}: ZAP treats that method as the extension lifecycle state and silently
     * skips extensions that report themselves disabled before being hooked.
     *
     * @return {@code true} if the configuration exists and throttling is enabled
     */
    public boolean isThrottlingEnabled() {
        CrimsonRateLimitParam config = param;
        return config != null && config.isEnabled();
    }

    /**
     * Shows a transient notification in the status panel (if it is present).
     *
     * @param message the localized message
     */
    public void showNotification(String message) {
        CrimsonRateLimitPanel panel = statusPanel;
        if (panel != null) {
            panel.showNotification(message);
        }
    }

    /**
     * Returns the opt-in preflight probe service.
     *
     * @return the probe service, or null after unload
     */
    public PreflightProbeService getProbeService() {
        return probeService;
    }

    /**
     * Publishes a completed probe result on ZAP's event bus.
     *
     * @param result the probe result
     */
    public void publishProbeResult(ProbeResult result) {
        CrimsonEventPublisher publisher = eventPublisher;
        if (publisher != null) {
            publisher.publishProbe(result);
        }
    }

    /**
     * Returns the throttling engine.
     *
     * @return the engine
     */
    public RateLimitEngine getEngine() {
        return engine;
    }

    /**
     * Returns the configuration.
     *
     * @return the params
     */
    public CrimsonRateLimitParam getParam() {
        return param;
    }

    /**
     * Builds the engine's host key for a message: {@code host:port} with the scheme's default
     * port substituted when the URI carries none.
     *
     * @param msg the message
     * @return the host key, or "unknown" when the URI cannot be read
     */
    public String hostKey(HttpMessage msg) {
        try {
            if (msg == null || msg.getRequestHeader() == null) {
                return UNKNOWN_HOST;
            }
            org.apache.commons.httpclient.URI uri = msg.getRequestHeader().getURI();
            if (uri == null) {
                return UNKNOWN_HOST;
            }
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                return UNKNOWN_HOST;
            }
            host = host.toLowerCase(Locale.ROOT);
            if (host.endsWith(".")) {
                host = host.substring(0, host.length() - 1);
            }
            if (host.contains(":") && !host.startsWith("[")) {
                host = "[" + host + "]";
            }
            int port = uri.getPort();
            if (port == -1) {
                String scheme = uri.getScheme();
                String lowerScheme = scheme == null ? "" : scheme.toLowerCase(Locale.ROOT);
                switch (lowerScheme) {
                    case "https", "wss" -> port = 443;
                    case "ftp" -> port = 21;
                    default -> port = 80;
                }
            }
            String key = host + ":" + port;
            String scheme = uri.getScheme();
            if (scheme != null && schemes.size() < MAX_SCHEMES) {
                schemes.put(key, scheme.equalsIgnoreCase("https") ? "https" : "http");
            }
            return key;
        } catch (URIException | RuntimeException e) {
            return UNKNOWN_HOST;
        }
    }

    /**
     * Returns whether the message URL is inside the current ZAP session scope. Falls back to
     * {@code true} when no model/session is available so headless or early calls are not blocked.
     *
     * @param msg the message
     * @return {@code true} when the URL is in scope or scope cannot be determined
     */
    public boolean isInScope(HttpMessage msg) {
        try {
            if (msg == null || msg.getRequestHeader() == null) {
                return false;
            }
            org.parosproxy.paros.model.Model model =
                    org.parosproxy.paros.model.Model.getSingleton();
            if (model == null || model.getSession() == null) {
                return true;
            }
            org.apache.commons.httpclient.URI uri = msg.getRequestHeader().getURI();
            return uri == null || model.getSession().isInScope(uri.toString());
        } catch (RuntimeException e) {
            return true;
        }
    }

    // --- Lazy UI getters ---

    /**
     * Returns the status panel, lazy-initialised.
     *
     * @return the status panel
     */
    public synchronized CrimsonRateLimitPanel getStatusPanel() {
        if (statusPanel == null) {
            statusPanel = new CrimsonRateLimitPanel(this);
        }
        return statusPanel;
    }

    /**
     * Returns the options panel, lazy-initialised.
     *
     * @return the options panel
     */
    public synchronized OptionsCrimsonRateLimitPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsCrimsonRateLimitPanel(this);
        }
        return optionsPanel;
    }

    /** Cached icon. */
    private static volatile ImageIcon cachedIcon;

    /**
     * Returns the add-on's icon, cached for reuse.
     *
     * @return the scaled icon
     */
    public static ImageIcon getIcon() {
        if (cachedIcon == null) {
            cachedIcon =
                    new ImageIcon(
                            DisplayUtils.getScaledIcon(
                                            ExtensionCrimsonRateLimit.class.getResource(
                                                    "crimsonratelimit-icon.png"))
                                    .getImage());
        }
        return cachedIcon;
    }
}
