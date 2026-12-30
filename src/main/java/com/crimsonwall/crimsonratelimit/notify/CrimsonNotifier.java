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
package com.crimsonwall.crimsonratelimit.notify;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.EngineListener;
import com.crimsonwall.crimsonratelimit.ui.UiTheme;
import java.awt.EventQueue;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.swing.JLabel;
import javax.swing.Timer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.MainFooterPanel;
import org.parosproxy.paros.view.MainFrame;
import org.parosproxy.paros.view.View;

/**
 * Optional non-modal notifications for throttling activity: a transient banner in the
 * CrimsonRateLimit panel plus a short-lived label in ZAP's footer toolbar when the desktop view
 * is available.
 */
public class CrimsonNotifier implements EngineListener {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonNotifier.class);

    private static final long NOTIFY_DEDUPE_MS = 5_000L;
    private static final int NOTIFICATION_VISIBLE_MS = 8_000;

    private final ExtensionCrimsonRateLimit extension;
    private final Map<String, Long> lastNotifiedAt = new ConcurrentHashMap<>();
    private volatile boolean disposed;
    private JLabel footerLabel;
    private Timer clearTimer;

    /**
     * Creates the notifier.
     *
     * @param extension the parent extension
     */
    public CrimsonNotifier(ExtensionCrimsonRateLimit extension) {
        this.extension = extension;
    }

    /**
     * Builds the localized notification message for a notable engine event.
     *
     * @param event the event
     * @return the message, or null when the event should not notify
     */
    public static String messageFor(EngineEvent event) {
        if (event == null) {
            return null;
        }
        String host = event.host();
        String code = event.statusCode() > 0 ? String.valueOf(event.statusCode()) : "-";
        return switch (event.type()) {
            case ARMED, COOLDOWN, SIGNAL -> {
                if (event.cooldownRemainingMs() > 0) {
                    yield Constant.messages.getString(
                            "crimsonratelimit.notification.cooldown",
                            host,
                            code,
                            UiTheme.formatCooldown(event.cooldownRemainingMs()));
                }
                yield Constant.messages.getString(
                        "crimsonratelimit.notification.throttled",
                        host,
                        code,
                        UiTheme.formatDuration(event.delayMs()));
            }
            case OVERRIDE ->
                    Constant.messages.getString(
                            "crimsonratelimit.notification.override",
                            host,
                            UiTheme.formatDuration(event.delayMs()),
                            UiTheme.formatCooldown(event.cooldownRemainingMs()));
            default -> null;
        };
    }

    @Override
    public void hostUpdated(com.crimsonwall.crimsonratelimit.throttle.HostState.HostSnapshot snapshot) {
        // Notifications are driven by eventRecorded.
    }

    @Override
    public void hostRemoved(String host) {
        // Notifications are driven by eventRecorded.
    }

    @Override
    public void hostsCleared() {
        lastNotifiedAt.clear();
    }

    @Override
    public void eventRecorded(EngineEvent event) {
        if (disposed) {
            return;
        }
        if (extension.getParam() == null || !extension.getParam().isNotificationsEnabled()) {
            return;
        }
        String message = messageFor(event);
        if (message == null) {
            return;
        }
        long now = System.currentTimeMillis();
        Long previous = lastNotifiedAt.get(event.host());
        if (previous != null && now - previous < NOTIFY_DEDUPE_MS) {
            return;
        }
        lastNotifiedAt.put(event.host(), now);
        show(message);
    }

    /**
     * Shows a notification in the status panel and ZAP footer.
     *
     * @param message the message
     */
    public void show(String message) {
        if (disposed || message == null) {
            return;
        }
        LOGGER.info("{}", message);
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(() -> showOnEdt(message));
        } else {
            showOnEdt(message);
        }
    }

    private void showOnEdt(String message) {
        if (disposed) {
            return;
        }
        extension.showNotification(message);
        ensureFooterLabel();
        if (footerLabel != null) {
            footerLabel.setText(" " + message + " ");
            footerLabel.setVisible(true);
            if (footerLabel.getParent() != null) {
                footerLabel.getParent().revalidate();
            }
            if (clearTimer == null) {
                clearTimer =
                        new Timer(
                                NOTIFICATION_VISIBLE_MS,
                                e -> {
                                    if (footerLabel != null) {
                                        footerLabel.setVisible(false);
                                        if (footerLabel.getParent() != null) {
                                            footerLabel.getParent().revalidate();
                                        }
                                    }
                                });
                clearTimer.setRepeats(false);
            }
            clearTimer.restart();
        }
    }

    private void ensureFooterLabel() {
        if (footerLabel != null) {
            return;
        }
        // In daemon mode, View.getSingleton() logs an error with a stack trace.
        if (!View.isInitialised()) {
            return;
        }
        try {
            View view = View.getSingleton();
            if (view == null) {
                return;
            }
            MainFrame frame = view.getMainFrame();
            if (frame == null) {
                return;
            }
            MainFooterPanel footer = frame.getMainFooterPanel();
            if (footer == null) {
                return;
            }
            JLabel label = new JLabel();
            label.setVisible(false);
            label.setToolTipText(
                    Constant.messages.getString("crimsonratelimit.notification.tooltip"));
            footer.addFooterToolbarRightLabel(label);
            footerLabel = label;
        } catch (Throwable t) {
            LOGGER.debug("ZAP footer unavailable for notifications: {}", t.getMessage());
        }
    }

    /** Stops timers and removes the footer label (called on extension unload). */
    public void uninstall() {
        disposed = true;
        if (clearTimer != null) {
            clearTimer.stop();
            clearTimer = null;
        }
        lastNotifiedAt.clear();
        Runnable remove =
                () -> {
                    if (footerLabel != null) {
                        try {
                            View view = View.getSingleton();
                            if (view != null
                                    && view.getMainFrame() != null
                                    && view.getMainFrame().getMainFooterPanel() != null) {
                                view.getMainFrame()
                                        .getMainFooterPanel()
                                        .removeFooterToolbarRightLabel(footerLabel);
                            }
                        } catch (Throwable t) {
                            LOGGER.debug(
                                    "Could not remove notification label: {}", t.getMessage());
                        }
                        footerLabel = null;
                    }
                };
        if (EventQueue.isDispatchThread()) {
            remove.run();
        } else {
            EventQueue.invokeLater(remove);
        }
    }
}
