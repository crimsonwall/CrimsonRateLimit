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
package com.crimsonwall.crimsonratelimit.ui;

import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.ListSelectionModel;
import org.parosproxy.paros.Constant;

/**
 * Persistent live host-detail and timeline panel shown below the host table. Displays the
 * selected host's current state, numeric details, delay timeline chart and recent event list,
 * with quick pause/reset/override actions.
 */
@SuppressWarnings("serial")
public class HostDetailPanel extends JPanel {

    private final HostTimelineChart timelineChart = new HostTimelineChart();
    private final DefaultListModel<String> eventListModel = new DefaultListModel<>();
    private final JList<String> eventList = new JList<>(eventListModel);

    private final JLabel hostLabel = new JLabel();
    private final UiTheme.PillLabel stateBadge = new UiTheme.PillLabel();
    private final JLabel delayValue = new JLabel("-");
    private final JLabel cooldownValue = new JLabel("-");
    private final JLabel recoveryValue = new JLabel("-");
    private final JLabel signalsValue = new JLabel("-");
    private final JLabel pacedValue = new JLabel("-");
    private final JLabel lastSignalValue = new JLabel("-");
    private final JLabel vendorValue = new JLabel("-");
    private final JLabel lastCodeValue = new JLabel("-");
    private final JButton pauseButton;
    private final JButton resetButton;
    private final JButton overrideButton;
    private final JButton probeButton;
    private final JButton historyButton;

    private List<String> renderedEvents = List.of();
    private String renderedHost = "";
    private int lastHistoryId;

    /**
     * Constructs the detail panel.
     *
     * @param onPause action to pause/resume the selected host
     * @param onReset action to reset the selected host
     * @param onOverride action to open the override dialog for the selected host
     * @param onProbe action to start an opt-in preflight probe for the selected host
     * @param onHistory action to open the latest triggering history message
     */
    public HostDetailPanel(
            Runnable onPause,
            Runnable onReset,
            Runnable onOverride,
            Runnable onProbe,
            Runnable onHistory) {
        super(new BorderLayout());
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, UiTheme.borderColor()),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));

        JPanel header = new JPanel(new BorderLayout());
        JPanel hostBox = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        hostLabel.setFont(hostLabel.getFont().deriveFont(Font.BOLD, 13f));
        hostBox.add(hostLabel);
        hostBox.add(stateBadge);
        header.add(hostBox, BorderLayout.WEST);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        pauseButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.pause"));
        pauseButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.pause.tooltip"));
        pauseButton.addActionListener(e -> onPause.run());
        resetButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.resetHost"));
        resetButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.resetHost.tooltip"));
        resetButton.addActionListener(e -> onReset.run());
        overrideButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.context.overrideDelay"));
        overrideButton.addActionListener(e -> onOverride.run());
        probeButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.probe"));
        probeButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.probe.tooltip"));
        probeButton.addActionListener(e -> onProbe.run());
        historyButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.history"));
        historyButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.history.tooltip"));
        historyButton.addActionListener(e -> onHistory.run());
        actions.add(pauseButton);
        actions.add(resetButton);
        actions.add(overrideButton);
        actions.add(probeButton);
        actions.add(historyButton);
        header.add(actions, BorderLayout.EAST);
        add(header, BorderLayout.PAGE_START);

        JPanel stats = new JPanel(new GridLayout(2, 4, 8, 2));
        stats.setBorder(BorderFactory.createEmptyBorder(4, 0, 4, 0));
        stats.add(createStat("crimsonratelimit.panel.details.delay", delayValue));
        stats.add(createStat("crimsonratelimit.panel.details.cooldown", cooldownValue));
        stats.add(createStat("crimsonratelimit.panel.details.recovery", recoveryValue));
        stats.add(createStat("crimsonratelimit.panel.details.signals", signalsValue));
        stats.add(createStat("crimsonratelimit.panel.details.paced", pacedValue));
        stats.add(createStat("crimsonratelimit.panel.details.lastSignal", lastSignalValue));
        stats.add(createStat("crimsonratelimit.panel.details.vendor", vendorValue));
        stats.add(createStat("crimsonratelimit.panel.details.lastCode", lastCodeValue));

        JPanel content = new JPanel(new BorderLayout());
        content.add(stats, BorderLayout.PAGE_START);

        eventList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        eventList.setVisibleRowCount(5);
        eventList.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.timeline.events.tooltip"));
        JScrollPane eventScroll = new JScrollPane(eventList);
        eventScroll.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonratelimit.panel.details.recentEvents")));
        eventScroll.setPreferredSize(new Dimension(260, 130));

        JSplitPane split =
                new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, timelineChart, eventScroll);
        split.setResizeWeight(0.62);
        split.setContinuousLayout(true);
        split.setBorder(null);
        split.setOneTouchExpandable(true);
        content.add(split, BorderLayout.CENTER);
        add(content, BorderLayout.CENTER);

        showEmpty();
    }

    private static JPanel createStat(String titleKey, JLabel value) {
        JPanel panel = new JPanel(new BorderLayout());
        JLabel title = new JLabel(Constant.messages.getString(titleKey));
        title.setForeground(UiTheme.mutedForeground());
        title.setFont(title.getFont().deriveFont(Font.PLAIN, 10f));
        value.setToolTipText("");
        panel.add(title, BorderLayout.NORTH);
        panel.add(value, BorderLayout.CENTER);
        return panel;
    }

    /** Shows the placeholder when no host row is selected. */
    public void showEmpty() {
        renderedHost = "";
        renderedEvents = List.of();
        lastHistoryId = 0;
        hostLabel.setText(
                Constant.messages.getString("crimsonratelimit.panel.detail.noSelection"));
        stateBadge.setVisible(false);
        delayValue.setText("-");
        cooldownValue.setText("-");
        recoveryValue.setText("-");
        signalsValue.setText("-");
        pacedValue.setText("-");
        lastSignalValue.setText("-");
        vendorValue.setText("-");
        lastCodeValue.setText("-");
        timelineChart.setData(null, List.of());
        eventListModel.clear();
        setActionsEnabled(false);
    }

    /**
     * Updates the detail panel with the selected host's current state and recent events.
     *
     * @param snapshot the live snapshot
     * @param events chronological recent events for the host
     * @param successThreshold current decay threshold
     */
    public void update(
            HostState.HostSnapshot snapshot, List<EngineEvent> events, int successThreshold) {
        if (snapshot == null) {
            showEmpty();
            return;
        }
        hostLabel.setText(snapshot.host());
        lastHistoryId = snapshot.lastHistoryId();
        stateBadge.setVisible(true);
        stateBadge.configure(snapshot);
        delayValue.setText(UiTheme.formatDuration(snapshot.currentDelayMs()));
        cooldownValue.setText(UiTheme.formatCooldown(snapshot.cooldownRemainingMs()));
        recoveryValue.setText(
                successThreshold > 0
                        ? snapshot.successStreak() + " / " + successThreshold
                        : String.valueOf(snapshot.successStreak()));
        signalsValue.setText(String.valueOf(snapshot.signals()));
        pacedValue.setText(String.valueOf(snapshot.gatedRequests()));
        lastSignalValue.setText(
                snapshot.lastSignalAt() > 0
                        ? UiTheme.formatRelative(
                                snapshot.lastSignalAt(), System.currentTimeMillis())
                        : "-");
        lastSignalValue.setToolTipText(
                snapshot.lastSignalAt() > 0
                        ? UiTheme.formatTimestamp(snapshot.lastSignalAt())
                        : "");
        vendorValue.setText(snapshot.lastVendor().isEmpty() ? "-" : snapshot.lastVendor());
        lastCodeValue.setText(
                snapshot.lastStatusCode() > 0 ? String.valueOf(snapshot.lastStatusCode()) : "-");
        pauseButton.setText(
                Constant.messages.getString(
                        snapshot.paused()
                                ? "crimsonratelimit.panel.button.resume"
                                : "crimsonratelimit.panel.button.pause"));
        timelineChart.setData(snapshot, events);
        updateEventList(snapshot.host(), events);
        setActionsEnabled(true);
    }

    private void updateEventList(String host, List<EngineEvent> events) {
        List<String> lines = new ArrayList<>();
        if (events != null) {
            for (int i = events.size() - 1; i >= 0; i--) {
                EngineEvent event = events.get(i);
                StringBuilder sb = new StringBuilder();
                sb.append(UiTheme.formatClock(event.timestamp()))
                        .append("  ")
                        .append(UiTheme.eventTypeLabel(event.type()))
                        .append("  ")
                        .append(event.detail());
                if (event.delayMs() > 0) {
                    sb.append(" (").append(UiTheme.formatDuration(event.delayMs())).append(')');
                }
                lines.add(sb.toString());
            }
        }
        if (host.equals(renderedHost) && lines.equals(renderedEvents)) {
            return;
        }
        renderedHost = host;
        renderedEvents = lines;
        eventListModel.clear();
        for (String line : lines) {
            eventListModel.addElement(line);
        }
    }

    private void setActionsEnabled(boolean enabled) {
        pauseButton.setEnabled(enabled);
        resetButton.setEnabled(enabled);
        overrideButton.setEnabled(enabled);
        probeButton.setEnabled(enabled);
        historyButton.setEnabled(enabled && lastHistoryId > 0);
    }
}
