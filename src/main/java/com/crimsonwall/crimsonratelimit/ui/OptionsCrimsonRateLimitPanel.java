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

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;

/**
 * Options panel for the CrimsonRateLimit add-on, registered under ZAP's Tools &rarr; Options
 * dialog.
 *
 * <p>Organised into tabs (General, Detection, Targets, Timing &amp; Recovery, Cooldown,
 * Advanced) with plain-language descriptions, preset state/description, inline previews of
 * durations and the backoff sequence, unit-aware duration labels, dependency-aware enablement,
 * strict validation, reset-to-defaults and vendor-aware trigger rules.
 */
@SuppressWarnings("serial")
public class OptionsCrimsonRateLimitPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final ExtensionCrimsonRateLimit extension;

    /** True while initParam/preset application populates controls, suppressing listeners. */
    private boolean loading;

    private boolean applyingPreset;
    private String lastProfileSelection = Profiles.BALANCED;

    private JCheckBox enabledCheckbox;
    private JCheckBox observeOnlyCheckbox;
    private JComboBox<String> profileCombo;
    private WrapText presetDescriptionLabel;
    private JLabel presetStatusLabel;
    private JButton resetToPresetButton;
    private WrapText presetRulesPreviewLabel;
    private JCheckBox tagHistoryCheckbox;
    private JCheckBox zapAlertsCheckbox;
    private JCheckBox notificationsCheckbox;

    private JTextField triggerCodesField;
    private JTextField triggerRulesField;
    private JCheckBox usePresetRulesCheckbox;
    private JCheckBox triggerOnRetryAfterCheckbox;
    private JCheckBox triggerRateLimitHeadersCheckbox;
    private JCheckBox predictiveHeadersCheckbox;
    private JCheckBox probeEnabledCheckbox;
    private JCheckBox probeAutoCheckbox;
    private JCheckBox probeAutoPaceCheckbox;
    private JComboBox<String> probeMethodCombo;
    private JSpinner probeRequestsSpinner;
    private JSpinner probeIntervalSpinner;
    private JLabel probeIntervalPreview;
    private JCheckBox detectManualProxyCheckbox;
    private JCheckBox onlyInScopeCheckbox;
    private JTextField excludedHostsField;

    private JCheckBox throttleScannersCheckbox;
    private JCheckBox throttleSpidersCheckbox;
    private JCheckBox throttleManualCheckbox;

    private JSpinner initialDelaySpinner;
    private JSpinner multiplierSpinner;
    private JSpinner maxDelaySpinner;
    private JSpinner minDelaySpinner;
    private JSpinner successThresholdSpinner;
    private JSpinner decayDivisorSpinner;
    private JLabel initialPreview;
    private JLabel maxPreview;
    private JLabel minPreview;
    private WrapText timelinePreviewLabel;

    private JCheckBox honorRetryAfterCheckbox;
    private JSpinner retryAfterMultiplierSpinner;
    private JSpinner cooldownCapSpinner;
    private JSpinner fallbackCooldownSpinner;
    private JLabel cooldownCapPreview;
    private JLabel fallbackPreview;
    private JSpinner jitterSpinner;

    private JSpinner idleEvictionSpinner;
    private JLabel idlePreview;

    /**
     * Constructs the options panel.
     *
     * @param extension the parent extension
     */
    @SuppressWarnings("this-escape")
    public OptionsCrimsonRateLimitPanel(ExtensionCrimsonRateLimit extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsonratelimit.options.title"));
        initComponents();
    }

    private void initComponents() {
        setLayout(new BorderLayout());
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(
                msg("crimsonratelimit.options.tab.general"), scrollable(createGeneralPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.detection.title"), scrollable(createDetectionPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.targets.title"), scrollable(createTargetsPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.timing.title"), scrollable(createTimingPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.cooldown.title"), scrollable(createCooldownPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.tab.probing"), scrollable(createProbingPanel()));
        tabs.addTab(
                msg("crimsonratelimit.options.tab.advanced"), scrollable(createAdvancedPanel()));
        add(tabs, BorderLayout.CENTER);
    }

    private static String msg(String key, Object... args) {
        return args.length == 0
                ? Constant.messages.getString(key)
                : Constant.messages.getString(key, args);
    }

    /** Puts a tab in a scroll pane. A small window then keeps all parts in reach. */
    private static javax.swing.JScrollPane scrollable(JPanel panel) {
        javax.swing.JScrollPane scroll = new javax.swing.JScrollPane(panel);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        return scroll;
    }

    private static JPanel formPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        return panel;
    }

    private static int addRow(
            JPanel panel, int row, String labelKey, JComponent field, JComponent extra) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridy = row;
        gbc.insets = new Insets(3, 4, 3, 4);
        gbc.anchor = GridBagConstraints.WEST;
        if (labelKey != null) {
            JLabel label = new JLabel(msg(labelKey));
            label.setLabelFor(field);
            gbc.gridx = 0;
            gbc.weightx = 0.0;
            gbc.fill = GridBagConstraints.NONE;
            panel.add(label, gbc);
            gbc.gridx = 1;
        } else {
            // A field without a label gets the full width. Long text then fits the window.
            gbc.gridx = 0;
            gbc.gridwidth = 3;
        }
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(field, gbc);
        if (extra != null) {
            gbc.gridx = 2;
            gbc.weightx = 0.0;
            gbc.fill = GridBagConstraints.NONE;
            panel.add(extra, gbc);
        }
        return row + 1;
    }

    private static int addFullRow(JPanel panel, int row, JComponent component) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridy = row;
        gbc.gridx = 0;
        gbc.gridwidth = 3;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.insets = new Insets(4, 4, 4, 4);
        panel.add(component, gbc);
        return row + 1;
    }

    private static int addHintRow(JPanel panel, int row, String key) {
        WrapText label = new WrapText(msg(key));
        label.setForeground(UiTheme.mutedForeground());
        return addFullRow(panel, row, label);
    }

    private JPanel createGeneralPanel() {
        JPanel panel = formPanel();
        int row = 0;

        enabledCheckbox = new JCheckBox(msg("crimsonratelimit.options.enabled"));
        enabledCheckbox.setToolTipText(msg("crimsonratelimit.options.enabled.tooltip"));
        row = addFullRow(panel, row, enabledCheckbox);

        observeOnlyCheckbox = new JCheckBox(msg("crimsonratelimit.options.observeOnly"));
        observeOnlyCheckbox.setToolTipText(msg("crimsonratelimit.options.observeOnly.tooltip"));
        row = addRow(panel, row, null, observeOnlyCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.observeOnly.hint");

        profileCombo = new JComboBox<>(Profiles.selectableNames());
        profileCombo.setToolTipText(msg("crimsonratelimit.options.profile.tooltip"));
        profileCombo.addActionListener(
                e -> {
                    if (loading || applyingPreset || profileCombo.getSelectedItem() == null) {
                        return;
                    }
                    String selected = profileCombo.getSelectedItem().toString();
                    if (Profiles.exists(selected)
                            && !selected.equals(lastProfileSelection)
                            && (Profiles.CUSTOM.equals(lastProfileSelection) || isCustomised())) {
                        int choice =
                                JOptionPane.showConfirmDialog(
                                        this,
                                        msg(
                                                "crimsonratelimit.options.preset.confirmReplace",
                                                selected),
                                        msg("crimsonratelimit.options.preset.confirmReplace.title"),
                                        JOptionPane.YES_NO_OPTION,
                                        JOptionPane.WARNING_MESSAGE);
                        if (choice != JOptionPane.YES_OPTION) {
                            applyingPreset = true;
                            try {
                                profileCombo.setSelectedItem(lastProfileSelection);
                            } finally {
                                applyingPreset = false;
                            }
                            return;
                        }
                    }
                    lastProfileSelection = selected;
                    if (Profiles.exists(selected)) {
                        applyPreset(selected);
                    } else {
                        updatePresetPresentation();
                    }
                });
        row = addRow(panel, row, "crimsonratelimit.options.profile", profileCombo, null);

        presetDescriptionLabel = new WrapText("");
        presetDescriptionLabel.setForeground(UiTheme.mutedForeground());
        row = addFullRow(panel, row, presetDescriptionLabel);

        JPanel presetButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        presetStatusLabel = new JLabel();
        resetToPresetButton = new JButton(msg("crimsonratelimit.options.resetPreset"));
        resetToPresetButton.setToolTipText(
                msg("crimsonratelimit.options.resetPreset.tooltip"));
        resetToPresetButton.addActionListener(
                e -> {
                    Object selected = profileCombo.getSelectedItem();
                    if (selected != null && Profiles.exists(selected.toString())) {
                        applyPreset(selected.toString());
                    }
                });
        presetButtons.add(presetStatusLabel);
        presetButtons.add(resetToPresetButton);
        row = addFullRow(panel, row, presetButtons);

        JButton resetDefaultsButton = new JButton(msg("crimsonratelimit.options.resetDefaults"));
        resetDefaultsButton.addActionListener(e -> resetToDefaults());
        row = addFullRow(panel, row, resetDefaultsButton);

        JPanel ioButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton exportButton = new JButton(msg("crimsonratelimit.options.exportSettings"));
        exportButton.setToolTipText(msg("crimsonratelimit.options.exportSettings.tooltip"));
        exportButton.addActionListener(e -> exportSettings());
        JButton importButton = new JButton(msg("crimsonratelimit.options.importSettings"));
        importButton.setToolTipText(msg("crimsonratelimit.options.importSettings.tooltip"));
        importButton.addActionListener(e -> importSettings());
        ioButtons.add(exportButton);
        ioButtons.add(importButton);
        row = addFullRow(panel, row, ioButtons);

        tagHistoryCheckbox = new JCheckBox(msg("crimsonratelimit.options.tagHistory"));
        tagHistoryCheckbox.setToolTipText(msg("crimsonratelimit.options.tagHistory.tooltip"));
        row = addRow(panel, row, null, tagHistoryCheckbox, null);

        zapAlertsCheckbox = new JCheckBox(msg("crimsonratelimit.options.zapAlerts"));
        zapAlertsCheckbox.setToolTipText(msg("crimsonratelimit.options.zapAlerts.tooltip"));
        row = addRow(panel, row, null, zapAlertsCheckbox, null);

        notificationsCheckbox = new JCheckBox(msg("crimsonratelimit.options.notifications"));
        notificationsCheckbox.setToolTipText(
                msg("crimsonratelimit.options.notifications.tooltip"));
        row = addRow(panel, row, null, notificationsCheckbox, null);

        addFiller(panel, row);
        updatePresetPresentation();
        return panel;
    }

    private JPanel createDetectionPanel() {
        JPanel panel = formPanel();
        int row = 0;

        triggerCodesField = new JTextField("429", 22);
        triggerCodesField.setToolTipText(msg("crimsonratelimit.options.triggerCodes.hint"));
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.triggerCodes",
                triggerCodesField,
                null);

        JPanel quickCodes = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        quickCodes.add(new JLabel(msg("crimsonratelimit.options.triggerCodes.quick")));
        for (String code : new String[] {"429", "403", "503"}) {
            JButton button = new JButton("+" + code);
            button.setToolTipText(
                    msg("crimsonratelimit.options.triggerCodes.quick.tooltip", code));
            button.addActionListener(e -> addTriggerCode(code));
            quickCodes.add(button);
        }
        row = addFullRow(panel, row, quickCodes);
        row = addHintRow(panel, row, "crimsonratelimit.options.triggerCodes.hint");

        triggerRulesField = new JTextField("", 22);
        triggerRulesField.setToolTipText(msg("crimsonratelimit.options.triggerRules.hint"));
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.triggerRules",
                triggerRulesField,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.triggerRules.hint");

        usePresetRulesCheckbox =
                new JCheckBox(msg("crimsonratelimit.options.usePresetRules"));
        usePresetRulesCheckbox.setToolTipText(
                msg("crimsonratelimit.options.usePresetRules.tooltip"));
        usePresetRulesCheckbox.addActionListener(e -> updatePresetPresentation());
        row = addRow(panel, row, null, usePresetRulesCheckbox, null);

        presetRulesPreviewLabel = new WrapText("");
        stylePreview(presetRulesPreviewLabel);
        row = addFullRow(panel, row, presetRulesPreviewLabel);

        triggerOnRetryAfterCheckbox =
                new JCheckBox(msg("crimsonratelimit.options.triggerOnRetryAfter"));
        triggerOnRetryAfterCheckbox.setToolTipText(
                msg("crimsonratelimit.options.triggerOnRetryAfter.tooltip"));
        row = addRow(panel, row, null, triggerOnRetryAfterCheckbox, null);

        triggerRateLimitHeadersCheckbox =
                new JCheckBox(msg("crimsonratelimit.options.triggerOnRateLimitHeaders"));
        triggerRateLimitHeadersCheckbox.setToolTipText(
                msg("crimsonratelimit.options.triggerOnRateLimitHeaders.tooltip"));
        row = addRow(panel, row, null, triggerRateLimitHeadersCheckbox, null);

        predictiveHeadersCheckbox =
                new JCheckBox(msg("crimsonratelimit.options.predictiveHeaders"));
        predictiveHeadersCheckbox.setToolTipText(
                msg("crimsonratelimit.options.predictiveHeaders.tooltip"));
        row = addRow(panel, row, null, predictiveHeadersCheckbox, null);

        detectManualProxyCheckbox =
                new JCheckBox(msg("crimsonratelimit.options.detectManualProxy"));
        detectManualProxyCheckbox.setToolTipText(
                msg("crimsonratelimit.options.detectManualProxy.tooltip"));
        row = addRow(panel, row, null, detectManualProxyCheckbox, null);

        addFiller(panel, row);
        updatePresetPresentation();
        return panel;
    }

    private void addTriggerCode(String code) {
        Set<Integer> current = new TreeSet<>();
        try {
            current.addAll(CrimsonRateLimitParam.parseTriggerCodes(triggerCodesField.getText()));
        } catch (RuntimeException e) {
            current.clear();
        }
        if (current.add(Integer.parseInt(code))) {
            StringBuilder sb = new StringBuilder();
            for (Integer value : current) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(value);
            }
            triggerCodesField.setText(sb.toString());
        }
    }

    private JPanel createTargetsPanel() {
        JPanel panel = formPanel();
        int row = 0;

        throttleScannersCheckbox = new JCheckBox(msg("crimsonratelimit.options.targets.scanners"));
        row = addRow(panel, row, null, throttleScannersCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.targets.scanners.hint");

        throttleSpidersCheckbox = new JCheckBox(msg("crimsonratelimit.options.targets.spiders"));
        row = addRow(panel, row, null, throttleSpidersCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.targets.spiders.hint");

        throttleManualCheckbox = new JCheckBox(msg("crimsonratelimit.options.targets.manual"));
        row = addRow(panel, row, null, throttleManualCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.targets.manual.hint");

        onlyInScopeCheckbox = new JCheckBox(msg("crimsonratelimit.options.onlyInScope"));
        onlyInScopeCheckbox.setToolTipText(msg("crimsonratelimit.options.onlyInScope.tooltip"));
        row = addRow(panel, row, null, onlyInScopeCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.onlyInScope.hint");

        excludedHostsField = new JTextField("", 22);
        excludedHostsField.setToolTipText(
                msg("crimsonratelimit.options.excludedHosts.hint"));
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.excludedHosts",
                excludedHostsField,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.excludedHosts.hint");

        row = addHintRow(panel, row, "crimsonratelimit.options.targets.excluded");
        addFiller(panel, row);
        return panel;
    }

    private JPanel createTimingPanel() {
        JPanel panel = formPanel();
        int row = 0;

        initialDelaySpinner = durationSpinner(10L, 3_600_000L, 50L, 300L);
        multiplierSpinner = new JSpinner(new SpinnerNumberModel(2.0d, 1.1d, 10.0d, 0.1d));
        maxDelaySpinner = durationSpinner(100L, 3_600_000L, 1_000L, 60_000L);
        minDelaySpinner = durationSpinner(1L, 3_600_000L, 5L, 25L);
        successThresholdSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 500, 1));
        decayDivisorSpinner = new JSpinner(new SpinnerNumberModel(2.0d, 1.1d, 10.0d, 0.1d));

        initialPreview = new JLabel();
        maxPreview = new JLabel();
        minPreview = new JLabel();
        stylePreview(initialPreview);
        stylePreview(maxPreview);
        stylePreview(minPreview);

        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.initialDelay",
                initialDelaySpinner,
                initialPreview);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.multiplier",
                multiplierSpinner,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.timing.multiplier.hint");
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.maxDelay",
                maxDelaySpinner,
                maxPreview);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.minDelay",
                minDelaySpinner,
                minPreview);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.successThreshold",
                successThresholdSpinner,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.timing.successThreshold.hint");
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.timing.decayDivisor",
                decayDivisorSpinner,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.timing.decayDivisor.hint");

        timelinePreviewLabel = new WrapText("");
        timelinePreviewLabel.setForeground(UiTheme.mutedForeground());
        row = addFullRow(panel, row, timelinePreviewLabel);
        row = addHintRow(panel, row, "crimsonratelimit.options.timing.hint");

        for (JSpinner spinner :
                new JSpinner[] {
                    initialDelaySpinner,
                    multiplierSpinner,
                    maxDelaySpinner,
                    minDelaySpinner,
                    successThresholdSpinner,
                    decayDivisorSpinner
                }) {
            spinner.addChangeListener(e -> onFieldChanged());
        }

        addFiller(panel, row);
        updatePreviews();
        return panel;
    }

    private javax.swing.JPanel createCooldownPanel() {
        JPanel panel = formPanel();
        int row = 0;

        honorRetryAfterCheckbox = new JCheckBox(
                msg("crimsonratelimit.options.cooldown.honorRetryAfter"));
        honorRetryAfterCheckbox.addActionListener(
                e -> {
                    updateDependentControls();
                    onFieldChanged();
                });
        row = addFullRow(panel, row, honorRetryAfterCheckbox);

        retryAfterMultiplierSpinner = new JSpinner(new SpinnerNumberModel(1.0d, 0.0d, 10.0d, 0.1d));
        cooldownCapSpinner = durationSpinner(0L, 86_400_000L, 1_000L, 60_000L);
        fallbackCooldownSpinner = durationSpinner(0L, 86_400_000L, 500L, 5_000L);
        cooldownCapPreview = new JLabel();
        fallbackPreview = new JLabel();
        stylePreview(cooldownCapPreview);
        stylePreview(fallbackPreview);
        jitterSpinner = new JSpinner(new SpinnerNumberModel(10, 0, 90, 1));

        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.cooldown.retryAfterMultiplier",
                retryAfterMultiplierSpinner,
                null);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.cooldown.cap",
                cooldownCapSpinner,
                cooldownCapPreview);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.cooldown.fallback",
                fallbackCooldownSpinner,
                fallbackPreview);
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.cooldown.jitter",
                jitterSpinner,
                null);
        row = addHintRow(panel, row, "crimsonratelimit.options.cooldown.jitter.hint");
        row = addHintRow(panel, row, "crimsonratelimit.options.cooldown.hint");

        for (JSpinner spinner :
                new JSpinner[] {
                    retryAfterMultiplierSpinner,
                    cooldownCapSpinner,
                    fallbackCooldownSpinner,
                    jitterSpinner
                }) {
            spinner.addChangeListener(e -> onFieldChanged());
        }

        addFiller(panel, row);
        updatePreviews();
        return panel;
    }

    private JPanel createProbingPanel() {
        JPanel panel = formPanel();
        int row = 0;

        WrapText warning = new WrapText(msg("crimsonratelimit.options.probing.warning"));
        warning.setForeground(UiTheme.blend(UiTheme.labelForeground(), UiTheme.panelBackground(), 0.2));
        row = addFullRow(panel, row, warning);

        probeEnabledCheckbox = new JCheckBox(msg("crimsonratelimit.options.probing.enabled"));
        probeEnabledCheckbox.setToolTipText(msg("crimsonratelimit.options.probing.enabled.tooltip"));
        probeEnabledCheckbox.addActionListener(e -> updateProbeControls());
        row = addRow(panel, row, null, probeEnabledCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.probing.enabled.hint");

        probeAutoCheckbox = new JCheckBox(msg("crimsonratelimit.options.probing.auto"));
        probeAutoCheckbox.setToolTipText(msg("crimsonratelimit.options.probing.auto.tooltip"));
        row = addRow(panel, row, null, probeAutoCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.probing.auto.hint");

        probeMethodCombo = new JComboBox<>(new String[] {"HEAD", "OPTIONS", "GET"});
        probeMethodCombo.setToolTipText(msg("crimsonratelimit.options.probing.method.tooltip"));
        row = addRow(panel, row, "crimsonratelimit.options.probing.method", probeMethodCombo, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.probing.method.hint");

        probeRequestsSpinner = new JSpinner(new SpinnerNumberModel(6, 1, 25, 1));
        probeRequestsSpinner.setToolTipText(msg("crimsonratelimit.options.probing.requests.tooltip"));
        row = addRow(panel, row, "crimsonratelimit.options.probing.requests", probeRequestsSpinner, null);

        probeIntervalSpinner = durationSpinner(0L, 60_000L, 50L, 200L);
        probeIntervalPreview = new JLabel();
        stylePreview(probeIntervalPreview);
        probeIntervalSpinner.addChangeListener(
                e -> {
                    if (probeIntervalPreview != null) {
                        long value = (Long) probeIntervalSpinner.getValue();
                        probeIntervalPreview.setText(
                                value <= 0
                                        ? msg("crimsonratelimit.options.probing.interval.none")
                                        : "= " + UiTheme.formatDuration(value));
                    }
                });
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.probing.interval",
                probeIntervalSpinner,
                probeIntervalPreview);

        probeAutoPaceCheckbox = new JCheckBox(msg("crimsonratelimit.options.probing.autoPace"));
        probeAutoPaceCheckbox.setToolTipText(msg("crimsonratelimit.options.probing.autoPace.tooltip"));
        row = addRow(panel, row, null, probeAutoPaceCheckbox, null);
        row = addHintRow(panel, row, "crimsonratelimit.options.probing.autoPace.hint");

        row = addHintRow(panel, row, "crimsonratelimit.options.probing.usage");
        addFiller(panel, row);
        updateProbeControls();
        return panel;
    }

    private void updateProbeControls() {
        boolean enabled = probeEnabledCheckbox != null && probeEnabledCheckbox.isSelected();
        if (probeAutoCheckbox != null) {
            probeAutoCheckbox.setEnabled(enabled);
        }
        if (probeAutoPaceCheckbox != null) {
            probeAutoPaceCheckbox.setEnabled(enabled);
        }
        if (probeMethodCombo != null) {
            probeMethodCombo.setEnabled(enabled);
        }
        if (probeRequestsSpinner != null) {
            probeRequestsSpinner.setEnabled(enabled);
        }
        if (probeIntervalSpinner != null) {
            probeIntervalSpinner.setEnabled(enabled);
        }
    }

    private JPanel createAdvancedPanel() {
        JPanel panel = formPanel();
        int row = 0;

        idleEvictionSpinner = durationSpinner(60_000L, 86_400_000L, 60_000L, 1_800_000L);
        idlePreview = new JLabel();
        stylePreview(idlePreview);
        idleEvictionSpinner.addChangeListener(e -> onFieldChanged());
        row = addRow(
                panel,
                row,
                "crimsonratelimit.options.advanced.idleEviction",
                idleEvictionSpinner,
                idlePreview);
        row = addHintRow(panel, row, "crimsonratelimit.options.advanced.idleEviction.hint");
        row = addHintRow(panel, row, "crimsonratelimit.options.advanced.apiHint");

        addFiller(panel, row);
        updatePreviews();
        return panel;
    }

    private static JSpinner durationSpinner(long min, long max, long step, long value) {
        // The values must be objects. Primitive values select the model that holds a Double.
        return new JSpinner(
                new SpinnerNumberModel(
                        Long.valueOf(value),
                        Long.valueOf(min),
                        Long.valueOf(max),
                        Long.valueOf(step)));
    }

    private static void stylePreview(javax.swing.JComponent label) {
        label.setForeground(UiTheme.mutedForeground());
    }

    private static void addFiller(JPanel panel, int row) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 3;
        gbc.weightx = 1.0;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        panel.add(new JPanel(), gbc);
    }

    private void onFieldChanged() {
        if (loading || applyingPreset) {
            return;
        }
        updatePreviews();
        updatePresetPresentation();
    }

    private void updateDependentControls() {
        if (honorRetryAfterCheckbox != null && retryAfterMultiplierSpinner != null) {
            retryAfterMultiplierSpinner.setEnabled(honorRetryAfterCheckbox.isSelected());
        }
    }

    private void updatePreviews() {
        if (initialPreview == null) {
            return;
        }
        long initial = (Long) initialDelaySpinner.getValue();
        long max = (Long) maxDelaySpinner.getValue();
        long min = (Long) minDelaySpinner.getValue();
        double multiplier = (Double) multiplierSpinner.getValue();
        initialPreview.setText("= " + UiTheme.formatDuration(initial));
        maxPreview.setText("= " + UiTheme.formatDuration(max));
        minPreview.setText("= " + UiTheme.formatDuration(min));

        long capped = Math.max(1L, max);
        StringBuilder timeline = new StringBuilder();
        long delay = initial;
        for (int i = 0; i < 6; i++) {
            if (timeline.length() > 0) {
                timeline.append(" \u2192 ");
            }
            timeline.append(UiTheme.formatDuration(delay));
            long next = Math.round(delay * multiplier);
            if (next >= capped) {
                if (delay != capped) {
                    timeline.append(" \u2192 ").append(UiTheme.formatDuration(capped));
                }
                break;
            }
            delay = next;
        }
        if (timelinePreviewLabel != null) {
            timelinePreviewLabel.setText(
                    msg(
                            "crimsonratelimit.options.timing.preview",
                            timeline.toString(),
                            successThresholdSpinner.getValue(),
                            decayDivisorSpinner.getValue(),
                            UiTheme.formatDuration(min)));
        }

        if (cooldownCapPreview != null && cooldownCapSpinner != null) {
            cooldownCapPreview.setText(
                    "= " + formatDurationAllowZero((Long) cooldownCapSpinner.getValue()));
        }
        if (fallbackPreview != null && fallbackCooldownSpinner != null) {
            fallbackPreview.setText(
                    "= " + formatDurationAllowZero((Long) fallbackCooldownSpinner.getValue()));
        }
        if (idlePreview != null && idleEvictionSpinner != null) {
            idlePreview.setText(
                    "= " + UiTheme.formatDuration((Long) idleEvictionSpinner.getValue()));
        }
        updateDependentControls();
    }

    private static String formatDurationAllowZero(long millis) {
        return millis <= 0
                ? msg("crimsonratelimit.options.duration.disabled")
                : UiTheme.formatDuration(millis);
    }

    private boolean isCustomised() {
        if (!Profiles.exists(lastProfileSelection) || initialDelaySpinner == null) {
            return false;
        }
        return !matchesPreset(Profiles.get(lastProfileSelection));
    }

    private void applyPreset(String presetName) {
        if (!Profiles.exists(presetName)) {
            lastProfileSelection = Profiles.CUSTOM;
            updatePresetPresentation();
            return;
        }
        ThrottlePolicy preset = Profiles.get(presetName);
        applyingPreset = true;
        lastProfileSelection = presetName;
        try {
            initialDelaySpinner.setValue(preset.initialDelayMs);
            multiplierSpinner.setValue(preset.multiplier);
            maxDelaySpinner.setValue(preset.maxDelayMs);
            minDelaySpinner.setValue(preset.minDelayMs);
            successThresholdSpinner.setValue(preset.successThreshold);
            decayDivisorSpinner.setValue(preset.decayDivisor);
            honorRetryAfterCheckbox.setSelected(preset.honorRetryAfter);
            retryAfterMultiplierSpinner.setValue(preset.retryAfterMultiplier);
            cooldownCapSpinner.setValue(preset.cooldownCapMs);
            fallbackCooldownSpinner.setValue(preset.fallbackCooldownMs);
            jitterSpinner.setValue(preset.jitterPercent);
        } finally {
            applyingPreset = false;
        }
        updatePreviews();
        updatePresetPresentation();
    }

    private void updatePresetPresentation() {
        if (profileCombo == null || presetDescriptionLabel == null) {
            return;
        }
        Object selected = profileCombo.getSelectedItem();
        String profile = selected == null ? Profiles.BALANCED : selected.toString();
        if (resetToPresetButton != null) {
            resetToPresetButton.setEnabled(Profiles.exists(profile));
        }
        if (presetRulesPreviewLabel != null) {
            if (Profiles.exists(profile) && usePresetRulesCheckbox.isSelected()) {
                String rules =
                        Profiles.get(profile).triggerRules.stream()
                                .map(TriggerRule::describe)
                                .collect(Collectors.joining("; "));
                presetRulesPreviewLabel.setText(
                        msg("crimsonratelimit.options.presetRules.active", rules));
            } else if (Profiles.exists(profile)) {
                presetRulesPreviewLabel.setText(
                        msg("crimsonratelimit.options.presetRules.inactive"));
            } else {
                presetRulesPreviewLabel.setText("");
            }
        }
        if (!Profiles.exists(profile)) {
            presetDescriptionLabel.setText(msg("crimsonratelimit.options.preset.desc.custom"));
            presetStatusLabel.setText(msg("crimsonratelimit.options.preset.status.custom"));
            return;
        }
        presetDescriptionLabel.setText(
                msg("crimsonratelimit.options.preset.desc." + profileKey(profile)));
        boolean matches = matchesPreset(Profiles.get(profile));
        presetStatusLabel.setText(
                matches
                        ? msg("crimsonratelimit.options.preset.status.matches", profile)
                        : msg("crimsonratelimit.options.preset.status.modified", profile));
    }

    private static String profileKey(String profile) {
        return switch (profile) {
            case Profiles.PENALTY_BOX -> "penaltyBox";
            case Profiles.SLIDING_WINDOW -> "slidingWindow";
            case Profiles.LEAKY_BUCKET -> "leakyBucket";
            default -> "balanced";
        };
    }

    private boolean matchesPreset(ThrottlePolicy preset) {
        if (initialDelaySpinner == null) {
            return true;
        }
        return preset.initialDelayMs == (Long) initialDelaySpinner.getValue()
                && Double.compare(preset.multiplier, (Double) multiplierSpinner.getValue()) == 0
                && preset.maxDelayMs == (Long) maxDelaySpinner.getValue()
                && preset.minDelayMs == (Long) minDelaySpinner.getValue()
                && preset.successThreshold == (Integer) successThresholdSpinner.getValue()
                && Double.compare(preset.decayDivisor, (Double) decayDivisorSpinner.getValue()) == 0
                && preset.honorRetryAfter == honorRetryAfterCheckbox.isSelected()
                && Double.compare(
                                preset.retryAfterMultiplier,
                                (Double) retryAfterMultiplierSpinner.getValue())
                        == 0
                && preset.cooldownCapMs == (Long) cooldownCapSpinner.getValue()
                && preset.fallbackCooldownMs == (Long) fallbackCooldownSpinner.getValue()
                && preset.jitterPercent == (Integer) jitterSpinner.getValue();
    }

    private void resetToDefaults() {
        showParam(new CrimsonRateLimitParam());
    }

    private void exportSettings() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(msg("crimsonratelimit.options.exportSettings.title"));
        chooser.setSelectedFile(new java.io.File("crimsonratelimit-settings.properties"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        java.io.File file = chooser.getSelectedFile();
        if (file.exists()) {
            int overwrite =
                    JOptionPane.showConfirmDialog(
                            this,
                            msg("crimsonratelimit.options.exportSettings.overwrite", file.getName()),
                            msg("crimsonratelimit.options.exportSettings.title"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (overwrite != JOptionPane.YES_OPTION) {
                return;
            }
        }
        CrimsonRateLimitParam snapshot = new CrimsonRateLimitParam();
        writeControlsTo(snapshot);
        try (OutputStream out = Files.newOutputStream(file.toPath())) {
            snapshot.toProperties().store(out, "Crimson Rate Limit settings");
            JOptionPane.showMessageDialog(
                    this,
                    msg("crimsonratelimit.options.exportSettings.saved", file.getName()),
                    msg("crimsonratelimit.options.exportSettings.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    msg("crimsonratelimit.options.exportSettings.failed", ex.getMessage()),
                    msg("crimsonratelimit.options.exportSettings.title"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private void importSettings() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(msg("crimsonratelimit.options.importSettings.title"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(chooser.getSelectedFile().toPath())) {
            props.load(in);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    msg("crimsonratelimit.options.importSettings.failed", ex.getMessage()),
                    msg("crimsonratelimit.options.importSettings.title"),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        showParam(CrimsonRateLimitParam.fromProperties(props));
        JOptionPane.showMessageDialog(
                this,
                msg("crimsonratelimit.options.importSettings.loaded"),
                msg("crimsonratelimit.options.importSettings.title"),
                JOptionPane.INFORMATION_MESSAGE);
    }

    @Override
    public void initParam(Object obj) {
        showParam(paramSet(obj));
    }

    /** ZAP gives the full option set. This returns the part for this add-on. */
    private static CrimsonRateLimitParam paramSet(Object obj) {
        return ((OptionsParam) obj).getParamSet(CrimsonRateLimitParam.class);
    }

    /** Shows the values in the controls. */
    private void showParam(CrimsonRateLimitParam param) {
        loading = true;
        try {
            enabledCheckbox.setSelected(param.isEnabled());
            observeOnlyCheckbox.setSelected(param.isObserveOnly());
            triggerCodesField.setText(param.getTriggerCodes());
            triggerRulesField.setText(param.getTriggerRules());
            usePresetRulesCheckbox.setSelected(param.isUsePresetTriggerRules());
            triggerOnRetryAfterCheckbox.setSelected(param.isTriggerOnRetryAfter());
            triggerRateLimitHeadersCheckbox.setSelected(param.isTriggerOnRateLimitHeaders());
            predictiveHeadersCheckbox.setSelected(param.isPredictiveHeadersEnabled());
            probeEnabledCheckbox.setSelected(param.isProbeEnabled());
            probeAutoCheckbox.setSelected(param.isProbeAuto());
            probeMethodCombo.setSelectedItem(param.getProbeMethod());
            probeRequestsSpinner.setValue(param.getProbeRequests());
            probeIntervalSpinner.setValue(param.getProbeIntervalMs());
            probeIntervalPreview.setText(
                    param.getProbeIntervalMs() <= 0
                            ? msg("crimsonratelimit.options.probing.interval.none")
                            : "= " + UiTheme.formatDuration(param.getProbeIntervalMs()));
            probeAutoPaceCheckbox.setSelected(param.isProbeAutoPace());
            detectManualProxyCheckbox.setSelected(param.isDetectManualAndProxy());
            onlyInScopeCheckbox.setSelected(param.isOnlyInScope());
            excludedHostsField.setText(param.getExcludedHosts());
            throttleScannersCheckbox.setSelected(param.isThrottleScanners());
            throttleSpidersCheckbox.setSelected(param.isThrottleSpiders());
            throttleManualCheckbox.setSelected(param.isThrottleManualAndProxy());
            initialDelaySpinner.setValue(param.getInitialDelayMs());
            multiplierSpinner.setValue(param.getMultiplier());
            maxDelaySpinner.setValue(param.getMaxDelayMs());
            minDelaySpinner.setValue(param.getMinDelayMs());
            successThresholdSpinner.setValue(param.getSuccessThreshold());
            decayDivisorSpinner.setValue(param.getDecayDivisor());
            honorRetryAfterCheckbox.setSelected(param.isHonorRetryAfter());
            retryAfterMultiplierSpinner.setValue(param.getRetryAfterMultiplier());
            cooldownCapSpinner.setValue(param.getCooldownCapMs());
            fallbackCooldownSpinner.setValue(param.getFallbackCooldownMs());
            jitterSpinner.setValue(param.getJitterPercent());
            idleEvictionSpinner.setValue(param.getIdleEvictionMs());
            tagHistoryCheckbox.setSelected(param.isTagHistory());
            zapAlertsCheckbox.setSelected(param.isZapAlertsEnabled());
            notificationsCheckbox.setSelected(param.isNotificationsEnabled());
            String profile = param.getProfile();
            String selectable = Profiles.exists(profile) ? profile : Profiles.CUSTOM;
            lastProfileSelection = selectable;
            profileCombo.setSelectedItem(selectable);
        } finally {
            loading = false;
        }
        updatePreviews();
        updatePresetPresentation();
        updateProbeControls();
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        try {
            CrimsonRateLimitParam.strictParseTriggerCodes(triggerCodesField.getText());
        } catch (IllegalArgumentException e) {
            throw new Exception(
                    msg("crimsonratelimit.options.invalidCodes", e.getMessage()));
        }
        try {
            TriggerRule.parseStrict(triggerRulesField.getText());
        } catch (IllegalArgumentException e) {
            throw new Exception(
                    msg("crimsonratelimit.options.invalidRules", e.getMessage()));
        }

        long initialDelay = (Long) initialDelaySpinner.getValue();
        long minDelay = (Long) minDelaySpinner.getValue();
        long maxDelay = (Long) maxDelaySpinner.getValue();
        if (minDelay >= initialDelay) {
            throw new Exception(msg("crimsonratelimit.options.invalidMinDelay"));
        }
        if (initialDelay > maxDelay) {
            throw new Exception(msg("crimsonratelimit.options.invalidDelays"));
        }
        long cap = (Long) cooldownCapSpinner.getValue();
        long fallback = (Long) fallbackCooldownSpinner.getValue();
        if (fallback > cap) {
            throw new Exception(msg("crimsonratelimit.options.invalidCooldown"));
        }
        long idle = (Long) idleEvictionSpinner.getValue();
        if (idle < 60_000L) {
            throw new Exception(msg("crimsonratelimit.options.invalidIdle"));
        }
    }

    private void writeControlsTo(CrimsonRateLimitParam param) {
        param.setEnabled(enabledCheckbox.isSelected());
        param.setObserveOnly(observeOnlyCheckbox.isSelected());
        param.setTriggerCodes(triggerCodesField.getText());
        param.setTriggerRules(triggerRulesField.getText());
        param.setUsePresetTriggerRules(usePresetRulesCheckbox.isSelected());
        param.setTriggerOnRetryAfter(triggerOnRetryAfterCheckbox.isSelected());
        param.setTriggerOnRateLimitHeaders(triggerRateLimitHeadersCheckbox.isSelected());
        param.setPredictiveHeadersEnabled(predictiveHeadersCheckbox.isSelected());
        param.setProbeEnabled(probeEnabledCheckbox.isSelected());
        param.setProbeAuto(probeAutoCheckbox.isSelected());
        Object probeMethod = probeMethodCombo.getSelectedItem();
        param.setProbeMethod(probeMethod == null ? "HEAD" : probeMethod.toString());
        param.setProbeRequests((Integer) probeRequestsSpinner.getValue());
        param.setProbeIntervalMs((Long) probeIntervalSpinner.getValue());
        param.setProbeAutoPace(probeAutoPaceCheckbox.isSelected());
        param.setDetectManualAndProxy(detectManualProxyCheckbox.isSelected());
        param.setOnlyInScope(onlyInScopeCheckbox.isSelected());
        param.setExcludedHosts(excludedHostsField.getText());
        param.setThrottleScanners(throttleScannersCheckbox.isSelected());
        param.setThrottleSpiders(throttleSpidersCheckbox.isSelected());
        param.setThrottleManualAndProxy(throttleManualCheckbox.isSelected());
        param.setInitialDelayMs((Long) initialDelaySpinner.getValue());
        param.setMultiplier((Double) multiplierSpinner.getValue());
        param.setMaxDelayMs((Long) maxDelaySpinner.getValue());
        param.setMinDelayMs((Long) minDelaySpinner.getValue());
        param.setSuccessThreshold((Integer) successThresholdSpinner.getValue());
        param.setDecayDivisor((Double) decayDivisorSpinner.getValue());
        param.setHonorRetryAfter(honorRetryAfterCheckbox.isSelected());
        param.setRetryAfterMultiplier((Double) retryAfterMultiplierSpinner.getValue());
        param.setCooldownCapMs((Long) cooldownCapSpinner.getValue());
        param.setFallbackCooldownMs((Long) fallbackCooldownSpinner.getValue());
        param.setJitterPercent((Integer) jitterSpinner.getValue());
        param.setIdleEvictionMs((Long) idleEvictionSpinner.getValue());
        param.setTagHistory(tagHistoryCheckbox.isSelected());
        param.setZapAlertsEnabled(zapAlertsCheckbox.isSelected());
        param.setNotificationsEnabled(notificationsCheckbox.isSelected());

        Object selected = profileCombo.getSelectedItem();
        param.setProfile(selected != null ? selected.toString() : Profiles.BALANCED);
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        writeControlsTo(paramSet(obj));
        extension.applyPolicy();
    }
}
