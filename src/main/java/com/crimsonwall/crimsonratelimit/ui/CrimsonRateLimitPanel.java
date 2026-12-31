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

import org.zaproxy.zap.utils.ZapHtmlLabel;
import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.detect.TriggerRule;
import com.crimsonwall.crimsonratelimit.probe.PreflightProbeService;
import com.crimsonwall.crimsonratelimit.probe.ProbeResult;
import com.crimsonwall.crimsonratelimit.throttle.EngineEvent;
import com.crimsonwall.crimsonratelimit.throttle.EngineListener;
import com.crimsonwall.crimsonratelimit.throttle.HostState;
import com.crimsonwall.crimsonratelimit.throttle.RateLimitEngine;
import com.crimsonwall.crimsonratelimit.throttle.ThrottlePolicy;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.EventQueue;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import javax.swing.BorderFactory;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableRowSorter;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;

/**
 * Status panel showing one row per tracked host with live state, delay, cooldown, recovery
 * progress, signal counts, last signal time, status code and vendor.
 *
 * <p>The panel refreshes dynamic fields (cooldowns, relative times) on a timer so time-dependent
 * state does not freeze between responses. It provides a master enable/pause toggle, per-host
 * pause/reset actions, search/filtering, context menu, details dialog, confirmation for
 * destructive clears and a helpful empty state.
 */
@SuppressWarnings("serial")
public class CrimsonRateLimitPanel extends AbstractPanel implements EngineListener {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(CrimsonRateLimitPanel.class);

    private static final long REFRESH_INTERVAL_MS = 500L;
    private static final long COALESCE_SLICE_MS = 500L;

    private static final String[] COLUMN_KEYS = {
        "crimsonratelimit.panel.col.host",
        "crimsonratelimit.panel.col.state",
        "crimsonratelimit.panel.col.delay",
        "crimsonratelimit.panel.col.cooldown",
        "crimsonratelimit.panel.col.recovery",
        "crimsonratelimit.panel.col.signals",
        "crimsonratelimit.panel.col.gated",
        "crimsonratelimit.panel.col.lastSignal",
        "crimsonratelimit.panel.col.vendor",
        "crimsonratelimit.panel.col.lastCode"
    };

    private static final int[] COLUMN_WIDTHS = {220, 100, 95, 95, 95, 75, 85, 105, 120, 80};

    private final ExtensionCrimsonRateLimit extension;
    private final HostTableModel tableModel = new HostTableModel();

    private JTable table;
    private TableRowSorter<HostTableModel> sorter;
    private JToggleButton enabledToggle;
    private JButton resetButton;
    private JButton pauseButton;
    private JButton clearButton;
    private JButton exportButton;
    private JTextField searchField;
    private JComboBox<StateFilter> stateFilterCombo;
    private JMenuItem contextPauseItem;
    private JLabel headerSummaryLabel;
    private JLabel disabledBanner;
    private JLabel notificationLabel;
    private Timer notificationTimer;
    private JLabel trackedValue;
    private JLabel throttledValue;
    private JLabel coolingValue;
    private JLabel signalsValue;
    private JLabel pacedValue;
    private JLabel emptyLabel;
    private CardLayout cardLayout;
    private JPanel cardsPanel;
    private HostDetailPanel detailPanel;
    private JSplitPane contentSplit;
    private Timer refreshTimer;
    private boolean updatingToggle;

    /** Pending per-host snapshots gathered from sender threads, guarded by themselves. */
    private final Map<String, HostState.HostSnapshot> pendingUpdates = new HashMap<>();

    private boolean updateScheduled;
    private volatile boolean disposed;

    /** Filter options for the host table. */
    private enum StateFilter {
        ALL("crimsonratelimit.panel.filter.all"),
        ACTIVE("crimsonratelimit.panel.filter.active"),
        THROTTLED("crimsonratelimit.panel.filter.throttled"),
        COOLING("crimsonratelimit.panel.filter.cooling"),
        PAUSED("crimsonratelimit.panel.filter.paused"),
        FREE("crimsonratelimit.panel.filter.free");

        private final String key;

        StateFilter(String key) {
            this.key = key;
        }

        @Override
        public String toString() {
            return Constant.messages.getString(key);
        }
    }

    /**
     * Constructs the status panel.
     *
     * @param extension the parent extension
     */
    @SuppressWarnings("this-escape")
    public CrimsonRateLimitPanel(ExtensionCrimsonRateLimit extension) {
        super();
        this.extension = extension;
        setName(Constant.messages.getString("crimsonratelimit.panel.title"));
        getAccessibleContext()
                .setAccessibleName(Constant.messages.getString("crimsonratelimit.panel.title"));
        setIcon(ExtensionCrimsonRateLimit.getIcon());
        setLayout(new BorderLayout());
        add(createHeaderPanel(), BorderLayout.PAGE_START);
        add(createMainPanel(), BorderLayout.CENTER);

        refreshTimer = new Timer((int) REFRESH_INTERVAL_MS, e -> refreshDynamic());
        refreshTimer.setRepeats(true);
        refreshTimer.start();

        refreshFromEngine();
    }

    private JPanel createHeaderPanel() {
        JPanel header = new JPanel(new BorderLayout());

        JToolBar toolBar = new JToolBar();
        toolBar.setFloatable(false);
        toolBar.setRollover(true);

        enabledToggle = new JToggleButton();
        enabledToggle.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.toggle.tooltip"));
        enabledToggle.setFocusable(true);
        enabledToggle.addActionListener(this::toggleEnabled);
        toolBar.add(enabledToggle);

        toolBar.addSeparator();

        headerSummaryLabel = new JLabel();
        headerSummaryLabel.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
        toolBar.add(headerSummaryLabel);
        header.add(toolBar, BorderLayout.PAGE_START);

        JPanel stats = new JPanel(new GridLayout(1, 5, 8, 8));
        stats.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        trackedValue = new JLabel("0");
        throttledValue = new JLabel("0");
        coolingValue = new JLabel("0");
        signalsValue = new JLabel("0");
        pacedValue = new JLabel("0");
        stats.add(createStatCard("crimsonratelimit.panel.card.tracked", trackedValue));
        stats.add(createStatCard("crimsonratelimit.panel.card.throttled", throttledValue));
        stats.add(createStatCard("crimsonratelimit.panel.card.cooling", coolingValue));
        stats.add(createStatCard("crimsonratelimit.panel.card.signals", signalsValue));
        stats.add(createStatCard("crimsonratelimit.panel.card.paced", pacedValue));
        header.add(stats, BorderLayout.CENTER);

        disabledBanner = new JLabel(
                Constant.messages.getString("crimsonratelimit.panel.banner.disabled"));
        disabledBanner.setOpaque(true);
        disabledBanner.setBackground(UiTheme.blend(UiTheme.panelBackground(), Color.ORANGE, 0.22));
        disabledBanner.setForeground(UiTheme.labelForeground());
        disabledBanner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        disabledBanner.setVisible(false);

        notificationLabel = new JLabel();
        notificationLabel.setOpaque(true);
        notificationLabel.setBackground(
                UiTheme.blend(UiTheme.panelBackground(), new Color(0x1E, 0x88, 0xE5), 0.18));
        notificationLabel.setForeground(UiTheme.labelForeground());
        notificationLabel.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        notificationLabel.setVisible(false);

        JPanel banners = new JPanel(new BorderLayout());
        banners.add(disabledBanner, BorderLayout.NORTH);
        banners.add(notificationLabel, BorderLayout.SOUTH);
        header.add(banners, BorderLayout.PAGE_END);
        return header;
    }

    /**
     * Shows a transient notification banner inside the panel. The banner hides automatically
     * after a few seconds.
     *
     * @param message the notification message
     */
    public void showNotification(String message) {
        if (disposed || notificationLabel == null) {
            return;
        }
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(() -> showNotification(message));
            return;
        }
        notificationLabel.setText(message);
        notificationLabel.setVisible(true);
        revalidate();
        if (notificationTimer == null) {
            notificationTimer =
                    new Timer(
                            8_000,
                            e -> {
                                if (notificationLabel != null) {
                                    notificationLabel.setVisible(false);
                                    revalidate();
                                }
                            });
            notificationTimer.setRepeats(false);
        }
        notificationTimer.restart();
    }

    private static JPanel createStatCard(String titleKey, JLabel valueLabel) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(UiTheme.borderColor()),
                        BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        JLabel title = new JLabel(Constant.messages.getString(titleKey));
        title.setForeground(UiTheme.mutedForeground());
        title.setFont(title.getFont().deriveFont(Font.PLAIN, 11f));
        valueLabel.setFont(valueLabel.getFont().deriveFont(Font.BOLD, 16f));
        card.add(title, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private JPanel createMainPanel() {
        JPanel main = new JPanel(new BorderLayout());

        JPanel filterBar = new JPanel(new BorderLayout());
        filterBar.setBorder(BorderFactory.createEmptyBorder(0, 8, 6, 8));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JLabel searchLabel = new JLabel(
                Constant.messages.getString("crimsonratelimit.panel.filter.search"));
        searchField = new JTextField(18);
        searchField.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.filter.search.tooltip"));
        searchLabel.setLabelFor(searchField);
        searchField
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                applyFilter();
                            }
                        });
        left.add(searchLabel);
        left.add(searchField);

        JButton clearFilterButton =
                new JButton(Constant.messages.getString("crimsonratelimit.panel.filter.clear"));
        clearFilterButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.filter.clear.tooltip"));
        clearFilterButton.addActionListener(
                e -> {
                    searchField.setText("");
                    stateFilterCombo.setSelectedItem(StateFilter.ALL);
                    applyFilter();
                });
        left.add(clearFilterButton);

        JLabel stateLabel = new JLabel(
                Constant.messages.getString("crimsonratelimit.panel.filter.state"));
        stateFilterCombo = new JComboBox<>(StateFilter.values());
        stateLabel.setLabelFor(stateFilterCombo);
        stateFilterCombo.addActionListener(e -> applyFilter());
        left.add(stateLabel);
        left.add(stateFilterCombo);
        filterBar.add(left, BorderLayout.WEST);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        pauseButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.pause"));
        pauseButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.pause.tooltip"));
        pauseButton.setEnabled(false);
        pauseButton.addActionListener(this::togglePauseSelected);
        actions.add(pauseButton);

        resetButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.resetHost"));
        resetButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.resetHost.tooltip"));
        resetButton.setEnabled(false);
        resetButton.addActionListener(this::resetSelectedHosts);
        actions.add(resetButton);

        exportButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.export"));
        exportButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.export.tooltip"));
        exportButton.setEnabled(false);
        exportButton.addActionListener(this::exportHosts);
        actions.add(exportButton);

        clearButton = new JButton(
                Constant.messages.getString("crimsonratelimit.panel.button.clear"));
        clearButton.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.button.clear.tooltip"));
        clearButton.addActionListener(this::clearAllWithConfirmation);
        actions.add(clearButton);
        filterBar.add(actions, BorderLayout.EAST);
        main.add(filterBar, BorderLayout.PAGE_START);

        cardsPanel = new JPanel();
        cardLayout = new CardLayout();
        cardsPanel.setLayout(cardLayout);

        JScrollPane scrollPane = new JScrollPane(getTable());
        cardsPanel.add(scrollPane, "table");

        JPanel emptyPanel = new JPanel(new BorderLayout());
        // The text is fixed. ZAP shows HTML only in this label type.
        emptyLabel =
                new ZapHtmlLabel(Constant.messages.getString("crimsonratelimit.panel.empty"));
        emptyLabel.setHorizontalAlignment(JLabel.CENTER);
        emptyLabel.setForeground(UiTheme.mutedForeground());
        emptyLabel.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        emptyPanel.add(emptyLabel, BorderLayout.CENTER);
        cardsPanel.add(emptyPanel, "empty");

        detailPanel =
                new HostDetailPanel(
                        () -> togglePauseSelected(null),
                        () -> resetSelectedHosts(null),
                        this::overrideSelectedHost,
                        this::probeSelectedHost,
                        this::showSelectedHostHistory);
        contentSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, cardsPanel, detailPanel);
        contentSplit.setResizeWeight(0.68);
        contentSplit.setContinuousLayout(true);
        contentSplit.setOneTouchExpandable(true);
        contentSplit.setBorder(null);
        main.add(contentSplit, BorderLayout.CENTER);
        return main;
    }

    @SuppressWarnings("unchecked")
    private JTable getTable() {
        if (table == null) {
            table =
                    new JTable(tableModel) {
                        private static final long serialVersionUID = 1L;

                        @Override
                        public String getToolTipText(MouseEvent event) {
                            int viewRow = rowAtPoint(event.getPoint());
                            int viewCol = columnAtPoint(event.getPoint());
                            if (viewRow < 0 || viewCol < 0) {
                                return null;
                            }
                            int modelRow = convertRowIndexToModel(viewRow);
                            int modelCol = convertColumnIndexToModel(viewCol);
                            HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
                            if (snapshot == null) {
                                return null;
                            }
                            return tooltipFor(snapshot, modelCol);
                        }

                        @Override
                        public Component prepareRenderer(
                                TableCellRenderer renderer, int row, int column) {
                            Component component = super.prepareRenderer(renderer, row, column);
                            if (!isRowSelected(row)) {
                                int modelRow = convertRowIndexToModel(row);
                                HostState.HostSnapshot snapshot =
                                        tableModel.getSnapshotAt(modelRow);
                                Color tint = UiTheme.rowTint(snapshot);
                                component.setBackground(
                                        tint != null ? tint : tableModelBackground());
                            }
                            return component;
                        }
                    };
            table.getAccessibleContext()
                    .setAccessibleName(
                            Constant.messages.getString("crimsonratelimit.panel.table.accessible"));
            table.setAutoCreateRowSorter(true);
            table.setRowSelectionAllowed(true);
            table.setColumnSelectionAllowed(false);
            table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
            table.setFillsViewportHeight(true);
            table.setShowGrid(false);
            table.setRowHeight(Math.max(24, table.getRowHeight() + 4));
            table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
            table.getSelectionModel()
                    .addListSelectionListener(
                            e -> {
                                updateButtons();
                                updateDetailPanel();
                            });

            JTableHeader header =
                    new JTableHeader(table.getColumnModel()) {
                        private static final long serialVersionUID = 1L;

                        @Override
                        public String getToolTipText(MouseEvent event) {
                            int viewColumn = columnAtPoint(event.getPoint());
                            if (viewColumn < 0) {
                                return null;
                            }
                            int modelColumn = table.convertColumnIndexToModel(viewColumn);
                            return Constant.messages.getString(
                                    "crimsonratelimit.panel.col.tooltip."
                                            + COLUMN_KEYS[modelColumn].substring(
                                                    "crimsonratelimit.panel.col.".length()));
                        }
                    };
            header.setTable(table);
            table.setTableHeader(header);

            sorter = (TableRowSorter<HostTableModel>) table.getRowSorter();
            table.getColumnModel().getColumn(1).setCellRenderer(new UiTheme.StatusBadgeRenderer());
            DefaultTableCellRenderer rightRenderer = new DefaultTableCellRenderer();
            rightRenderer.setHorizontalAlignment(JLabel.RIGHT);
            table.getColumnModel().getColumn(5).setCellRenderer(rightRenderer);
            table.getColumnModel().getColumn(6).setCellRenderer(rightRenderer);

            for (int i = 0; i < COLUMN_WIDTHS.length; i++) {
                table.getColumnModel().getColumn(i).setPreferredWidth(COLUMN_WIDTHS[i]);
            }

            JPopupMenu popup = createContextMenu();
            table.addMouseListener(
                    new MouseAdapter() {
                        @Override
                        public void mousePressed(MouseEvent e) {
                            maybeShowPopup(e);
                        }

                        @Override
                        public void mouseReleased(MouseEvent e) {
                            maybeShowPopup(e);
                        }

                        @Override
                        public void mouseClicked(MouseEvent e) {
                            if (e.getClickCount() == 2 && e.getButton() == MouseEvent.BUTTON1) {
                                int row = table.rowAtPoint(e.getPoint());
                                if (row >= 0) {
                                    showDetailsForViewRow(row);
                                }
                            }
                        }

                        private void maybeShowPopup(MouseEvent e) {
                            if (!e.isPopupTrigger()) {
                                return;
                            }
                            int row = table.rowAtPoint(e.getPoint());
                            if (row < 0) {
                                return;
                            }
                            if (!table.isRowSelected(row)) {
                                table.setRowSelectionInterval(row, row);
                            }
                            updateContextMenuState();
                            popup.show(table, e.getX(), e.getY());
                        }
                    });
        }
        return table;
    }

    private static Color tableModelBackground() {
        Color c = javax.swing.UIManager.getColor("Table.background");
        return c != null ? c : Color.WHITE;
    }

    private String tooltipFor(HostState.HostSnapshot snapshot, int modelColumn) {
        int threshold = successThreshold();
        return switch (modelColumn) {
            case 0 -> snapshot.host();
            case 1 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.state",
                            UiTheme.statusLabel(snapshot));
            case 2 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.delay",
                            snapshot.currentDelayMs());
            case 3 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.cooldown",
                            snapshot.cooldownRemainingMs());
            case 4 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.recovery",
                            snapshot.successStreak(),
                            threshold);
            case 5 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.signals", snapshot.signals());
            case 6 ->
                    Constant.messages.getString(
                            "crimsonratelimit.panel.tooltip.paced", snapshot.gatedRequests());
            case 7 -> snapshot.lastSignalAt() > 0 ? UiTheme.formatTimestamp(snapshot.lastSignalAt()) : null;
            case 8 -> {
                if (snapshot.lastVendor().isEmpty()) {
                    yield null;
                }
                String suggested =
                        com.crimsonwall.crimsonratelimit.throttle.Profiles.suggestedForVendor(
                                snapshot.lastVendor());
                yield suggested == null
                        ? Constant.messages.getString(
                                "crimsonratelimit.panel.tooltip.vendor", snapshot.lastVendor())
                        : Constant.messages.getString(
                                "crimsonratelimit.panel.tooltip.vendorSuggested",
                                snapshot.lastVendor(),
                                suggested);
            }
            case 9 ->
                    snapshot.lastStatusCode() > 0
                            ? Constant.messages.getString(
                                    "crimsonratelimit.panel.tooltip.lastCode",
                                    snapshot.lastStatusCode(),
                                    UiTheme.formatDuration(snapshot.lastRetryAfterMs()))
                            : null;
            default -> null;
        };
    }

    private JPopupMenu createContextMenu() {
        JPopupMenu popup = new JPopupMenu();
        contextPauseItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.button.pause"));
        contextPauseItem.addActionListener(e -> togglePauseSelected(e));
        popup.add(contextPauseItem);

        JMenuItem resetItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.button.resetHost"));
        resetItem.addActionListener(this::resetSelectedHosts);
        popup.add(resetItem);

        JMenuItem overrideItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.overrideDelay"));
        overrideItem.addActionListener(e -> overrideSelectedHost());
        popup.add(overrideItem);

        JMenuItem probeItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.probe"));
        probeItem.addActionListener(e -> probeSelectedHost());
        popup.add(probeItem);

        JMenuItem historyItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.showInHistory"));
        historyItem.addActionListener(e -> showSelectedHostHistory());
        popup.add(historyItem);

        popup.addSeparator();

        JMenuItem excludeItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.excludeHost"));
        excludeItem.setToolTipText(
                Constant.messages.getString("crimsonratelimit.panel.context.excludeHost.tooltip"));
        excludeItem.addActionListener(this::excludeSelectedHosts);
        popup.add(excludeItem);

        popup.addSeparator();

        JMenuItem copyItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.copyHost"));
        copyItem.addActionListener(this::copySelectedHost);
        popup.add(copyItem);

        JMenuItem detailsItem = new JMenuItem(
                Constant.messages.getString("crimsonratelimit.panel.context.details"));
        detailsItem.addActionListener(
                e -> {
                    int viewRow = table.getSelectedRow();
                    if (viewRow >= 0) {
                        showDetailsForViewRow(viewRow);
                    }
                });
        popup.add(detailsItem);
        return popup;
    }

    private int successThreshold() {
        RateLimitEngine engine = extension.getEngine();
        ThrottlePolicy policy = engine != null ? engine.getPolicy() : null;
        return policy != null ? policy.successThreshold : 0;
    }

    private void toggleEnabled(ActionEvent e) {
        if (updatingToggle) {
            return;
        }
        CrimsonRateLimitParam config = extension.getParam();
        if (config == null) {
            return;
        }
        config.setEnabled(enabledToggle.isSelected());
        extension.applyPolicy();
        refreshFromEngine();
    }

    private void resetSelectedHosts(ActionEvent e) {
        List<String> hosts = selectedHosts();
        if (hosts.isEmpty()) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine == null) {
            return;
        }
        for (String host : hosts) {
            engine.resetHost(host);
        }
    }

    private void togglePauseSelected(ActionEvent e) {
        List<String> hosts = selectedHosts();
        if (hosts.isEmpty()) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine == null) {
            return;
        }
        boolean allPaused = true;
        List<HostState.HostSnapshot> snapshots = new ArrayList<>();
        for (String host : hosts) {
            HostState.HostSnapshot snapshot = engine.snapshot(host);
            if (snapshot != null) {
                snapshots.add(snapshot);
                if (!snapshot.paused()) {
                    allPaused = false;
                }
            }
        }
        for (HostState.HostSnapshot snapshot : snapshots) {
            engine.setHostPaused(snapshot.host(), !allPaused);
        }
    }

    private void exportHosts(ActionEvent e) {
        List<HostState.HostSnapshot> snapshots = tableModel.snapshots();
        if (snapshots.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonratelimit.panel.export.empty"),
                    Constant.messages.getString("crimsonratelimit.panel.export.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(
                Constant.messages.getString("crimsonratelimit.panel.export.title"));
        chooser.setSelectedFile(new java.io.File("crimsonratelimit-hosts.csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        java.io.File file = chooser.getSelectedFile();
        if (file.exists()) {
            int overwrite =
                    JOptionPane.showConfirmDialog(
                            this,
                            Constant.messages.getString(
                                    "crimsonratelimit.panel.export.overwrite", file.getName()),
                            Constant.messages.getString("crimsonratelimit.panel.export.title"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (overwrite != JOptionPane.YES_OPTION) {
                return;
            }
        }
        boolean json = file.getName().toLowerCase(Locale.ROOT).endsWith(".json");
        try {
            String content = json ? toJson(snapshots) : toCsv(snapshots);
            Files.writeString(file.toPath(), content, StandardCharsets.UTF_8);
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString(
                            "crimsonratelimit.panel.export.saved", snapshots.size(), file.getName()),
                    Constant.messages.getString("crimsonratelimit.panel.export.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString(
                            "crimsonratelimit.panel.export.failed", ex.getMessage()),
                    Constant.messages.getString("crimsonratelimit.panel.export.title"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private String toCsv(List<HostState.HostSnapshot> snapshots) {
        StringBuilder sb = new StringBuilder();
        sb.append(
                "host,status,paused,currentDelayMs,cooldownRemainingMs,successStreak,signals,"
                        + "gatedRequests,lastSignalAt,lastVendor,lastStatusCode,lastRetryAfterMs\n");
        for (HostState.HostSnapshot s : snapshots) {
            sb.append(csv(s.host()))
                    .append(',')
                    .append(csv(UiTheme.statusLabel(s)))
                    .append(',')
                    .append(s.paused())
                    .append(',')
                    .append(s.currentDelayMs())
                    .append(',')
                    .append(s.cooldownRemainingMs())
                    .append(',')
                    .append(s.successStreak())
                    .append(',')
                    .append(s.signals())
                    .append(',')
                    .append(s.gatedRequests())
                    .append(',')
                    .append(s.lastSignalAt())
                    .append(',')
                    .append(csv(s.lastVendor()))
                    .append(',')
                    .append(s.lastStatusCode())
                    .append(',')
                    .append(s.lastRetryAfterMs())
                    .append('\n');
        }
        return sb.toString();
    }

    private static String csv(String value) {
        if (value == null) {
            return "";
        }
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private String toJson(List<HostState.HostSnapshot> snapshots) {
        StringBuilder sb = new StringBuilder("[\n");
        for (int i = 0; i < snapshots.size(); i++) {
            HostState.HostSnapshot s = snapshots.get(i);
            sb.append("  {")
                    .append("\"host\":\"").append(json(s.host())).append("\",")
                    .append("\"status\":\"").append(json(s.status().name())).append("\",")
                    .append("\"paused\":").append(s.paused()).append(',')
                    .append("\"currentDelayMs\":").append(s.currentDelayMs()).append(',')
                    .append("\"cooldownRemainingMs\":")
                    .append(s.cooldownRemainingMs()).append(',')
                    .append("\"successStreak\":").append(s.successStreak()).append(',')
                    .append("\"signals\":").append(s.signals()).append(',')
                    .append("\"gatedRequests\":").append(s.gatedRequests()).append(',')
                    .append("\"lastSignalAt\":").append(s.lastSignalAt()).append(',')
                    .append("\"lastVendor\":\"").append(json(s.lastVendor())).append("\",")
                    .append("\"lastStatusCode\":").append(s.lastStatusCode()).append(',')
                    .append("\"lastRetryAfterMs\":").append(s.lastRetryAfterMs())
                    .append('}');
            if (i < snapshots.size() - 1) {
                sb.append(',');
            }
            sb.append('\n');
        }
        return sb.append("]\n").toString();
    }

    private static String json(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private void overrideSelectedHost() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        String host = tableModel.getHostAt(modelRow);
        HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
        if (host == null || snapshot == null) {
            return;
        }
        JSpinner delaySpinner = overrideSpinner(snapshot.currentDelayMs(), 3_600_000L, 50L);
        JSpinner cooldownSpinner =
                overrideSpinner(snapshot.cooldownRemainingMs(), 86_400_000L, 1_000L);
        JPanel form = new JPanel(new GridLayout(0, 2, 8, 6));
        JLabel delayLabel =
                new JLabel(Constant.messages.getString("crimsonratelimit.panel.override.delay"));
        delayLabel.setLabelFor(delaySpinner);
        JLabel cooldownLabel =
                new JLabel(Constant.messages.getString("crimsonratelimit.panel.override.cooldown"));
        cooldownLabel.setLabelFor(cooldownSpinner);
        form.add(delayLabel);
        form.add(delaySpinner);
        form.add(cooldownLabel);
        form.add(cooldownSpinner);
        int result =
                JOptionPane.showConfirmDialog(
                        this,
                        form,
                        Constant.messages.getString("crimsonratelimit.panel.override.title"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.PLAIN_MESSAGE);
        if (result == JOptionPane.OK_OPTION) {
            RateLimitEngine engine = extension.getEngine();
            if (engine != null) {
                engine.forceHostOverride(
                        host, (Long) delaySpinner.getValue(), (Long) cooldownSpinner.getValue());
            }
        }
    }

    /**
     * Makes a spinner for the override dialog. The spinner holds {@code Long} values.
     *
     * @param value the current value
     * @param max the usual largest value
     * @param step the step size
     * @return the spinner
     */
    static JSpinner overrideSpinner(long value, long max, long step) {
        // The API can set a value above the usual limit. The model must accept it.
        return new JSpinner(
                new SpinnerNumberModel(
                        Long.valueOf(value),
                        Long.valueOf(0L),
                        Long.valueOf(Math.max(max, value)),
                        Long.valueOf(step)));
    }

    private void probeSelectedHost() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        String host = tableModel.getHostAt(modelRow);
        CrimsonRateLimitParam config = extension.getParam();
        if (host == null || config == null) {
            return;
        }
        if (!config.isProbeEnabled()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonratelimit.panel.probe.disabled"),
                    Constant.messages.getString("crimsonratelimit.panel.probe.disabled.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        PreflightProbeService service = extension.getProbeService();
        if (service == null) {
            return;
        }
        String url = extension.getScheme(host) + "://" + host + "/";
        extension.showNotification(
                Constant.messages.getString(
                        "crimsonratelimit.panel.probe.started",
                        host,
                        config.getProbeRequests(),
                        config.getProbeMethod()));
        service.runAsync(url, this::showProbeResult);
    }

    private void showProbeResult(ProbeResult result) {
        if (result == null || disposed) {
            return;
        }
        String message;
        if (result.error() != null) {
            message =
                    Constant.messages.getString(
                            "crimsonratelimit.panel.probe.result.error",
                            result.url(),
                            result.error());
        } else if (result.rateLimited()) {
            message =
                    Constant.messages.getString(
                            "crimsonratelimit.panel.probe.result.limited",
                            result.url(),
                            result.firstSignalAttempt(),
                            result.maxAttempts(),
                            result.lastStatusCode(),
                            UiTheme.formatDuration(result.suggestedDelayMs()),
                            UiTheme.formatCooldown(result.cooldownMs()));
        } else {
            message =
                    Constant.messages.getString(
                            "crimsonratelimit.panel.probe.result.clear",
                            result.url(),
                            result.attempts(),
                            result.maxAttempts(),
                            result.method(),
                            result.lastStatusCode());
        }
        extension.showNotification(message);
        JOptionPane.showMessageDialog(
                this,
                message,
                Constant.messages.getString("crimsonratelimit.panel.probe.result.title"),
                result.rateLimited() ? JOptionPane.WARNING_MESSAGE : JOptionPane.INFORMATION_MESSAGE);
        updateDetailPanel();
    }

    private void showSelectedHostHistory() {
        int viewRow = table != null ? table.getSelectedRow() : -1;
        if (viewRow < 0) {
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
        int historyId = snapshot != null ? snapshot.lastHistoryId() : 0;
        if (historyId <= 0) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonratelimit.panel.history.none"),
                    Constant.messages.getString("crimsonratelimit.panel.context.showInHistory"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        try {
            ExtensionHistory history =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionHistory.class);
            if (history == null) {
                return;
            }
            HistoryReference reference = history.getHistoryReference(historyId);
            if (reference != null) {
                history.showInHistory(reference);
            }
        } catch (Throwable t) {
            LOGGER.debug("Could not show history entry {}: {}", historyId, t.getMessage());
        }
    }

    private void excludeSelectedHosts(ActionEvent e) {
        List<String> hosts = selectedHosts();
        if (hosts.isEmpty()) {
            return;
        }
        CrimsonRateLimitParam config = extension.getParam();
        if (config == null) {
            return;
        }
        Set<String> excluded =
                new TreeSet<>(CrimsonRateLimitParam.parseExcludedHosts(config.getExcludedHosts()));
        excluded.addAll(hosts);
        config.setExcludedHosts(String.join(", ", excluded));
        extension.applyPolicy();
    }

    private void clearAllWithConfirmation(ActionEvent e) {
        int result =
                JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("crimsonratelimit.panel.confirm.clear"),
                        Constant.messages.getString("crimsonratelimit.panel.confirm.clear.title"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE);
        if (result == JOptionPane.YES_OPTION) {
            RateLimitEngine engine = extension.getEngine();
            if (engine != null) {
                engine.clearAll();
            }
        }
    }

    private void copySelectedHost(ActionEvent e) {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        String host = tableModel.getHostAt(modelRow);
        if (host != null) {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(host), null);
        }
    }

    private void showDetailsForViewRow(int viewRow) {
        int modelRow = table.convertRowIndexToModel(viewRow);
        String host = tableModel.getHostAt(modelRow);
        if (host == null) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        HostState.HostSnapshot snapshot = engine != null ? engine.snapshot(host) : null;
        if (snapshot == null) {
            snapshot = tableModel.getSnapshotAt(modelRow);
        }
        if (snapshot == null) {
            return;
        }
        int threshold = successThreshold();
        StringBuilder sb = new StringBuilder();
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.host"))
                .append(": ")
                .append(snapshot.host())
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.state"))
                .append(": ")
                .append(UiTheme.statusLabel(snapshot))
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.delay"))
                .append(": ")
                .append(UiTheme.formatDuration(snapshot.currentDelayMs()))
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.cooldown"))
                .append(": ")
                .append(UiTheme.formatCooldown(snapshot.cooldownRemainingMs()))
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.recovery"))
                .append(": ")
                .append(snapshot.successStreak())
                .append(" / ")
                .append(threshold)
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.signals"))
                .append(": ")
                .append(snapshot.signals())
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.paced"))
                .append(": ")
                .append(snapshot.gatedRequests())
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.lastSignal"))
                .append(": ")
                .append(UiTheme.formatTimestamp(snapshot.lastSignalAt()))
                .append(" (")
                .append(UiTheme.formatRelative(snapshot.lastSignalAt(), System.currentTimeMillis()))
                .append(")\n");
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.vendor"))
                .append(": ")
                .append(snapshot.lastVendor().isEmpty() ? "-" : snapshot.lastVendor());
        String suggested =
                com.crimsonwall.crimsonratelimit.throttle.Profiles.suggestedForVendor(
                        snapshot.lastVendor());
        if (suggested != null) {
            sb.append(" (")
                    .append(
                            Constant.messages.getString(
                                    "crimsonratelimit.panel.details.suggestedPreset", suggested))
                    .append(')');
        }
        sb.append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.lastCode"))
                .append(": ")
                .append(snapshot.lastStatusCode() > 0 ? snapshot.lastStatusCode() : "-")
                .append('\n');
        sb.append(Constant.messages.getString("crimsonratelimit.panel.details.retryAfter"))
                .append(": ")
                .append(UiTheme.formatDuration(snapshot.lastRetryAfterMs()))
                .append('\n');

        List<EngineEvent> events = engine != null ? engine.events(host, 10) : List.of();
        sb.append('\n')
                .append(Constant.messages.getString("crimsonratelimit.panel.details.recentEvents"))
                .append(":\n");
        if (events.isEmpty()) {
            sb.append("  -\n");
        } else {
            for (EngineEvent event : events) {
                sb.append("  ")
                        .append(UiTheme.formatTimestamp(event.timestamp()))
                        .append("  ")
                        .append(event.type())
                        .append("  ");
                if (event.statusCode() > 0) {
                    sb.append('[').append(event.statusCode()).append("] ");
                }
                sb.append(event.detail());
                if (event.delayMs() > 0) {
                    sb.append(" (delay ")
                            .append(UiTheme.formatDuration(event.delayMs()))
                            .append(')');
                }
                sb.append('\n');
            }
        }
        JOptionPane.showMessageDialog(
                this,
                sb.toString(),
                Constant.messages.getString("crimsonratelimit.panel.details.title"),
                JOptionPane.INFORMATION_MESSAGE);
    }

    private List<String> selectedHosts() {
        List<String> hosts = new ArrayList<>();
        if (table == null) {
            return hosts;
        }
        int[] viewRows = table.getSelectedRows();
        for (int viewRow : viewRows) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            String host = tableModel.getHostAt(modelRow);
            if (host != null) {
                hosts.add(host);
            }
        }
        return hosts;
    }

    private void applyFilter() {
        if (sorter == null) {
            return;
        }
        String query =
                searchField != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";
        StateFilter filter =
                stateFilterCombo != null && stateFilterCombo.getSelectedItem() instanceof StateFilter f
                        ? f
                        : StateFilter.ALL;
        sorter.setRowFilter(
                new RowFilter<>() {
                    @Override
                    public boolean include(
                            Entry<? extends HostTableModel, ? extends Integer> entry) {
                        HostState.HostSnapshot snapshot =
                                entry.getModel().getSnapshotAt(entry.getIdentifier());
                        if (snapshot == null) {
                            return false;
                        }
                        if (!matchesState(snapshot, filter)) {
                            return false;
                        }
                        if (query.isEmpty()) {
                            return true;
                        }
                        return snapshot.host().toLowerCase(Locale.ROOT).contains(query)
                                || snapshot.lastVendor().toLowerCase(Locale.ROOT).contains(query)
                                || (snapshot.lastVendor().isEmpty()
                                        && "unknown".startsWith(query))
                                || String.valueOf(snapshot.lastStatusCode()).contains(query);
                    }
                });
        updateEmptyState();
        updateButtons();
    }

    private static boolean matchesState(HostState.HostSnapshot snapshot, StateFilter filter) {
        return switch (filter) {
            case ALL -> true;
            case ACTIVE -> !snapshot.paused() && snapshot.status() != HostState.Status.FREE;
            case THROTTLED ->
                    !snapshot.paused() && snapshot.status() == HostState.Status.THROTTLED;
            case COOLING -> !snapshot.paused() && snapshot.status() == HostState.Status.COOLING;
            case PAUSED -> snapshot.paused();
            case FREE -> !snapshot.paused() && snapshot.status() == HostState.Status.FREE;
        };
    }

    private void updateContextMenuState() {
        if (contextPauseItem == null || table == null) {
            return;
        }
        boolean allPaused = table.getSelectedRowCount() > 0;
        for (int viewRow : table.getSelectedRows()) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
            if (snapshot == null || !snapshot.paused()) {
                allPaused = false;
                break;
            }
        }
        contextPauseItem.setText(
                Constant.messages.getString(
                        allPaused
                                ? "crimsonratelimit.panel.button.resume"
                                : "crimsonratelimit.panel.button.pause"));
    }

    private void updateButtons() {
        int selected = table != null ? table.getSelectedRowCount() : 0;
        boolean hasRows = tableModel.getRowCount() > 0;
        if (exportButton != null) {
            exportButton.setEnabled(hasRows);
        }
        if (clearButton != null) {
            clearButton.setEnabled(hasRows);
        }
        if (resetButton != null) {
            resetButton.setEnabled(selected > 0);
        }
        if (pauseButton != null) {
            pauseButton.setEnabled(selected > 0);
            boolean allPaused = selected > 0;
            if (selected > 0 && table != null) {
                RateLimitEngine engine = extension.getEngine();
                for (int viewRow : table.getSelectedRows()) {
                    int modelRow = table.convertRowIndexToModel(viewRow);
                    HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
                    if (snapshot == null || !snapshot.paused()) {
                        allPaused = false;
                        break;
                    }
                }
            }
            pauseButton.setText(
                    Constant.messages.getString(
                            allPaused
                                    ? "crimsonratelimit.panel.button.resume"
                                    : "crimsonratelimit.panel.button.pause"));
        }
    }

    private void updateSummary() {
        boolean enabled = extension.isThrottlingEnabled();
        updatingToggle = true;
        try {
            if (enabledToggle != null) {
                enabledToggle.setSelected(enabled);
                enabledToggle.setText(
                        Constant.messages.getString(
                                enabled
                                        ? "crimsonratelimit.panel.toggle.on"
                                        : "crimsonratelimit.panel.toggle.off"));
            }
        } finally {
            updatingToggle = false;
        }
        if (disabledBanner != null && disabledBanner.isVisible() == enabled) {
            disabledBanner.setVisible(!enabled);
            revalidate();
        }
        RateLimitEngine engine = extension.getEngine();
        ThrottlePolicy policy = engine != null ? engine.getPolicy() : null;
        CrimsonRateLimitParam config = extension.getParam();
        String profile = config != null ? config.getProfile() : "";
        if (headerSummaryLabel != null) {
            int ruleCount = policy != null ? policy.triggerRules.size() : 0;
            headerSummaryLabel.setText(
                    Constant.messages.getString(
                            "crimsonratelimit.panel.header.summary", profile, ruleCount));
            if (policy != null) {
                String rules =
                        policy.triggerRules.stream()
                                .map(TriggerRule::describe)
                                .collect(Collectors.joining("; "));
                headerSummaryLabel.setToolTipText(
                        Constant.messages.getString(
                                "crimsonratelimit.panel.header.rules", rules));
            }
        }

        List<HostState.HostSnapshot> snapshots = tableModel.snapshots();
        int tracked = snapshots.size();
        int throttled = 0;
        int cooling = 0;
        int signals = 0;
        int paced = 0;
        for (HostState.HostSnapshot snapshot : snapshots) {
            signals += snapshot.signals();
            paced += snapshot.gatedRequests();
            if (!snapshot.paused()) {
                if (snapshot.status() == HostState.Status.THROTTLED) {
                    throttled++;
                } else if (snapshot.status() == HostState.Status.COOLING) {
                    cooling++;
                }
            }
        }
        if (trackedValue != null) {
            trackedValue.setText(String.valueOf(tracked));
            throttledValue.setText(String.valueOf(throttled));
            coolingValue.setText(String.valueOf(cooling));
            signalsValue.setText(String.valueOf(signals));
            pacedValue.setText(String.valueOf(paced));
        }
    }

    private void updateEmptyState() {
        if (cardsPanel == null) {
            return;
        }
        boolean noHosts = tableModel.getRowCount() == 0;
        boolean noMatches = !noHosts && table != null && table.getRowCount() == 0;
        if ((noHosts || noMatches) && emptyLabel != null) {
            if (noHosts) {
                emptyLabel.setText(
                        Constant.messages.getString(
                                extension.isThrottlingEnabled()
                                        ? (extension.getParam() != null
                                                        && extension.getParam().isObserveOnly()
                                                ? "crimsonratelimit.panel.empty.observe"
                                                : "crimsonratelimit.panel.empty")
                                        : "crimsonratelimit.panel.empty.disabled"));
            } else {
                emptyLabel.setText(
                        Constant.messages.getString("crimsonratelimit.panel.empty.noMatches"));
            }
        }
        cardLayout.show(cardsPanel, noHosts || noMatches ? "empty" : "table");
    }

    /** Reloads all rows from the engine on the EDT. */
    public void refreshFromEngine() {
        if (disposed) {
            return;
        }
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(this::refreshFromEngine);
            return;
        }
        if (disposed) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine == null) {
            tableModel.replaceWith(Collections.emptyList());
        } else {
            tableModel.replaceWith(engine.snapshot());
        }
        updateSummary();
        updateEmptyState();
        updateButtons();
        applyFilter();
        updateDetailPanel();
    }

    private void updateDetailPanel() {
        if (detailPanel == null) {
            return;
        }
        if (table == null || table.getSelectedRow() < 0) {
            detailPanel.showEmpty();
            return;
        }
        int modelRow = table.convertRowIndexToModel(table.getSelectedRow());
        HostState.HostSnapshot snapshot = tableModel.getSnapshotAt(modelRow);
        if (snapshot == null) {
            detailPanel.showEmpty();
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine != null) {
            HostState.HostSnapshot current = engine.snapshot(snapshot.host());
            if (current != null) {
                snapshot = current;
            }
        }
        List<EngineEvent> events = engine != null ? engine.events(snapshot.host(), 40) : List.of();
        detailPanel.update(snapshot, events, successThreshold());
    }

    private void refreshDynamic() {
        if (disposed || !isShowing()) {
            return;
        }
        RateLimitEngine engine = extension.getEngine();
        if (engine != null) {
            tableModel.syncWith(engine.snapshot());
        }
        updateSummary();
        updateEmptyState();
        updateButtons();
        updateDetailPanel();
        if (table != null && table.isShowing()) {
            // Relative timestamps are computed at render time; repaint visible cells even if
            // no snapshot field changed this tick.
            table.repaint();
        }
    }

    /** Stops the panel timer and ignores further events (called on extension unload). */
    public void disposePanel() {
        disposed = true;
        if (refreshTimer != null) {
            refreshTimer.stop();
        }
        if (notificationTimer != null) {
            notificationTimer.stop();
        }
        synchronized (pendingUpdates) {
            pendingUpdates.clear();
        }
    }

    // --- EngineListener (called on ZAP sender threads) ---

    @Override
    public void hostUpdated(HostState.HostSnapshot snapshot) {
        if (disposed) {
            return;
        }
        synchronized (pendingUpdates) {
            pendingUpdates.put(snapshot.host(), snapshot);
            if (updateScheduled) {
                return;
            }
            updateScheduled = true;
        }
        EventQueue.invokeLater(this::drainPendingUpdates);
    }

    private void drainPendingUpdates() {
        if (disposed) {
            synchronized (pendingUpdates) {
                pendingUpdates.clear();
                updateScheduled = false;
            }
            return;
        }
        List<HostState.HostSnapshot> batch;
        synchronized (pendingUpdates) {
            batch = new ArrayList<>(pendingUpdates.values());
            pendingUpdates.clear();
            updateScheduled = false;
        }
        RateLimitEngine engine = extension.getEngine();
        for (HostState.HostSnapshot pending : batch) {
            if (disposed) {
                return;
            }
            if (engine == null) {
                continue;
            }
            // Re-read the current snapshot so a clear/reset/eviction raced by a sender thread
            // cannot re-insert stale state into the table.
            HostState.HostSnapshot current = engine.snapshot(pending.host());
            if (current != null) {
                tableModel.update(current);
            } else {
                tableModel.remove(pending.host());
            }
        }
        updateSummary();
        updateEmptyState();
        updateButtons();
        updateDetailPanel();
    }

    @Override
    public void hostRemoved(String host) {
        if (disposed) {
            return;
        }
        EventQueue.invokeLater(
                () -> {
                    if (disposed) {
                        return;
                    }
                    tableModel.remove(host);
                    updateSummary();
                    updateEmptyState();
                    updateButtons();
                    updateDetailPanel();
                });
    }

    @Override
    public void hostsCleared() {
        if (disposed) {
            return;
        }
        EventQueue.invokeLater(this::refreshFromEngine);
    }

    @Override
    public void policyChanged(ThrottlePolicy policy) {
        if (disposed) {
            return;
        }
        EventQueue.invokeLater(this::refreshFromEngine);
    }

    @Override
    public void eventRecorded(EngineEvent event) {
        if (disposed) {
            return;
        }
        EventQueue.invokeLater(
                () -> {
                    if (!disposed && table != null && table.getSelectedRow() >= 0) {
                        updateDetailPanel();
                    }
                });
    }

    /**
     * Table model holding one row per tracked host, keyed by host for in-place updates. All
     * mutation happens on the EDT.
     */
    private final class HostTableModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;

        private final Map<String, HostState.HostSnapshot> rows = new HashMap<>();
        private final Map<String, Integer> rowIndex = new HashMap<>();
        private List<String> order = new ArrayList<>();

        void replaceWith(List<HostState.HostSnapshot> snapshots) {
            rows.clear();
            rowIndex.clear();
            order = new ArrayList<>();
            for (HostState.HostSnapshot snapshot : snapshots) {
                rows.put(snapshot.host(), snapshot);
                order.add(snapshot.host());
            }
            reindex();
            fireTableDataChanged();
        }

        void syncWith(List<HostState.HostSnapshot> snapshots) {
            Map<String, HostState.HostSnapshot> incoming = new HashMap<>();
            for (HostState.HostSnapshot snapshot : snapshots) {
                incoming.put(snapshot.host(), snapshot);
            }
            for (String host : new ArrayList<>(order)) {
                if (!incoming.containsKey(host)) {
                    remove(host);
                }
            }
            for (HostState.HostSnapshot snapshot : snapshots) {
                update(snapshot);
            }
        }

        void update(HostState.HostSnapshot snapshot) {
            boolean isNew = !rows.containsKey(snapshot.host());
            if (!isNew && Objects.equals(rows.get(snapshot.host()), snapshot)) {
                return;
            }
            rows.put(snapshot.host(), snapshot);
            if (isNew) {
                order.add(snapshot.host());
                reindex();
                int row = rowIndex.getOrDefault(snapshot.host(), -1);
                if (row >= 0) {
                    fireTableRowsInserted(row, row);
                } else {
                    fireTableDataChanged();
                }
            } else {
                int row = rowIndex.getOrDefault(snapshot.host(), -1);
                if (row >= 0) {
                    fireTableRowsUpdated(row, row);
                } else {
                    fireTableDataChanged();
                }
            }
        }

        void remove(String host) {
            Integer oldRow = rowIndex.get(host);
            if (oldRow == null || !rows.containsKey(host)) {
                return;
            }
            rows.remove(host);
            order.remove(host);
            reindex();
            fireTableRowsDeleted(oldRow, oldRow);
        }

        HostState.HostSnapshot getSnapshotAt(int modelRow) {
            if (modelRow < 0 || modelRow >= order.size()) {
                return null;
            }
            return rows.get(order.get(modelRow));
        }

        List<HostState.HostSnapshot> snapshots() {
            List<HostState.HostSnapshot> result = new ArrayList<>(order.size());
            for (String host : order) {
                HostState.HostSnapshot snapshot = rows.get(host);
                if (snapshot != null) {
                    result.add(snapshot);
                }
            }
            return result;
        }

        String getHostAt(int modelRow) {
            if (modelRow < 0 || modelRow >= order.size()) {
                return null;
            }
            return order.get(modelRow);
        }

        private void reindex() {
            rowIndex.clear();
            Collections.sort(order);
            for (int i = 0; i < order.size(); i++) {
                rowIndex.put(order.get(i), i);
            }
        }

        @Override
        public int getRowCount() {
            return order.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMN_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COLUMN_KEYS[column]);
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            if (columnIndex == 1) {
                return HostState.HostSnapshot.class;
            }
            if (columnIndex == 5 || columnIndex == 6) {
                return Integer.class;
            }
            return Object.class;
        }

        @Override
        public Object getValueAt(int rowIndexValue, int columnIndex) {
            HostState.HostSnapshot snapshot = getSnapshotAt(rowIndexValue);
            if (snapshot == null) {
                return "";
            }
            return switch (columnIndex) {
                case 0 -> snapshot.host();
                case 1 -> snapshot;
                case 2 -> UiTheme.formatDuration(snapshot.currentDelayMs());
                case 3 -> UiTheme.formatCooldown(snapshot.cooldownRemainingMs());
                case 4 -> {
                    int threshold = successThreshold();
                    yield threshold > 0
                            ? snapshot.successStreak() + " / " + threshold
                            : String.valueOf(snapshot.successStreak());
                }
                case 5 -> snapshot.signals();
                case 6 -> snapshot.gatedRequests();
                case 7 ->
                        UiTheme.formatRelative(snapshot.lastSignalAt(), System.currentTimeMillis());
                case 8 -> snapshot.lastVendor().isEmpty() ? "-" : snapshot.lastVendor();
                case 9 ->
                        snapshot.lastStatusCode() > 0
                                ? String.valueOf(snapshot.lastStatusCode())
                                : "-";
                default -> "";
            };
        }

        @Override
        public boolean isCellEditable(int rowIndexValue, int columnIndex) {
            return false;
        }
    }
}
