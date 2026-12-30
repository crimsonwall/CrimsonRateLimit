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
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.UIManager;
import javax.swing.table.TableCellRenderer;
import org.parosproxy.paros.Constant;

/** Theme-aware UI helpers, status badges and human-readable formatting utilities. */
public final class UiTheme {

    private static final DateTimeFormatter FULL_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter CLOCK_TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private UiTheme() {
        // Static utility class.
    }

    public static Color panelBackground() {
        Color c = UIManager.getColor("Panel.background");
        return c != null ? c : Color.WHITE;
    }

    public static Color labelForeground() {
        Color c = UIManager.getColor("Label.foreground");
        return c != null ? c : Color.BLACK;
    }

    public static Color mutedForeground() {
        return blend(labelForeground(), panelBackground(), 0.45);
    }

    public static Color borderColor() {
        Color c = UIManager.getColor("Component.borderColor");
        if (c != null) {
            return c;
        }
        c = UIManager.getColor("Separator.foreground");
        return c != null ? c : Color.LIGHT_GRAY;
    }

    public static boolean isDarkTheme() {
        return luminance(panelBackground()) < 0.5;
    }

    public static Color blend(Color a, Color b, double ratio) {
        double r = 1.0 - ratio;
        int red = (int) Math.round(a.getRed() * r + b.getRed() * ratio);
        int green = (int) Math.round(a.getGreen() * r + b.getGreen() * ratio);
        int blue = (int) Math.round(a.getBlue() * r + b.getBlue() * ratio);
        return new Color(clamp255(red), clamp255(green), clamp255(blue));
    }

    private static int clamp255(int value) {
        return Math.max(0, Math.min(255, value));
    }

    private static double luminance(Color color) {
        return (0.2126 * color.getRed() + 0.7152 * color.getGreen() + 0.0722 * color.getBlue())
                / 255.0;
    }

    public static Color freeColor() {
        return isDarkTheme() ? new Color(0x2E, 0x7D, 0x32) : new Color(0x2E, 0x7D, 0x32);
    }

    public static Color throttledColor() {
        return new Color(0xB2, 0x6A, 0x00);
    }

    public static Color coolingColor() {
        return new Color(0xC6, 0x28, 0x28);
    }

    public static Color pausedColor() {
        return new Color(0x75, 0x75, 0x75);
    }

    public static Color rowTint(HostState.HostSnapshot snapshot) {
        if (snapshot == null) {
            return null;
        }
        Color base = panelBackground();
        if (snapshot.paused()) {
            return blend(base, pausedColor(), 0.10);
        }
        return switch (snapshot.status()) {
            case COOLING -> blend(base, coolingColor(), 0.14);
            case THROTTLED -> blend(base, throttledColor(), 0.10);
            case FREE -> null;
        };
    }

    public static Color statusColor(HostState.HostSnapshot snapshot) {
        if (snapshot.paused()) {
            return pausedColor();
        }
        return switch (snapshot.status()) {
            case COOLING -> coolingColor();
            case THROTTLED -> throttledColor();
            case FREE -> freeColor();
        };
    }

    public static String statusLabel(HostState.HostSnapshot snapshot) {
        if (snapshot.paused()) {
            return Constant.messages.getString("crimsonratelimit.panel.state.PAUSED");
        }
        return Constant.messages.getString(
                "crimsonratelimit.panel.state." + snapshot.status().name());
    }

    /** Formats a duration in milliseconds using human-readable units. */
    public static String formatDuration(long millis) {
        if (millis <= 0) {
            return "-";
        }
        if (millis < 1_000) {
            return millis + " ms";
        }
        if (millis < 60_000) {
            double seconds = millis / 1000.0;
            if (Math.abs(seconds - Math.rint(seconds)) < 0.05) {
                return String.format(Locale.ROOT, "%.0f s", seconds);
            }
            return String.format(Locale.ROOT, "%.1f s", seconds);
        }
        long totalSeconds = (long) Math.ceil(millis / 1000.0);
        long minutes = totalSeconds / 60;
        long seconds = totalSeconds % 60;
        if (minutes < 60) {
            return String.format(Locale.ROOT, "%dm %02ds", minutes, seconds);
        }
        long hours = minutes / 60;
        minutes %= 60;
        return String.format(Locale.ROOT, "%dh %02dm", hours, minutes);
    }

    /** Formats remaining cooldown with a ceiling so sub-second values never show "0 s". */
    public static String formatCooldown(long millis) {
        if (millis <= 0) {
            return "-";
        }
        if (millis < 1_000) {
            return "<1 s";
        }
        return formatDuration(((millis + 999) / 1000) * 1000);
    }

    /** Formats an epoch timestamp as a full local date/time. */
    public static String formatTimestamp(long epochMillis) {
        if (epochMillis <= 0) {
            return "-";
        }
        return FULL_TIME.format(Instant.ofEpochMilli(epochMillis));
    }

    /** Formats an epoch timestamp as a local time-of-day string. */
    public static String formatClock(long epochMillis) {
        if (epochMillis <= 0) {
            return "-";
        }
        return CLOCK_TIME.format(Instant.ofEpochMilli(epochMillis));
    }

    /** Returns a localized label for an engine event type. */
    public static String eventTypeLabel(EngineEvent.Type type) {
        if (type == null) {
            return "-";
        }
        return Constant.messages.getString("crimsonratelimit.event.type." + type.name());
    }

    /** Returns a color suitable for an event type marker. */
    public static Color eventColor(EngineEvent.Type type) {
        if (type == null) {
            return mutedForeground();
        }
        return switch (type) {
            case ARMED, COOLDOWN, SIGNAL, OVERRIDE, QUOTA -> coolingColor();
            case DECAY, DISARM -> freeColor();
            case RESET, CLEAR, EXCLUDED, EVICTED -> mutedForeground();
            case PAUSED, RESUMED, POLICY -> new Color(0x1E, 0x88, 0xE5);
        };
    }

    /** Formats an epoch timestamp as a relative age. */
    public static String formatRelative(long epochMillis, long nowMillis) {
        if (epochMillis <= 0) {
            return "-";
        }
        long delta = Math.max(0L, nowMillis - epochMillis);
        long seconds = TimeUnit.MILLISECONDS.toSeconds(delta);
        if (seconds < 5) {
            return Constant.messages.getString("crimsonratelimit.panel.time.now");
        }
        if (seconds < 60) {
            return Constant.messages.getString("crimsonratelimit.panel.time.secondsAgo", seconds);
        }
        long minutes = seconds / 60;
        if (minutes < 60) {
            return Constant.messages.getString("crimsonratelimit.panel.time.minutesAgo", minutes);
        }
        long hours = minutes / 60;
        if (hours < 24) {
            return Constant.messages.getString("crimsonratelimit.panel.time.hoursAgo", hours);
        }
        long days = hours / 24;
        return Constant.messages.getString("crimsonratelimit.panel.time.daysAgo", days);
    }

    /** Rounded status badge label. */
    public static class PillLabel extends JLabel {
        private static final long serialVersionUID = 1L;
        private Color badgeBackground = Color.GRAY;

        public PillLabel() {
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(2, 8, 2, 8));
            setFont(getFont().deriveFont(Font.BOLD, 11f));
            setHorizontalAlignment(CENTER);
        }

        public void setBadge(Color background, Color foreground, String text) {
            this.badgeBackground = background;
            setForeground(foreground);
            setText(text);
        }

        public void configure(HostState.HostSnapshot snapshot) {
            Color bg = statusColor(snapshot);
            Color fg = bg.equals(new Color(0xB2, 0x6A, 0x00)) ? Color.BLACK : Color.WHITE;
            setBadge(bg, fg, statusLabel(snapshot));
            setToolTipText(
                    Constant.messages.getString(
                            "crimsonratelimit.panel.state.tooltip", statusLabel(snapshot)));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(badgeBackground);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    /** Table renderer for the state column. */
    public static final class StatusBadgeRenderer extends PillLabel implements TableCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public java.awt.Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {
            if (value instanceof HostState.HostSnapshot snapshot) {
                configure(snapshot);
            } else {
                setBadge(pausedColor(), Color.WHITE, String.valueOf(value));
            }
            return this;
        }
    }
}
