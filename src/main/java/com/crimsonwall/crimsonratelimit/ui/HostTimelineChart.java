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
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.MouseEvent;
import java.awt.geom.Path2D;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JComponent;
import javax.swing.ToolTipManager;
import org.parosproxy.paros.Constant;

/**
 * Compact live timeline chart for one host: plots adaptive delay over time, fills the area under
 * the curve and marks state transitions. Hovering a marker shows its localized event details.
 */
@SuppressWarnings("serial")
public class HostTimelineChart extends JComponent {

    private static final int PAD_LEFT = 56;
    private static final int PAD_RIGHT = 12;
    private static final int PAD_TOP = 24;
    private static final int PAD_BOTTOM = 16;

    private record Marker(int x, EngineEvent event) {}

    private HostState.HostSnapshot snapshot;
    private List<EngineEvent> events = List.of();
    private final List<Marker> markers = new ArrayList<>();

    /** Creates an empty timeline chart. */
    public HostTimelineChart() {
        setPreferredSize(new Dimension(480, 170));
        setMinimumSize(new Dimension(240, 120));
        setOpaque(false);
        ToolTipManager.sharedInstance().registerComponent(this);
    }

    /**
     * Updates the chart data.
     *
     * @param snapshot the live host snapshot, or null when no host is selected
     * @param events chronological recent events for the host
     */
    public void setData(HostState.HostSnapshot snapshot, List<EngineEvent> events) {
        this.snapshot = snapshot;
        this.events = events == null ? List.of() : List.copyOf(events);
        repaint();
    }

    @Override
    public String getToolTipText(MouseEvent event) {
        Marker nearest = null;
        int bestDistance = 14;
        for (Marker marker : markers) {
            int distance = Math.abs(marker.x() - event.getX());
            if (distance <= bestDistance) {
                bestDistance = distance;
                nearest = marker;
            }
        }
        if (nearest == null) {
            return null;
        }
        EngineEvent e = nearest.event();
        StringBuilder sb = new StringBuilder();
        sb.append(UiTheme.formatTimestamp(e.timestamp()))
                .append("  ")
                .append(UiTheme.eventTypeLabel(e.type()))
                .append("  ")
                .append(e.detail());
        if (e.statusCode() > 0) {
            sb.append(" [HTTP ").append(e.statusCode()).append(']');
        }
        if (e.delayMs() > 0) {
            sb.append(" delay=").append(UiTheme.formatDuration(e.delayMs()));
        }
        if (e.cooldownRemainingMs() > 0) {
            sb.append(" cooldown=").append(UiTheme.formatCooldown(e.cooldownRemainingMs()));
        }
        return sb.toString();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(
                    RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            markers.clear();

            int width = getWidth();
            int height = getHeight();
            int plotWidth = width - PAD_LEFT - PAD_RIGHT;
            int plotHeight = height - PAD_TOP - PAD_BOTTOM;
            if (plotWidth <= 20 || plotHeight <= 20) {
                return;
            }

            g2.setColor(UiTheme.mutedForeground());
            g2.setFont(getFont().deriveFont(Font.PLAIN, 11f));
            g2.drawString(
                    Constant.messages.getString("crimsonratelimit.panel.timeline.title"),
                    PAD_LEFT,
                    14);

            if (snapshot == null || events.isEmpty()) {
                String empty =
                        Constant.messages.getString("crimsonratelimit.panel.timeline.empty");
                FontMetrics fm = g2.getFontMetrics();
                int textWidth = fm.stringWidth(empty);
                g2.drawString(
                        empty,
                        Math.max(PAD_LEFT, (width - textWidth) / 2),
                        PAD_TOP + plotHeight / 2);
                return;
            }

            long minTime = events.get(0).timestamp();
            long maxTime = events.get(events.size() - 1).timestamp();
            for (EngineEvent event : events) {
                minTime = Math.min(minTime, event.timestamp());
                maxTime = Math.max(maxTime, event.timestamp());
            }
            long now = System.currentTimeMillis();
            maxTime = Math.max(maxTime, Math.max(minTime + 1_000L, now));
            if (maxTime <= minTime) {
                maxTime = minTime + 1_000L;
            }

            long maxDelay = Math.max(100L, snapshot.currentDelayMs());
            for (EngineEvent event : events) {
                maxDelay = Math.max(maxDelay, event.delayMs());
            }

            g2.setStroke(new BasicStroke(1f));
            FontMetrics fm = g2.getFontMetrics();
            for (int i = 0; i <= 2; i++) {
                int y = PAD_TOP + (plotHeight * i) / 2;
                g2.setColor(UiTheme.blend(UiTheme.panelBackground(), UiTheme.borderColor(), 0.7));
                g2.drawLine(PAD_LEFT, y, PAD_LEFT + plotWidth, y);
                long value = Math.round(maxDelay * (2 - i) / 2.0);
                String label = UiTheme.formatDuration(value);
                g2.setColor(UiTheme.mutedForeground());
                g2.drawString(label, Math.max(2, PAD_LEFT - fm.stringWidth(label) - 4), y + 4);
            }
            g2.setColor(UiTheme.borderColor());
            g2.drawRect(PAD_LEFT, PAD_TOP, plotWidth, plotHeight);

            Path2D line = new Path2D.Double();
            Path2D area = new Path2D.Double();
            boolean first = true;
            for (EngineEvent event : events) {
                int x = xFor(event.timestamp(), minTime, maxTime, plotWidth);
                int y = yFor(event.delayMs(), maxDelay, plotHeight);
                if (first) {
                    line.moveTo(x, y);
                    area.moveTo(x, PAD_TOP + plotHeight);
                    area.lineTo(x, y);
                    first = false;
                } else {
                    line.lineTo(x, y);
                    area.lineTo(x, y);
                }
                markers.add(new Marker(x, event));
            }
            int currentX = xFor(now, minTime, maxTime, plotWidth);
            int currentY = yFor(snapshot.currentDelayMs(), maxDelay, plotHeight);
            line.lineTo(currentX, currentY);
            area.lineTo(currentX, currentY);
            area.lineTo(currentX, PAD_TOP + plotHeight);
            area.closePath();

            Color accent = UiTheme.throttledColor();
            g2.setColor(new Color(accent.getRed(), accent.getGreen(), accent.getBlue(), 34));
            g2.fill(area);
            g2.setColor(accent);
            g2.setStroke(new BasicStroke(2f));
            g2.draw(line);

            for (Marker marker : markers) {
                EngineEvent event = marker.event();
                int y = yFor(event.delayMs(), maxDelay, plotHeight);
                g2.setColor(UiTheme.eventColor(event.type()));
                g2.fillOval(marker.x() - 3, y - 3, 7, 7);
            }

            g2.setColor(UiTheme.mutedForeground());
            g2.setFont(getFont().deriveFont(Font.PLAIN, 10f));
            g2.drawString(UiTheme.formatClock(minTime), PAD_LEFT, height - 3);
            String endLabel = UiTheme.formatClock(maxTime);
            g2.drawString(
                    endLabel,
                    Math.max(
                            PAD_LEFT,
                            PAD_LEFT + plotWidth - g2.getFontMetrics().stringWidth(endLabel)),
                    height - 3);
        } finally {
            g2.dispose();
        }
    }

    private int xFor(long timestamp, long minTime, long maxTime, int plotWidth) {
        double ratio = (timestamp - minTime) / (double) Math.max(1L, maxTime - minTime);
        ratio = Math.max(0.0, Math.min(1.0, ratio));
        return PAD_LEFT + (int) Math.round(ratio * plotWidth);
    }

    private int yFor(long delayMs, long maxDelay, int plotHeight) {
        double ratio = Math.max(0.0, Math.min(1.0, delayMs / (double) Math.max(1L, maxDelay)));
        return PAD_TOP + plotHeight - (int) Math.round(ratio * plotHeight);
    }
}
