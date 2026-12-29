package com.av19.netanalyzer.service;

import android.app.Notification;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;
import androidx.core.app.NotificationCompat;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.ui.main.MainActivity;

/**
 * Builds clean, native scan-progress notifications:
 * - Android 16+ (API 36+): native segmented {@link Notification.ProgressStyle}.
 * - Android 7-15 (API 24-35): standard {@link NotificationCompat} progress notification.
 */
public final class ScanNotificationHelper {

    public static final int COLOR_VIOLET = 0xFF8E2DE2;
    public static final int COLOR_CYAN = 0xFF00BBFF;
    public static final int COLOR_TEAL = 0xFF03DAC5;

    private static final int COLOR_ACCENT_DISCOVERY = 0xFF6200EE;
    private static final int COLOR_ACCENT_PORT_SCAN = 0xFF00897B;
    private static final int SEGMENT_LENGTH = 100;

    private ScanNotificationHelper() {
    }

    public static final class ProgressSnapshot {
        @NonNull
        public final ScanState.Phase phase;
        public final int phasePercent;
        public final int completedUnits;
        public final int totalUnits;
        public final int deviceCount;
        public final int openPortsCount;
        public final boolean indeterminate;
        public final long scanStartTimeMs;

        public ProgressSnapshot(
                @NonNull ScanState.Phase phase,
                int phasePercent,
                int completedUnits,
                int totalUnits,
                int deviceCount,
                int openPortsCount,
                boolean indeterminate,
                long scanStartTimeMs
        ) {
            this.phase = phase;
            this.phasePercent = Math.max(0, Math.min(100, phasePercent));
            this.completedUnits = Math.max(0, completedUnits);
            this.totalUnits = Math.max(0, totalUnits);
            this.deviceCount = Math.max(0, deviceCount);
            this.openPortsCount = Math.max(0, openPortsCount);
            this.indeterminate = indeterminate;
            this.scanStartTimeMs = scanStartTimeMs;
        }

        @NonNull
        public static ProgressSnapshot starting(long scanStartTimeMs) {
            return new ProgressSnapshot(
                    ScanState.Phase.DISCOVERY,
                    0,
                    0,
                    0,
                    0,
                    0,
                    true,
                    scanStartTimeMs
            );
        }

        @NonNull
        public static ProgressSnapshot discovery(
                int percent,
                int deviceCount,
                boolean indeterminate,
                long scanStartTimeMs
        ) {
            return new ProgressSnapshot(
                    ScanState.Phase.DISCOVERY,
                    percent,
                    0,
                    0,
                    deviceCount,
                    0,
                    indeterminate,
                    scanStartTimeMs
            );
        }

        @NonNull
        public static ProgressSnapshot portScan(
                int completedHosts,
                int totalHosts,
                int openPortsCount,
                long scanStartTimeMs
        ) {
            int percent = totalHosts > 0 ? (int) ((completedHosts / (float) totalHosts) * 100) : 0;
            return new ProgressSnapshot(
                    ScanState.Phase.PORT_SCAN,
                    percent,
                    completedHosts,
                    totalHosts,
                    totalHosts,
                    openPortsCount,
                    false,
                    scanStartTimeMs
            );
        }
    }

    @NonNull
    public static Notification buildNotification(
            @NonNull Context context,
            @NonNull String channelId,
            @NonNull ProgressSnapshot snapshot
    ) {
        PendingIntent contentIntent = createOpenAppPendingIntent(context);
        PendingIntent stopIntent = createStopPendingIntent(context);

        if (Build.VERSION.SDK_INT >= 36) {
            return buildProgressStyleNotification(context, channelId, snapshot, contentIntent, stopIntent);
        }
        return buildStandardNotification(context, channelId, snapshot, contentIntent, stopIntent);
    }

    @RequiresApi(api = 36)
    @NonNull
    private static Notification buildProgressStyleNotification(
            @NonNull Context context,
            @NonNull String channelId,
            @NonNull ProgressSnapshot snapshot,
            @NonNull PendingIntent contentIntent,
            @NonNull PendingIntent stopIntent
    ) {
        boolean isPortScan = snapshot.phase == ScanState.Phase.PORT_SCAN;
        int accentColor = isPortScan ? COLOR_ACCENT_PORT_SCAN : COLOR_ACCENT_DISCOVERY;
        String title = formatTitle(context, snapshot);
        String contentText = formatContentText(context, snapshot);
        String subText = formatSubText(snapshot);
        long whenMs = snapshot.scanStartTimeMs > 0 ? snapshot.scanStartTimeMs : System.currentTimeMillis();

        Notification.ProgressStyle style = new Notification.ProgressStyle()
                .setStyledByProgress(true)
                .setProgressIndeterminate(snapshot.indeterminate)
                .setProgress(computeOverallProgress(snapshot.phase, snapshot.phasePercent))
                .addProgressSegment(new Notification.ProgressStyle.Segment(SEGMENT_LENGTH).setColor(COLOR_VIOLET))
                .addProgressSegment(new Notification.ProgressStyle.Segment(SEGMENT_LENGTH).setColor(COLOR_TEAL))
                .addProgressPoint(new Notification.ProgressStyle.Point(SEGMENT_LENGTH).setColor(COLOR_CYAN));

        Notification.Action stopAction = new Notification.Action.Builder(
                Icon.createWithResource(context, R.drawable.ic_stop),
                context.getString(R.string.notification_stop_action),
                stopIntent
        ).build();

        Notification.Builder builder = new Notification.Builder(context, channelId)
                .setSmallIcon(R.drawable.ic_stat_scan)
                .setContentTitle(title)
                .setContentText(contentText)
                .setColor(accentColor)
                .setStyle(style)
                .setContentIntent(contentIntent)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setUsesChronometer(true)
                .setWhen(whenMs)
                .setShowWhen(true)
                .setCategory(Notification.CATEGORY_PROGRESS)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                .addAction(stopAction);

        if (subText != null) {
            builder.setSubText(subText);
        }
        return builder.build();
    }

    @NonNull
    private static Notification buildStandardNotification(
            @NonNull Context context,
            @NonNull String channelId,
            @NonNull ProgressSnapshot snapshot,
            @NonNull PendingIntent contentIntent,
            @NonNull PendingIntent stopIntent
    ) {
        boolean isPortScan = snapshot.phase == ScanState.Phase.PORT_SCAN;
        int accentColor = isPortScan ? COLOR_ACCENT_PORT_SCAN : COLOR_ACCENT_DISCOVERY;
        String title = formatTitle(context, snapshot);
        String contentText = formatContentText(context, snapshot);
        String subText = formatSubText(snapshot);
        long whenMs = snapshot.scanStartTimeMs > 0 ? snapshot.scanStartTimeMs : System.currentTimeMillis();

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, channelId)
                .setSmallIcon(R.drawable.ic_stat_scan)
                .setContentTitle(title)
                .setContentText(contentText)
                .setColor(accentColor)
                .setProgress(
                        snapshot.indeterminate ? 0 : 100,
                        snapshot.indeterminate ? 0 : snapshot.phasePercent,
                        snapshot.indeterminate
                )
                .setContentIntent(contentIntent)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setCategory(NotificationCompat.CATEGORY_PROGRESS)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setOngoing(true)
                .setSilent(true)
                .setOnlyAlertOnce(true)
                .setUsesChronometer(true)
                .setWhen(whenMs)
                .setShowWhen(true)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                .addAction(R.drawable.ic_stop, context.getString(R.string.notification_stop_action), stopIntent);

        if (subText != null) {
            builder.setSubText(subText);
        }
        return builder.build();
    }

    public static int computeOverallProgress(@NonNull ScanState.Phase phase, int phasePercent) {
        int clamped = Math.max(0, Math.min(100, phasePercent));
        if (phase == ScanState.Phase.PORT_SCAN) {
            return SEGMENT_LENGTH + clamped;
        }
        return clamped;
    }

    @NonNull
    public static String formatTitle(@NonNull Context context, @NonNull ProgressSnapshot snapshot) {
        boolean isPortScan = snapshot.phase == ScanState.Phase.PORT_SCAN;
        return context.getString(
                isPortScan ? R.string.notification_phase_port_scan : R.string.notification_phase_discovery);
    }

    @NonNull
    public static String formatContentText(@NonNull Context context, @NonNull ProgressSnapshot snapshot) {
        if (snapshot.phase == ScanState.Phase.PORT_SCAN) {
            String openPortsLabel = context.getResources().getQuantityString(
                    R.plurals.notification_open_ports_count, snapshot.openPortsCount, snapshot.openPortsCount);
            if (snapshot.totalUnits > 0) {
                if (snapshot.openPortsCount > 0) {
                    return snapshot.completedUnits + "/" + snapshot.totalUnits + " · " + openPortsLabel;
                }
                return context.getString(
                        R.string.notification_hosts_progress, snapshot.completedUnits, snapshot.totalUnits);
            }
            if (snapshot.openPortsCount > 0) {
                return openPortsLabel;
            }
            return context.getResources().getQuantityString(
                    R.plurals.notification_devices_count, snapshot.deviceCount, snapshot.deviceCount);
        }

        if (snapshot.indeterminate && snapshot.deviceCount == 0) {
            return context.getString(R.string.scan_starting);
        }
        return context.getResources().getQuantityString(
                R.plurals.notification_devices_count, snapshot.deviceCount, snapshot.deviceCount);
    }

    @Nullable
    public static String formatSubText(@NonNull ProgressSnapshot snapshot) {
        if (snapshot.indeterminate) {
            return null;
        }
        return snapshot.phasePercent + "%";
    }

    @NonNull
    private static PendingIntent createOpenAppPendingIntent(@NonNull Context context) {
        Intent intent = new Intent(context, MainActivity.class);
        intent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(
                context,
                1,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
    }

    @NonNull
    private static PendingIntent createStopPendingIntent(@NonNull Context context) {
        Intent stopIntent = new Intent(context, ScanService.class);
        stopIntent.setAction("STOP_SCAN");
        return PendingIntent.getService(
                context,
                0,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
    }
}
