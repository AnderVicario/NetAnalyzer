package com.av19.netanalyzer.service;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.app.Notification;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.ScanState;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
public class ScanNotificationHelperTest {

    private Application context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @Test
    public void computeOverallProgress_mapsPhasesAndClamps() {
        assertEquals(0, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.DISCOVERY, -10));
        assertEquals(42, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.DISCOVERY, 42));
        assertEquals(100, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.DISCOVERY, 150));

        assertEquals(100, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.PORT_SCAN, -5));
        assertEquals(165, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.PORT_SCAN, 65));
        assertEquals(200, ScanNotificationHelper.computeOverallProgress(ScanState.Phase.PORT_SCAN, 120));
    }

    @Test
    public void formatText_coversStartingDiscoveryAndPortScanStates() {
        ScanNotificationHelper.ProgressSnapshot starting =
                ScanNotificationHelper.ProgressSnapshot.starting(1000L);
        assertEquals("Discovering devices", ScanNotificationHelper.formatTitle(context, starting));
        assertEquals("Starting scan...", ScanNotificationHelper.formatContentText(context, starting));
        assertNull(ScanNotificationHelper.formatSubText(starting));

        ScanNotificationHelper.ProgressSnapshot earlyDevice =
                ScanNotificationHelper.ProgressSnapshot.discovery(0, 2, true, 1000L);
        assertEquals("Discovering devices", ScanNotificationHelper.formatTitle(context, earlyDevice));
        assertEquals("2 devices", ScanNotificationHelper.formatContentText(context, earlyDevice));
        assertNull(ScanNotificationHelper.formatSubText(earlyDevice));

        ScanNotificationHelper.ProgressSnapshot discovery =
                ScanNotificationHelper.ProgressSnapshot.discovery(45, 5, false, 1000L);
        assertEquals("Discovering devices", ScanNotificationHelper.formatTitle(context, discovery));
        assertEquals("5 devices", ScanNotificationHelper.formatContentText(context, discovery));
        assertEquals("45%", ScanNotificationHelper.formatSubText(discovery));

        ScanNotificationHelper.ProgressSnapshot portScanNoPorts =
                ScanNotificationHelper.ProgressSnapshot.portScan(3, 8, 0, 1000L);
        assertEquals("Scanning ports", ScanNotificationHelper.formatTitle(context, portScanNoPorts));
        assertEquals("3/8 devices", ScanNotificationHelper.formatContentText(context, portScanNoPorts));
        assertEquals("37%", ScanNotificationHelper.formatSubText(portScanNoPorts));

        ScanNotificationHelper.ProgressSnapshot portScanWithPorts =
                ScanNotificationHelper.ProgressSnapshot.portScan(5, 8, 4, 1000L);
        assertEquals("Scanning ports", ScanNotificationHelper.formatTitle(context, portScanWithPorts));
        assertEquals("5/8 · 4 open ports", ScanNotificationHelper.formatContentText(context, portScanWithPorts));
        assertEquals("62%", ScanNotificationHelper.formatSubText(portScanWithPorts));

        ScanNotificationHelper.ProgressSnapshot portScanZeroTotalWithPorts =
                new ScanNotificationHelper.ProgressSnapshot(ScanState.Phase.PORT_SCAN, 0, 0, 0, 3, 2, false, 1000L);
        assertEquals("2 open ports", ScanNotificationHelper.formatContentText(context, portScanZeroTotalWithPorts));

        ScanNotificationHelper.ProgressSnapshot portScanZeroTotalNoPorts =
                new ScanNotificationHelper.ProgressSnapshot(ScanState.Phase.PORT_SCAN, 0, 0, 0, 3, 0, false, 1000L);
        assertEquals("3 devices", ScanNotificationHelper.formatContentText(context, portScanZeroTotalNoPorts));
    }

    @Test
    @Config(sdk = 24)
    public void buildNotification_api24_usesNativeProgressAndIcons() {
        ScanNotificationHelper.ProgressSnapshot snapshot =
                ScanNotificationHelper.ProgressSnapshot.discovery(45, 5, false, 1000L);

        Notification notification = ScanNotificationHelper.buildNotification(context, "scan_channel", snapshot);
        assertStandardNotification(notification, "Discovering devices", "5 devices", "45%", 45, 100, false);
        assertEquals(R.drawable.ic_stat_scan, notification.getSmallIcon().getResId());
    }

    @Test
    @Config(sdk = 34)
    public void buildNotification_api34_usesNativeProgressAndIcons() {
        ScanNotificationHelper.ProgressSnapshot snapshot =
                ScanNotificationHelper.ProgressSnapshot.portScan(5, 8, 3, 1000L);

        Notification notification = ScanNotificationHelper.buildNotification(context, "scan_channel", snapshot);
        assertStandardNotification(notification, "Scanning ports", "5/8 · 3 open ports", "62%", 62, 100, false);
        assertEquals(R.drawable.ic_stat_scan, notification.getSmallIcon().getResId());
    }

    @Test
    @Config(sdk = 36)
    public void buildNotification_api36_usesNativeProgressStyle() {
        ScanNotificationHelper.ProgressSnapshot snapshot =
                ScanNotificationHelper.ProgressSnapshot.portScan(5, 8, 3, 1000L);

        Notification notification = ScanNotificationHelper.buildNotification(context, "scan_channel", snapshot);
        assertNotNull(notification);
        assertTrue((notification.flags & Notification.FLAG_ONGOING_EVENT) != 0);
        assertNotNull(notification.contentIntent);
        assertNotNull(notification.actions);
        assertEquals(1, notification.actions.length);
        assertEquals(context.getString(R.string.notification_stop_action),
                notification.actions[0].title.toString());
        assertEquals(R.drawable.ic_stat_scan, notification.getSmallIcon().getResId());
        assertEquals("Scanning ports", notification.extras.getCharSequence(Notification.EXTRA_TITLE).toString());
        assertEquals("5/8 · 3 open ports", notification.extras.getCharSequence(Notification.EXTRA_TEXT).toString());
        assertEquals("62%", notification.extras.getCharSequence(Notification.EXTRA_SUB_TEXT).toString());
        assertNull(notification.contentView);
        assertNull(notification.bigContentView);
    }

    private void assertStandardNotification(
            Notification notification,
            String expectedTitle,
            String expectedText,
            String expectedSubText,
            int expectedProgress,
            int expectedMax,
            boolean expectedIndeterminate
    ) {
        assertNotNull(notification);
        assertTrue((notification.flags & Notification.FLAG_ONGOING_EVENT) != 0);
        assertNotNull(notification.contentIntent);
        assertNotNull(notification.actions);
        assertEquals(1, notification.actions.length);
        assertEquals(context.getString(R.string.notification_stop_action),
                notification.actions[0].title.toString());
        assertEquals(expectedTitle, notification.extras.getCharSequence(Notification.EXTRA_TITLE).toString());
        assertEquals(expectedText, notification.extras.getCharSequence(Notification.EXTRA_TEXT).toString());
        assertEquals(expectedSubText, notification.extras.getCharSequence(Notification.EXTRA_SUB_TEXT).toString());
        assertEquals(expectedProgress, notification.extras.getInt(Notification.EXTRA_PROGRESS));
        assertEquals(expectedMax, notification.extras.getInt(Notification.EXTRA_PROGRESS_MAX));
        assertEquals(expectedIndeterminate, notification.extras.getBoolean(Notification.EXTRA_PROGRESS_INDETERMINATE));
        assertNull(notification.contentView);
        assertNull(notification.bigContentView);
        assertFalse(notification.extras.containsKey("custom_view"));
    }
}
