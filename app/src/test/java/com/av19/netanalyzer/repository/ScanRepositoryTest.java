package com.av19.netanalyzer.repository;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

import android.os.Looper;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
public class ScanRepositoryTest {

    private ScanRepository repository;

    @Before
    public void setUp() {
        repository = ScanRepository.getInstance();
        repository.clearSelectedHistoryScan();
        repository.setLiveScanStartTime(0L);
        repository.reset();
        Shadows.shadowOf(Looper.getMainLooper()).idle();
    }

    @Test
    public void selectHistoryScan_doesNotAffectLiveScanningStateOrNetworkInfo() {
        NetworkInfo liveNet = createDummyNetwork("OfficeWiFi");
        List<DeviceInfo> liveDevices = Collections.singletonList(new DeviceInfo("10.0.0.2", null, null, null));
        repository.setScanning(45, ScanState.Phase.DISCOVERY, "ICMP", "10.0.0.2", liveDevices, liveNet);
        Shadows.shadowOf(Looper.getMainLooper()).idle();

        List<DeviceInfo> histDevices = Collections.singletonList(new DeviceInfo("192.168.1.50", null, null, null));
        ScanRecord record = new ScanRecord(123456L, 18L, 1, histDevices, "HomeWiFi", "192.168.1.0/24", "WiFi", "100");
        repository.selectHistoryScan(record);

        // Selected history record is updated
        ScanRecord selected = repository.getSelectedHistoryScanValue();
        assertNotNull(selected);
        assertEquals(123456L, selected.getTimestamp());

        // Live scanning state & network info remain untouched
        ScanState state = repository.getScanState().getValue();
        assertNotNull(state);
        assertEquals(ScanState.Status.SCANNING, state.getStatus());
        assertEquals(45, state.getProgress());
        assertSame(liveNet, state.getNetworkInfo());
        assertEquals(1, state.getDevices().size());
        assertEquals("10.0.0.2", state.getDevices().get(0).getIp());
    }

    @Test
    public void setScanning_doesNotOverwriteSelectedHistoryScan() {
        ScanRecord record = new ScanRecord(555L, 10L, 0, new ArrayList<>());
        repository.selectHistoryScan(record);

        NetworkInfo liveNet = createDummyNetwork("LabWiFi");
        repository.setScanning(80, ScanState.Phase.PORT_SCAN, "NIO", "10.0.0.5", new ArrayList<>(), liveNet);
        Shadows.shadowOf(Looper.getMainLooper()).idle();

        ScanRecord selected = repository.getSelectedHistoryScanValue();
        assertNotNull(selected);
        assertEquals(555L, selected.getTimestamp());
    }

    @Test
    public void clearSelectedHistoryScan_resetsSelectionToNull() {
        ScanRecord record = new ScanRecord(999L, 5L, 0, new ArrayList<>());
        repository.selectHistoryScan(record);
        assertNotNull(repository.getSelectedHistoryScanValue());

        repository.clearSelectedHistoryScan();
        assertNull(repository.getSelectedHistoryScanValue());
    }

    @Test
    public void loadDevicesFromHistory_withNullNetworkInfo_preservesExistingNetworkInfo() {
        NetworkInfo liveNet = createDummyNetwork("HomeWiFi");
        repository.setCompleted(new ArrayList<>(), liveNet);
        Shadows.shadowOf(Looper.getMainLooper()).idle();

        List<DeviceInfo> imported = Collections.singletonList(new DeviceInfo("192.168.1.99", null, null, null));
        repository.loadDevicesFromHistory(imported, null);
        Shadows.shadowOf(Looper.getMainLooper()).idle();

        ScanState state = repository.getScanState().getValue();
        assertNotNull(state);
        assertEquals(ScanState.Status.COMPLETED, state.getStatus());
        assertSame(liveNet, state.getNetworkInfo());
        assertEquals(1, state.getDevices().size());
        assertEquals("192.168.1.99", state.getDevices().get(0).getIp());
    }

    private NetworkInfo createDummyNetwork(String ssid) {
        return new NetworkInfo(
                "192.168.1.10",
                "255.255.255.0",
                24,
                "192.168.1.0",
                "192.168.1.1",
                new ArrayList<>(),
                "WiFi",
                true,
                true,
                false,
                100000,
                50000,
                ssid,
                "AA:BB:CC:DD:EE:FF",
                -55,
                300,
                5180
        );
    }
}
