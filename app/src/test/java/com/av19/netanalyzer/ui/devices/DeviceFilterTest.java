package com.av19.netanalyzer.ui.devices;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import com.av19.netanalyzer.data.DeviceInfo;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
public class DeviceFilterTest {

    private Context ctx;
    private DeviceInfo router;
    private DeviceInfo nas;
    private DeviceInfo tv;
    private DeviceInfo printer;
    private DeviceInfo bareDevice;
    private List<DeviceInfo> all;

    @Before
    public void setUp() {
        ctx = RuntimeEnvironment.getApplication();

        router = new DeviceInfo("192.168.0.1", "AA:BB:CC:00:00:01", "Broadcom Corporation", Arrays.asList(53, 80, 443));
        router.setHostname(new DeviceInfo.PriorityValue(2, "gateway.home"));
        router.setIsGateway(true);
        router.setIsDNS(true);

        nas = new DeviceInfo("192.168.0.10", "AA:BB:CC:00:00:10", "Synology", Arrays.asList(22, 445, 5000));
        nas.setHostname(new DeviceInfo.PriorityValue(2, "home-nas.local"));
        nas.addDetail("device_type", "NAS / Storage");
        nas.addDetail("mdns_services", "_smb._tcp,_ssh._tcp");

        tv = new DeviceInfo("192.168.0.20", "AA:BB:CC:00:00:20", "Google LLC", Collections.singletonList(8008));
        tv.setHostname(new DeviceInfo.PriorityValue(2, "living-tv"));
        tv.addDetail("device_type", "Smart TV");
        tv.addDetail("ssdp_services", "urn:dial-multiscreen-org:device:dial:1");

        printer = new DeviceInfo("192.168.0.30", "AA:BB:CC:00:00:30", "HP Inc.", Arrays.asList(80, 631));
        printer.setHostname(new DeviceInfo.PriorityValue(2, "office-printer"));
        printer.addDetail("device_type", "Printer (mDNS)");
        printer.addDetail("mdns_services", "_ipp._tcp");

        bareDevice = new DeviceInfo("192.168.0.40", null, null, Collections.emptyList());

        all = Arrays.asList(router, nas, tv, printer, bareDevice);
    }

    @Test
    public void freeTextSearch_matchesHostnameIpVendorAndMac() {
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "home-nas", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(tv), DeviceFilter.filter(ctx, all, "192.168.0.20", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(router), DeviceFilter.filter(ctx, all, "broadcom", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(printer), DeviceFilter.filter(ctx, all, "00:00:30", DeviceFilter.QuickFilter.ALL));
    }

    @Test
    public void portSearch_matchesNumberExplicitSyntaxAndServiceName() {
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "22", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(tv), DeviceFilter.filter(ctx, all, "8008", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "port:22", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, ":22", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "ssh", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(tv), DeviceFilter.filter(ctx, all, "chromecast", DeviceFilter.QuickFilter.ALL));
    }

    @Test
    public void serviceSearch_matchesMdnsAndSsdpServices() {
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "smb", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(printer), DeviceFilter.filter(ctx, all, "ipp", DeviceFilter.QuickFilter.ALL));
        assertEquals(Collections.singletonList(tv), DeviceFilter.filter(ctx, all, "dial", DeviceFilter.QuickFilter.ALL));
    }

    @Test
    public void multiTokenSearch_usesLogicalAnd() {
        assertEquals(Collections.singletonList(nas), DeviceFilter.filter(ctx, all, "nas 5000", DeviceFilter.QuickFilter.ALL));
        assertTrue(DeviceFilter.filter(ctx, all, "nas 8008", DeviceFilter.QuickFilter.ALL).isEmpty());
    }

    @Test
    public void quickFilters_filterExpectedDevices() {
        assertEquals(Arrays.asList(router, nas, tv, printer), DeviceFilter.filter(ctx, all, "", DeviceFilter.QuickFilter.OPEN_PORTS));
        assertEquals(Arrays.asList(nas, tv, printer), DeviceFilter.filter(ctx, all, "", DeviceFilter.QuickFilter.SERVICES));
        assertEquals(Collections.singletonList(router), DeviceFilter.filter(ctx, all, "", DeviceFilter.QuickFilter.NETWORK));
        assertEquals(Collections.singletonList(printer), DeviceFilter.filter(ctx, all, "", DeviceFilter.QuickFilter.PRINTERS));
        assertEquals(Collections.singletonList(tv), DeviceFilter.filter(ctx, all, "", DeviceFilter.QuickFilter.MEDIA));
    }

    @Test
    public void availableFilters_omitsEmptyCategories() {
        List<DeviceFilter.QuickFilter> available = DeviceFilter.availableFilters(ctx, all);

        assertTrue(available.contains(DeviceFilter.QuickFilter.ALL));
        assertTrue(available.contains(DeviceFilter.QuickFilter.OPEN_PORTS));
        assertTrue(available.contains(DeviceFilter.QuickFilter.SERVICES));
        assertTrue(available.contains(DeviceFilter.QuickFilter.NETWORK));
        assertTrue(available.contains(DeviceFilter.QuickFilter.MEDIA));
        assertTrue(available.contains(DeviceFilter.QuickFilter.PRINTERS));
        assertTrue(available.contains(DeviceFilter.QuickFilter.SERVERS_NAS));
        assertFalse(available.contains(DeviceFilter.QuickFilter.COMPUTERS));
        assertFalse(available.contains(DeviceFilter.QuickFilter.MOBILE));
    }
}
