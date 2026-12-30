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

    @Test
    public void explicitPortExpressions_supportListsRangesNegationsAndMatchedPorts() {
        // Range + OR list
        List<DeviceInfo> webOrHigh = DeviceFilter.filter(ctx, all, "port:631,8000-8010", DeviceFilter.QuickFilter.ALL);
        assertEquals(Arrays.asList(tv, printer), webOrHigh);

        // Negation: port 80 open WITHOUT 443
        List<DeviceInfo> httpWithoutHttps = DeviceFilter.filter(ctx, all, "port:80 -port:443", DeviceFilter.QuickFilter.ALL);
        assertEquals(Collections.singletonList(printer), httpWithoutHttps);

        // AND mode via '+'
        List<DeviceInfo> sshAndSmb = DeviceFilter.filter(ctx, all, "port:22+445", DeviceFilter.QuickFilter.ALL);
        assertEquals(Collections.singletonList(nas), sshAndSmb);

        // FilterResult exposes matched ports per device
        DeviceFilterState state = new DeviceFilterState();
        state.setQuery("port:22,80");
        DeviceFilter.FilterResult result = DeviceFilter.filter(ctx, all, state);
        assertTrue(result.portFilterActive);
        assertEquals(Collections.singleton(22), result.matchedPortsByDevice.get(nas));
        assertEquals(Collections.singleton(80), result.matchedPortsByDevice.get(router));
        assertEquals(Collections.singleton(80), result.matchedPortsByDevice.get(printer));
    }

    @Test
    public void auditOperators_filterByCidrProtocolIdentityAndSorting() {
        DeviceInfo snmpSwitch = new DeviceInfo("10.0.0.5", "02:11:22:33:44:55", null, Arrays.asList(23, 161));
        snmpSwitch.addDetail("SNMP_VERSION", "v2c");
        snmpSwitch.addDetail("SNMP_COMMUNITY", "public");
        snmpSwitch.addDetail("mac_type", "Private / Randomized (LAA)");

        List<DeviceInfo> extended = Arrays.asList(router, nas, tv, printer, bareDevice, snmpSwitch);

        // CIDR matching
        assertEquals(Collections.singletonList(snmpSwitch),
                DeviceFilter.filter(ctx, extended, "ip:10.0.0.0/24", DeviceFilter.QuickFilter.ALL));

        // SNMP community & protocol
        assertEquals(Collections.singletonList(snmpSwitch),
                DeviceFilter.filter(ctx, extended, "proto:snmp snmp:public", DeviceFilter.QuickFilter.ALL));

        // Private LAA MAC operator (00:.. is UAA, 02:.. is LAA)
        DeviceInfo uaaDevice = new DeviceInfo("10.0.0.4", "00:11:22:33:44:55", "Dell", Collections.singletonList(443));
        assertEquals(Collections.singletonList(snmpSwitch),
                DeviceFilter.filter(ctx, Arrays.asList(uaaDevice, bareDevice, snmpSwitch), "mac:laa", DeviceFilter.QuickFilter.ALL));

        // Auditor quick filters (sorted by IP ascending)
        assertEquals(Arrays.asList(snmpSwitch, nas),
                DeviceFilter.filter(ctx, extended, "", DeviceFilter.QuickFilter.REMOTE_ACCESS));
        assertEquals(Arrays.asList(snmpSwitch, bareDevice),
                DeviceFilter.filter(ctx, extended, "", DeviceFilter.QuickFilter.UNIDENTIFIED));

        // Sort by most open ports descending
        DeviceFilterState sortState = new DeviceFilterState();
        sortState.setSortOrder(DeviceFilterState.SortOrder.OPEN_PORTS_DESC);
        List<DeviceInfo> sorted = DeviceFilter.filter(ctx, all, sortState).devices;
        // router and nas both have 3 ports (sorted by IP tie-breaker), then printer (2), tv (1), bareDevice (0)
        assertEquals(Arrays.asList(router, nas, printer, tv, bareDevice), sorted);
    }

    @Test
    public void portFrequencies_countsAcrossDevicesSortedByFrequency() {
        List<DeviceFilter.PortFrequency> freqs = DeviceFilter.computePortFrequencies(ctx, all);
        // Port 80 appears on router and printer (2 devices)
        assertEquals(80, freqs.get(0).port);
        assertEquals(2, freqs.get(0).count);
    }
}
