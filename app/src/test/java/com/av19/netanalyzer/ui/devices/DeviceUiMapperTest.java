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
public class DeviceUiMapperTest {

    private Context ctx;

    @Before
    public void setUp() {
        ctx = RuntimeEnvironment.getApplication();
    }

    @Test
    public void map_normalDeviceWithOnlyTtlOs_hidesHeaderBadgeAndAvoidsGenericOsTitle() {
        DeviceInfo device = new DeviceInfo("192.168.0.12", null, null, Collections.emptyList());
        device.setTtl(64);
        device.setOs(new DeviceInfo.PriorityValue(-1, "Linux / Android / macOS / iOS"));

        DeviceUiModel model = DeviceUiMapper.map(ctx, device);

        assertEquals(DeviceUiModel.HeaderBadge.NONE, model.headerBadge);
        assertTrue(model.expandedRoles.isEmpty());
        assertFalse(model.title.contains("Linux / Android"));
        // TTL must appear in SYSTEM section even when OS is estimated
        boolean hasTtl = model.sections.stream()
                .flatMap(s -> s.rows.stream())
                .anyMatch(r -> "ttl".equals(r.key) && "64".equals(r.value));
        assertTrue(hasTtl);
    }

    @Test
    public void map_ttlWithoutOsOrModel_stillDisplaysTtlInSystemSection() {
        DeviceInfo device = new DeviceInfo("192.168.0.223", null, null, Collections.emptyList());
        device.setTtl(64);
        device.addDetail("device_type", "Printer (mDNS)");

        DeviceUiModel model = DeviceUiMapper.map(ctx, device);

        assertEquals(DeviceUiModel.DeviceIcon.PRINTER, model.icon);
        boolean hasTtl = model.sections.stream()
                .flatMap(s -> s.rows.stream())
                .anyMatch(r -> "ttl".equals(r.key) && "64".equals(r.value));
        assertTrue(hasTtl);
    }

    @Test
    public void map_gatewayAndDnsSimultaneously_exposesBothExpandedRoles() {
        DeviceInfo router = new DeviceInfo("192.168.0.1", null, "Broadcom Corporation", Arrays.asList(53, 80, 443, 1990));
        router.setHostname(new DeviceInfo.PriorityValue(1, "www.adsl.vf"));
        router.setIsGateway(true);
        router.setIsDNS(true);
        router.addDetail("RDNS_FQDN", "www.adsl.vf");
        router.addDetail("RDNS_SERVER", "192.168.0.1");
        router.addDetail("LOCATION", "http://192.168.0.1:1990/WFADevice.xml");
        router.addDetail("USN", "uuid:123::upnp:rootdevice");

        DeviceUiModel model = DeviceUiMapper.map(ctx, router);

        assertEquals(DeviceUiModel.HeaderBadge.GATEWAY, model.headerBadge);
        assertEquals(Arrays.asList(DeviceUiModel.RoleType.GATEWAY, DeviceUiModel.RoleType.DNS), model.expandedRoles);
        // RDNS_FQDN equals hostname so should not duplicate in identity section
        boolean hasRdnsRow = model.sections.stream()
                .flatMap(s -> s.rows.stream())
                .anyMatch(r -> "RDNS_FQDN".equals(r.key));
        assertFalse(hasRdnsRow);
        // Technical keys belong in collapsed technicalRows
        assertEquals("LOCATION", model.technicalRows.get(0).key);
        assertEquals("USN", model.technicalRows.get(1).key);
        assertEquals("RDNS_SERVER", model.technicalRows.get(2).key);
    }

    @Test
    public void map_legacyExtraMacIsHidden_andPort7000OnDenonShowsAirplay_and49152NotUnknown() {
        DeviceInfo denon = new DeviceInfo("192.168.0.15", "00:06:78:A9:D2:02", "Denon", Arrays.asList(7000, 49152));
        denon.addDetail("mac", "00:06:78:A9:D2:02");
        denon.addDetail("mdns_services", "RAOP, AirPlay, HTTP");
        denon.addDetail("ssdp_services", "AVTransport v1 (:60006), HTTP");

        DeviceUiModel model = DeviceUiMapper.map(ctx, denon);

        // ExtraDetails "mac" must not appear in technicalRows or duplicate in sections
        assertTrue(model.technicalRows.stream().noneMatch(r -> "mac".equals(r.key)));
        // Services deduplicated across mDNS + SSDP
        assertEquals(Arrays.asList("RAOP", "AirPlay", "HTTP", "AVTransport v1 (:60006)"), model.services);
        // Port 7000 -> AIRPLAY, 49152 has no "(UNKNOWN)"
        assertEquals("7000 · AIRPLAY", model.ports.get(0).formatDisplay());
        assertFalse(model.ports.get(1).formatDisplay().toUpperCase().contains("UNKNOWN"));
    }

    @Test
    public void map_nullBooleanFlags_doesNotThrow() {
        DeviceInfo empty = new DeviceInfo();
        empty.setIp("192.168.0.99");

        DeviceUiModel model = DeviceUiMapper.map(ctx, empty);
        assertEquals(DeviceUiModel.HeaderBadge.NONE, model.headerBadge);
        assertEquals("192.168.0.99", model.subtitle);
        assertEquals(DeviceUiModel.DeviceIcon.GENERIC, model.icon);
    }

    @Test
    public void map_realIpadHostname_selectsTabletIcon_andAggregatesMoreToken() {
        DeviceInfo ipad = new DeviceInfo("192.168.0.23", "3B:A7:BC:FE:41:BC", "Apple", Arrays.asList(49152, 54990));
        ipad.setHostname(new DeviceInfo.PriorityValue(0, "iPad"));
        ipad.addDetail("device_type", "Apple Device (mDNS)");
        ipad.addDetail("mdns_services", "Apple Companion, +2 more");
        ipad.addDetail("ssdp_services", "AVTransport v1 (:60006), +3 more");

        DeviceUiModel model = DeviceUiMapper.map(ctx, ipad);

        assertEquals(DeviceUiModel.DeviceIcon.TABLET, model.icon);
        assertEquals(Arrays.asList("Apple Companion", "AVTransport v1 (:60006)", "+5 more"), model.services);
    }
}
