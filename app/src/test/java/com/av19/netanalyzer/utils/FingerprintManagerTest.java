package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;

import org.junit.Before;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class FingerprintManagerTest {

    private FingerprintManager manager;

    @Before
    public void setUp() {
        manager = FingerprintManager.getInstance();
    }

    // ==================== guessOsFromTtl ====================
    @Test
    public void guessOsFromTtl_returnsDesconocido_forNullOrZeroOrNegative() {
        assertEquals("Desconocido", manager.guessOsFromTtl(null));
        assertEquals("Desconocido", manager.guessOsFromTtl(0));
        assertEquals("Desconocido", manager.guessOsFromTtl(-1));
    }

    @Test
    public void guessOsFromTtl_returnsLinux_forTtlUpTo64() {
        assertEquals("Linux / Android / macOS / iOS", manager.guessOsFromTtl(1));
        assertEquals("Linux / Android / macOS / iOS", manager.guessOsFromTtl(64));
    }

    @Test
    public void guessOsFromTtl_returnsWindows_forTtlBetween65And128() {
        assertEquals("Windows", manager.guessOsFromTtl(65));
        assertEquals("Windows", manager.guessOsFromTtl(128));
    }

    @Test
    public void guessOsFromTtl_returnsSolaris_forTtlBetween129And255() {
        assertEquals("Solaris / AIX / Cisco", manager.guessOsFromTtl(129));
        assertEquals("Solaris / AIX / Cisco", manager.guessOsFromTtl(255));
    }

    @Test
    public void guessOsFromTtl_returnsDesconocido_forTtlAbove255() {
        assertEquals("Desconocido", manager.guessOsFromTtl(256));
        assertEquals("Desconocido", manager.guessOsFromTtl(1000));
    }

    // ==================== enrichDevice ====================
    @Test
    public void enrichDevice_marksCurrentDevice() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.10");

        manager.enrichDevice(device, network);

        assertTrue(device.getIsCurrent());
        assertNull(device.getIsGateway());
        assertNull(device.getIsDNS());
    }

    @Test
    public void enrichDevice_marksGateway() {
        NetworkInfo network = createNetworkInfo("192.168.1.20", "192.168.1.1", List.of("8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.1");

        manager.enrichDevice(device, network);

        assertNull(device.getIsCurrent());
        assertTrue(device.getIsGateway());
        assertNull(device.getIsDNS());
    }

    @Test
    public void enrichDevice_marksFirstDnsAsDNS() {
        NetworkInfo network = createNetworkInfo("192.168.1.20", "192.168.1.1", Arrays.asList("192.168.1.5", "8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.5");

        manager.enrichDevice(device, network);

        assertNull(device.getIsCurrent());
        assertNull(device.getIsGateway());
        assertTrue(device.getIsDNS());
    }

    @Test
    public void enrichDevice_doesNotMarkDNS_ifDnsListEmpty() {
        NetworkInfo network = createNetworkInfo("192.168.1.20", "192.168.1.1", new ArrayList<>());
        DeviceInfo device = new DeviceInfo();
        device.setIp("8.8.8.8");

        manager.enrichDevice(device, network);

        assertNull(device.getIsDNS());
    }

    @Test
    public void enrichDevice_guessesOsFromTtl_whenOsIsNull() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.20");
        device.setTtl(64);

        manager.enrichDevice(device, network);

        assertNotNull(device.getOs());
        assertEquals("Linux / Android / macOS / iOS", device.getOs().getValue());
        assertEquals(-1, device.getOs().getPriority());
    }

    @Test
    public void enrichDevice_doesNotOverrideOs_withHigherPriority() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.20");
        device.setTtl(64);
        device.setOs(new DeviceInfo.PriorityValue(10, "Custom OS"));

        manager.enrichDevice(device, network);

        assertEquals("Custom OS", device.getOs().getValue());
        assertEquals(10, device.getOs().getPriority());
    }

    @Test
    public void enrichDevice_doesNotGuessOs_whenTtlNull() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("8.8.8.8"));
        DeviceInfo device = new DeviceInfo();
        device.setIp("192.168.1.20");
        device.setTtl(null);

        manager.enrichDevice(device, network);

        assertNull(device.getOs());
    }

    // ==================== getDeviceInfo ====================
    @Test
    public void getDeviceInfo_createsDeviceWithGivenFieldsAndEnriches() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("8.8.8.8"));
        String ip = "192.168.1.20";
        String mac = "AA:BB:CC:DD:EE:FF";
        String vendor = "TestVendor";
        List<Integer> ports = Arrays.asList(80, 443);
        Integer ttl = 64;

        DeviceInfo device = manager.getDeviceInfo(network, ip, mac, vendor, ports, ttl);

        assertEquals(ip, device.getIp());
        assertEquals(mac, device.getMac());
        assertEquals(vendor, device.getVendor());
        assertEquals(ports, device.getOpenPorts());
        assertEquals(ttl, device.getTtl());
        assertFalse(device.getIsCurrent()); // IP no coincide con network IP
        assertFalse(device.getIsGateway()); // IP no es gateway
        assertFalse(device.getIsDNS());     // IP no es DNS
        assertNotNull(device.getOs());
        assertEquals("Linux / Android / macOS / iOS", device.getOs().getValue());
    }

    // ==================== LAA randomized MAC & lockdownd ====================
    @Test
    public void isLocallyAdministeredMac_detectsLaaAndRejectsFactoryOrMulticast() {
        assertTrue(FingerprintManager.isLocallyAdministeredMac("DA:A1:19:4F:8C:12"));
        assertTrue(FingerprintManager.isLocallyAdministeredMac("02:42:AC:10:00:05"));
        assertTrue(FingerprintManager.isLocallyAdministeredMac("66-11-22-33-44-55"));
        assertTrue(FingerprintManager.isLocallyAdministeredMac("AE0011223344"));

        assertFalse(FingerprintManager.isLocallyAdministeredMac("00:06:78:A9:D2:02")); // Denon factory UAA
        assertFalse(FingerprintManager.isLocallyAdministeredMac("00:13:02:74:9F:26")); // ALi factory UAA
        assertFalse(FingerprintManager.isLocallyAdministeredMac("01:00:5E:00:00:FB")); // Multicast
        assertFalse(FingerprintManager.isLocallyAdministeredMac("03:00:00:00:00:01")); // Multicast + LAA
        assertFalse(FingerprintManager.isLocallyAdministeredMac("00:00:00:00:00:00"));
        assertFalse(FingerprintManager.isLocallyAdministeredMac("FF:FF:FF:FF:FF:FF"));
        assertFalse(FingerprintManager.isLocallyAdministeredMac(null));
        assertFalse(FingerprintManager.isLocallyAdministeredMac("invalid"));
    }

    @Test
    public void enrichDevice_laaMacOnSilentHost_tagsPrivateMacAndLikelyMobile() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("192.168.1.1"));
        DeviceInfo device = new DeviceInfo("192.168.1.50", "DA:A1:19:4F:8C:12", null, new ArrayList<>());
        device.setTtl(64);

        manager.enrichDevice(device, network);

        assertEquals("Private / Randomized (LAA)", device.getExtraDetails().get("mac_type"));
        assertEquals("Likely Mobile / Private MAC", device.getExtraDetails().get("device_type"));
    }

    @Test
    public void enrichDevice_lockdowndPort62078_identifiesAppleIos() {
        NetworkInfo network = createNetworkInfo("192.168.1.10", "192.168.1.1", List.of("192.168.1.1"));
        DeviceInfo device = new DeviceInfo("192.168.1.55", null, null, List.of(62078));

        manager.enrichDevice(device, network);

        assertEquals("Apple", device.getVendor());
        assertEquals(0, device.getVendorPriority());
        assertEquals("iOS / iPadOS", device.getOs().getValue());
        assertEquals(0, device.getOs().getPriority());
        assertEquals("iPhone / iPad (lockdownd)", device.getExtraDetails().get("device_type"));
    }

    @Test
    public void enrichDevice_marksBothGatewayAndDns_whenGatewayIsInDnsList() {
        NetworkInfo network = createNetworkInfo("192.168.0.32", "192.168.0.1", Arrays.asList("192.168.0.26", "192.168.0.1"));
        DeviceInfo router = new DeviceInfo("192.168.0.1", null, null, new ArrayList<>());

        manager.enrichDevice(router, network);

        assertTrue(router.getIsGateway());
        assertTrue(router.getIsDNS());
    }

    @Test
    public void enrichDevice_reEnrichAfterPortScan_clearsLikelyMobileAndDetectsLockdownd() {
        NetworkInfo network = createNetworkInfo("192.168.0.32", "192.168.0.1", List.of("192.168.0.1"));
        DeviceInfo device = new DeviceInfo("192.168.0.50", "DA:A1:19:4F:8C:12", null, new ArrayList<>());
        device.setTtl(64);
        manager.enrichDevice(device, network);
        assertEquals("Likely Mobile / Private MAC", device.getExtraDetails().get("device_type"));

        // Port scan later finds 62078
        device.setOpenPorts(List.of(62078));
        manager.enrichDevice(device, network);
        assertEquals("iPhone / iPad (lockdownd)", device.getExtraDetails().get("device_type"));
        assertEquals("Apple", device.getVendor());

        // Non-Apple host with open port clears Likely Mobile tag
        DeviceInfo server = new DeviceInfo("192.168.0.51", "02:42:AC:10:00:05", null, new ArrayList<>());
        server.setTtl(64);
        manager.enrichDevice(server, network);
        assertEquals("Likely Mobile / Private MAC", server.getExtraDetails().get("device_type"));
        server.setOpenPorts(Arrays.asList(22, 80));
        manager.enrichDevice(server, network);
        assertNull(server.getExtraDetails().get("device_type"));
    }

    @Test
    public void enrichDevice_clearsGenericTtlOs_forDedicatedApplianceTypes() {
        NetworkInfo network = createNetworkInfo("192.168.0.32", "192.168.0.1", List.of("192.168.0.1"));
        DeviceInfo printer = new DeviceInfo("192.168.0.223", null, null, new ArrayList<>());
        printer.setTtl(64);
        manager.enrichDevice(printer, network);
        assertNotNull(printer.getOs());
        assertEquals(-1, printer.getOs().getPriority());

        printer.addDetail("device_type", "Printer (mDNS)");
        manager.enrichDevice(printer, network);
        assertNull(printer.getOs());
    }

    // ==================== Helper ====================
    private NetworkInfo createNetworkInfo(String myIp, String gateway, List<String> dns) {
        // Constructor: ip, netmask, prefix, networkAddress, gateway, dns, connectionType,
        // hasInternet, validated, metered, downstream, upstream, ssid, bssid, rssi, linkSpeed, frequency
        // Valores por defecto para campos no relevantes en estos tests.
        return new NetworkInfo(
                myIp,               // ip
                "255.255.255.0",    // netmask
                24,                 // prefix
                "192.168.1.0",      // networkAddress (simplificado)
                gateway,            // gateway
                new ArrayList<>(dns), // dns
                "WiFi",             // connectionType
                true,               // hasInternet
                true,               // validated
                false,              // metered
                100000,             // downstreamBandwidth
                10000,              // upstreamBandwidth
                "TestSSID",         // ssid
                "00:11:22:33:44:55",// bssid
                -50,                // rssi
                300,                // linkSpeed
                2400                // frequency
        );
    }
}