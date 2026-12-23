package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class MDNSDiscoveryTest {

    @Test
    public void getName_returnsMdns() {
        MDNSDiscovery discovery = new MDNSDiscovery();
        assertEquals("MDNS", discovery.getName());
    }

    @Test
    public void buildQuery_encodesValidPtrQueryPacket() {
        byte[] query = MDNSDiscovery.MDNSUtils.buildQuery(
                "_services._dns-sd._udp.local",
                MDNSDiscovery.MDNSUtils.TYPE_PTR
        );
        assertNotNull(query);
        // Header (12 bytes): ID=0, Flags=0, QDCOUNT=1
        assertEquals(0, query[0] & 0xFF);
        assertEquals(0, query[1] & 0xFF);
        assertEquals(0, query[2] & 0xFF);
        assertEquals(0, query[3] & 0xFF);
        assertEquals(0, query[4] & 0xFF);
        assertEquals(1, query[5] & 0xFF);
        // First label "_services" (length 9)
        assertEquals(9, query[12] & 0xFF);
        assertEquals("_services", new String(query, 13, 9, StandardCharsets.UTF_8));
        // QTYPE=PTR (12), QCLASS=IN (1) at the end
        int len = query.length;
        assertEquals(0, query[len - 4] & 0xFF);
        assertEquals(12, query[len - 3] & 0xFF);
        assertEquals(0, query[len - 2] & 0xFF);
        assertEquals(1, query[len - 1] & 0xFF);
    }

    @Test
    public void parseServiceTypeResponse_extractsUniqueServiceTypesWithCompression() throws Exception {
        byte[] packet = buildPtrResponsePacket();
        Set<String> seen = new HashSet<>();
        List<String> found = new ArrayList<>();

        MDNSDiscovery.MDNSUtils.parseServiceTypeResponse(packet, packet.length, seen, found::add);

        assertEquals(Arrays.asList("_http._tcp", "_ipp._tcp"), found);
    }

    @Test
    public void parseServiceTypeResponse_malformedOrTruncated_doesNotThrow() {
        Set<String> seen = new HashSet<>();
        List<String> found = new ArrayList<>();

        MDNSDiscovery.MDNSUtils.parseServiceTypeResponse(new byte[0], 0, seen, found::add);
        MDNSDiscovery.MDNSUtils.parseServiceTypeResponse(new byte[8], 8, seen, found::add);

        byte[] badQd = new byte[14];
        badQd[5] = 1; // QDCOUNT=1, truncated name
        badQd[12] = 10; // label exceeds buffer
        MDNSDiscovery.MDNSUtils.parseServiceTypeResponse(badQd, badQd.length, seen, found::add);

        assertTrue(found.isEmpty());
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        MDNSDiscovery discovery = new MDNSDiscovery(2000, 2000, 300, false);
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    // ==================== NEW MDNS PARSER & REVERSE LOOKUP TESTS ====================

    @Test
    public void isOpaqueServiceName_filtersRandomAndAcceptsReadableNames() {
        assertTrue(MDNSParser.isOpaqueServiceName("I1hDTUz8n14AAA", null));
        assertTrue(MDNSParser.isOpaqueServiceName("MyPhone", "_FC9F5ED42C8A._tcp"));
        assertTrue(MDNSParser.isOpaqueServiceName("8f3a2b1c9d0e4f5a", "_http._tcp"));
        assertTrue(MDNSParser.isOpaqueServiceName("550e8400-e29b-41d4-a716-446655440000", null));
        assertTrue(MDNSParser.isOpaqueServiceName("AA:BB:CC:DD:EE:FF", null));

        assertFalse(MDNSParser.isOpaqueServiceName("LivingRoom TV", "_googlecast._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("iPhone-de-Ana", "_companion-link._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("Pixel-8", "_http._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("MacBookPro", "_ssh._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("Synology SMB", "_smb._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("GalaxyS24", "_http._tcp"));
        assertFalse(MDNSParser.isOpaqueServiceName("BRAVIA-XR-55", "_http._tcp"));
    }

    @Test
    public void parseService_quickShareVisibleAndHidden_decodesCorrectlyWithoutOpaquePollution() {
        // Build Quick Share TXT "n" payload: byte0 = 0x02 (Phone), 16 padding bytes, len, UTF-8 name
        String visibleName = "Galaxy S24 de Alex";
        byte[] nameBytes = visibleName.getBytes(StandardCharsets.UTF_8);
        byte[] rawPayload = new byte[18 + nameBytes.length];
        rawPayload[0] = (byte) (1 << 1); // typeCode 1 -> Phone
        rawPayload[17] = (byte) nameBytes.length;
        System.arraycopy(nameBytes, 0, rawPayload, 18, nameBytes.length);
        String b64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(rawPayload);

        Map<String, byte[]> visibleTxt = new HashMap<>();
        visibleTxt.put("n", b64Url.getBytes(StandardCharsets.US_ASCII));

        MDNSParser.ResolvedServiceData visibleData = new MDNSParser.ResolvedServiceData(
                "192.168.1.42", "._FC9F5ED42C8A._tcp.", "I1hDTUz8n14AAA", null, 41234, visibleTxt);
        MDNSParser.ParsedMdnsInfo visibleParsed = MDNSParser.parseService(visibleData);

        assertEquals(visibleName, visibleParsed.hostname);
        assertEquals(MDNSParser.QUALITY_REVERSE_PTR, visibleParsed.hostnameQuality);
        assertEquals("Android", visibleParsed.os);
        assertEquals("Phone (Quick Share)", visibleParsed.deviceType);
        assertEquals("Quick Share", visibleParsed.serviceLabel);
        assertEquals(Integer.valueOf(41234), visibleParsed.port);

        // Hidden Quick Share payload (no name, only type=Phone)
        byte[] hiddenPayload = new byte[17];
        hiddenPayload[0] = (byte) (1 << 1);
        String hiddenB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(hiddenPayload);
        Map<String, byte[]> hiddenTxt = new HashMap<>();
        hiddenTxt.put("n", hiddenB64.getBytes(StandardCharsets.US_ASCII));

        MDNSParser.ResolvedServiceData hiddenData = new MDNSParser.ResolvedServiceData(
                "192.168.1.43", "_FC9F5ED42C8A._tcp", "I1hDTUz8n14AAA", null, 0, hiddenTxt);
        MDNSParser.ParsedMdnsInfo hiddenParsed = MDNSParser.parseService(hiddenData);

        assertNull("Opaque Quick Share name must not leak into hostname", hiddenParsed.hostname);
        assertEquals("Android", hiddenParsed.os);
        assertEquals("Phone (Quick Share)", hiddenParsed.deviceType);
    }

    @Test
    public void parseService_appleCompanionAndMacPrefix_extractsModelVendorOsAndMac() {
        Map<String, byte[]> txt = new HashMap<>();
        txt.put("rpMd", "iPhone16,1".getBytes(StandardCharsets.UTF_8));
        txt.put("osvers", "17.4".getBytes(StandardCharsets.UTF_8));

        MDNSParser.ResolvedServiceData data = new MDNSParser.ResolvedServiceData(
                "192.168.1.55",
                "_companion-link._tcp",
                "A1B2C3D4E5F6@iPhone de Maria",
                "iPhone-de-Maria.local.",
                49152,
                txt
        );
        MDNSParser.ParsedMdnsInfo parsed = MDNSParser.parseService(data);

        assertEquals("iPhone-de-Maria", parsed.hostname);
        assertEquals(MDNSParser.QUALITY_SRV_HOST, parsed.hostnameQuality);
        assertEquals("A1:B2:C3:D4:E5:F6", parsed.mac);
        assertEquals("Apple", parsed.vendor);
        assertEquals("iPhone 15 Pro", parsed.model);
        assertEquals("iOS 17.4", parsed.os);
        assertEquals("iPhone (mDNS)", parsed.deviceType);
        assertEquals(Integer.valueOf(49152), parsed.port);

        // Verify MAC@Name cleanup when srvHostName is absent
        MDNSParser.ResolvedServiceData noSrv = new MDNSParser.ResolvedServiceData(
                "192.168.1.56",
                "_raop._tcp",
                "A1B2C3D4E5F6@iPhone de Maria",
                null,
                7000,
                Collections.emptyMap()
        );
        MDNSParser.ParsedMdnsInfo noSrvParsed = MDNSParser.parseService(noSrv);
        assertEquals("iPhone de Maria", noSrvParsed.hostname);
        assertEquals("A1:B2:C3:D4:E5:F6", noSrvParsed.mac);
    }

    @Test
    public void parseService_thirdPartyAirPlayAvr_doesNotInferAppleVendor() {
        Map<String, byte[]> avrTxt = new HashMap<>();
        avrTxt.put("am", "Denon AVR-X1700H".getBytes(StandardCharsets.UTF_8));
        MDNSParser.ResolvedServiceData avrAirplay = new MDNSParser.ResolvedServiceData(
                "192.168.0.15",
                "_raop._tcp",
                "000678A9D202@Denon AVR-X1700H",
                null,
                7000,
                avrTxt
        );
        MDNSParser.ParsedMdnsInfo avrParsed = MDNSParser.parseService(avrAirplay);
        assertNull("Third-party AirPlay/RAOP AVR must not infer Apple vendor", avrParsed.vendor);
        assertEquals("Denon AVR-X1700H", avrParsed.hostname);

        // Actual Apple TV model on _airplay._tcp must still infer Apple vendor
        Map<String, byte[]> appleTvTxt = new HashMap<>();
        appleTvTxt.put("model", "AppleTV14,1".getBytes(StandardCharsets.UTF_8));
        MDNSParser.ResolvedServiceData appleTv = new MDNSParser.ResolvedServiceData(
                "192.168.0.20",
                "_airplay._tcp",
                "Living Room Apple TV",
                null,
                7000,
                appleTvTxt
        );
        MDNSParser.ParsedMdnsInfo appleTvParsed = MDNSParser.parseService(appleTv);
        assertEquals("Apple", appleTvParsed.vendor);
        assertEquals("Apple TV 4K (3rd gen)", appleTvParsed.model);
    }

    @Test
    public void parseService_googleCast_prefersFriendlyTxtOverTechnicalServiceName() {
        Map<String, byte[]> txt = new HashMap<>();
        txt.put("fn", "TV Salón".getBytes(StandardCharsets.UTF_8));
        txt.put("md", "Chromecast".getBytes(StandardCharsets.UTF_8));

        MDNSParser.ResolvedServiceData data = new MDNSParser.ResolvedServiceData(
                "192.168.1.60",
                "_googlecast._tcp",
                "Chromecast-8f3a2b1c9d0e4f5a6b7c8d9e",
                null,
                8009,
                txt
        );
        MDNSParser.ParsedMdnsInfo parsed = MDNSParser.parseService(data);

        assertEquals("TV Salón", parsed.hostname);
        assertEquals(MDNSParser.QUALITY_FRIENDLY_TXT, parsed.hostnameQuality);
        assertEquals("Chromecast", parsed.model);
        assertEquals("Google", parsed.vendor);
        assertEquals("Smart TV / Cast (mDNS)", parsed.deviceType);
        assertEquals(Integer.valueOf(8009), parsed.port);
    }

    @Test
    public void parseService_ippPrinter_extractsVendorModelAndPrinterType() {
        Map<String, byte[]> txt = new HashMap<>();
        txt.put("ty", "HP LaserJet Pro M404dn".getBytes(StandardCharsets.UTF_8));
        txt.put("usb_MFG", "HP".getBytes(StandardCharsets.UTF_8));

        MDNSParser.ResolvedServiceData data = new MDNSParser.ResolvedServiceData(
                "192.168.1.70",
                "_ipp._tcp",
                "Office Printer",
                null,
                631,
                txt
        );
        MDNSParser.ParsedMdnsInfo parsed = MDNSParser.parseService(data);

        assertEquals("Office Printer", parsed.hostname);
        assertEquals("HP", parsed.vendor);
        assertEquals("HP LaserJet Pro M404dn", parsed.model);
        assertEquals("Printer (mDNS)", parsed.deviceType);
        assertEquals(Integer.valueOf(631), parsed.port);
    }

    @Test
    public void applyParsedInfo_enforcesHostnameQualityAndHigherPriorityProtection() {
        DeviceInfo device = new DeviceInfo("192.168.1.80", null, null, new ArrayList<>());
        Map<String, Integer> qualityMap = new HashMap<>();

        // 1. Generic serviceName sets priority 0 hostname
        MDNSParser.ParsedMdnsInfo svc = new MDNSParser.ParsedMdnsInfo();
        svc.hostname = "GenericService";
        svc.hostnameQuality = MDNSParser.QUALITY_SERVICE_NAME;
        svc.os = "iOS";
        svc.model = "iPhone16,1";
        MDNSParser.applyParsedInfo(device, svc, qualityMap);
        assertEquals("GenericService", device.getHostname().getValue());

        // 2. Opaque info must never overwrite
        MDNSParser.ParsedMdnsInfo opaque = new MDNSParser.ParsedMdnsInfo();
        opaque.hostname = "I1hDTUz8n14AAA";
        opaque.hostnameQuality = MDNSParser.QUALITY_NONE;
        MDNSParser.applyParsedInfo(device, opaque, qualityMap);
        assertEquals("GenericService", device.getHostname().getValue());

        // 3. Reverse PTR upgrades hostname, versioned OS upgrades OS, longer model upgrades model
        MDNSParser.ParsedMdnsInfo rev = new MDNSParser.ParsedMdnsInfo();
        rev.hostname = "iPhone-de-Carlos";
        rev.hostnameQuality = MDNSParser.QUALITY_REVERSE_PTR;
        rev.os = "iOS 17.4";
        rev.model = "iPhone 15 Pro";
        MDNSParser.applyParsedInfo(device, rev, qualityMap);
        assertEquals("iPhone-de-Carlos", device.getHostname().getValue());
        assertEquals("iOS 17.4", device.getOs().getValue());
        assertEquals("iPhone 15 Pro", device.getModel().getValue());

        // 4. Lower-quality serviceName cannot downgrade Reverse PTR
        MDNSParser.applyParsedInfo(device, svc, qualityMap);
        assertEquals("iPhone-de-Carlos", device.getHostname().getValue());

        // 5. Higher-priority hostname (e.g. NetBIOS priority 1) is never overwritten by TXT fn
        device.setHostname(new DeviceInfo.PriorityValue(1, "WORKSTATION-01"));
        MDNSParser.ParsedMdnsInfo fn = new MDNSParser.ParsedMdnsInfo();
        fn.hostname = "Friendly TXT Name";
        fn.hostnameQuality = MDNSParser.QUALITY_FRIENDLY_TXT;
        MDNSParser.applyParsedInfo(device, fn, qualityMap);
        assertEquals("WORKSTATION-01", device.getHostname().getValue());
        assertEquals(1, device.getHostname().getPriority());
    }

    @Test
    public void reverseMdnsHelpersAndPackets_workSafelyWithCompressionAndCycles() throws Exception {
        assertEquals("42.1.168.192.in-addr.arpa", MDNSParser.buildReverseIpv4Name("192.168.1.42"));
        assertNull(MDNSParser.buildReverseIpv4Name("999.168.1.42"));
        assertNull(MDNSParser.buildReverseIpv4Name("fe80::1"));

        assertEquals("192.168.1.42", MDNSParser.extractIpv4FromReverseName("42.1.168.192.in-addr.arpa."));
        assertNull(MDNSParser.extractIpv4FromReverseName("invalid.local"));

        // Multi-query packet encodes QDCOUNT = 2
        byte[] multiQuery = MDNSDiscovery.MDNSUtils.buildMultiQuery(
                Arrays.asList("42.1.168.192.in-addr.arpa", "55.1.168.192.in-addr.arpa"),
                MDNSDiscovery.MDNSUtils.TYPE_PTR
        );
        assertEquals(2, ((multiQuery[4] & 0xFF) << 8) | (multiQuery[5] & 0xFF));

        // Reverse PTR response with compression pointer
        byte[] resp = buildReversePtrResponsePacket("55.1.168.192.in-addr.arpa", "iPhone-de-Maria.local");
        Map<String, String> parsed = MDNSDiscovery.MDNSUtils.parseReversePtrResponse(resp, resp.length);
        assertEquals("iPhone-de-Maria.local", parsed.get("192.168.1.55"));

        MDNSParser.ParsedMdnsInfo info = MDNSParser.parseReversePtrHostname(parsed.get("192.168.1.55"));
        assertEquals("iPhone-de-Maria", info.hostname);
        assertEquals("Apple", info.vendor);
        assertEquals("iOS", info.os);
        assertEquals("iPhone (mDNS)", info.deviceType);

        // Cyclic compression pointer must not infinite-loop
        byte[] cyclic = new byte[]{
                0, 0, (byte) 0x84, 0,
                0, 0, 0, 1, 0, 0, 0, 0,
                (byte) 0xC0, 0x0C // pointer to itself at offset 12
        };
        Map<String, String> cyclicResult = MDNSDiscovery.MDNSUtils.parseReversePtrResponse(cyclic, cyclic.length);
        assertTrue(cyclicResult.isEmpty());
    }

    private static byte[] buildReversePtrResponsePacket(String arpaName, String targetHost) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(0);
        dos.writeShort(0x8400);
        dos.writeShort(1); // QDCOUNT
        dos.writeShort(1); // ANCOUNT
        dos.writeShort(0);
        dos.writeShort(0);

        int qNameOffset = baos.size();
        writeDnsName(dos, arpaName);
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);

        // Compressed owner pointing back to question name
        dos.writeShort(0xC000 | qNameOffset);
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);
        dos.writeInt(120);
        byte[] rdata = encodeDnsName(targetHost);
        dos.writeShort(rdata.length);
        dos.write(rdata);

        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] buildPtrResponsePacket() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // Header: 1 question, 3 answers (2 unique service types + 1 duplicate)
        dos.writeShort(0);
        dos.writeShort(0x8400);
        dos.writeShort(1); // QDCOUNT
        dos.writeShort(3); // ANCOUNT
        dos.writeShort(0); // NSCOUNT
        dos.writeShort(0); // ARCOUNT

        // Question at offset 12: _services._dns-sd._udp.local
        int qNameOffset = baos.size();
        writeDnsName(dos, "_services._dns-sd._udp.local");
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);

        // Answer 1: compressed owner pointer to qNameOffset -> _http._tcp.local
        dos.writeShort(0xC000 | qNameOffset);
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);
        dos.writeInt(120);
        byte[] rdata1 = encodeDnsName("_http._tcp.local");
        dos.writeShort(rdata1.length);
        dos.write(rdata1);

        // Answer 2: duplicate _http._tcp.local
        dos.writeShort(0xC000 | qNameOffset);
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);
        dos.writeInt(120);
        dos.writeShort(rdata1.length);
        dos.write(rdata1);

        // Answer 3: _ipp._tcp.local
        dos.writeShort(0xC000 | qNameOffset);
        dos.writeShort(MDNSDiscovery.MDNSUtils.TYPE_PTR);
        dos.writeShort(MDNSDiscovery.MDNSUtils.CLASS_IN);
        dos.writeInt(120);
        byte[] rdata3 = encodeDnsName("_ipp._tcp.local");
        dos.writeShort(rdata3.length);
        dos.write(rdata3);

        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] encodeDnsName(String name) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(out);
        writeDnsName(dos, name);
        dos.flush();
        return out.toByteArray();
    }

    private static void writeDnsName(DataOutputStream dos, String name) throws IOException {
        for (String label : name.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
            dos.writeByte(bytes.length);
            dos.write(bytes);
        }
        dos.writeByte(0);
    }
}
