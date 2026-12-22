package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

public class SNMPDiscoveryTest {

    @Test
    public void getName_returnsSnmp() {
        SNMPDiscovery discovery = new SNMPDiscovery();
        assertEquals("SNMP", discovery.getName());
    }

    @Test
    public void parseCommunities_handlesSingleMultipleWhitespaceAndEmptyFallback() {
        assertEquals(Collections.singletonList("public"), SNMPDiscovery.parseCommunities(null));
        assertEquals(Collections.singletonList("public"), SNMPDiscovery.parseCommunities(""));
        assertEquals(Collections.singletonList("public"), SNMPDiscovery.parseCommunities("   ,  , "));
        assertEquals(Collections.singletonList("private"), SNMPDiscovery.parseCommunities(" private "));
        assertEquals(
                Arrays.asList("public", "private", "corp-ro"),
                SNMPDiscovery.parseCommunities("public, private, public, , corp-ro ")
        );
    }

    @Test
    public void buildGetRequest_v2cAndV1_encodesValidBerPacketWithAllSystemOids() {
        int[] versions = {SNMPDiscovery.SNMP_VERSION_2C, SNMPDiscovery.SNMP_VERSION_1};
        for (int version : versions) {
            byte[] packet = SNMPDiscovery.buildGetRequest(version, "public", 0x123456, SNMPDiscovery.SYSTEM_OIDS);
            assertNotNull(packet);
            assertEquals(SNMPDiscovery.TAG_SEQUENCE, packet[0] & 0xFF);

            ParsedRequest parsed = decodeRequest(packet);
            assertEquals(version, parsed.version);
            assertEquals("public", parsed.community);
            assertEquals(0x123456, parsed.requestId);
            assertEquals(SNMPDiscovery.TAG_GET_REQUEST_PDU, parsed.pduTag);
            assertEquals(Arrays.asList(SNMPDiscovery.SYSTEM_OIDS), parsed.oids);
        }

        // High-bit requestId must encode positively with leading 0x00 byte
        byte[] encoded = SNMPDiscovery.encodeInteger(0x80);
        assertEquals(2, encoded.length);
        assertEquals(0x00, encoded[0] & 0xFF);
        assertEquals(0x80, encoded[1] & 0xFF);
    }

    @Test
    public void parseAndBuildDevice_ciscoSwitchResponse_extractsAllFields() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_DESCR,
                octetString("Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11"));
        varbinds.put(SNMPDiscovery.OID_SYS_OBJECT_ID, oidTlv("1.3.6.1.4.1.9.1.1208"));
        varbinds.put(SNMPDiscovery.OID_SYS_UPTIME, timeTicksTlv(27_452_200L)); // 3d 4h 15m 22s
        varbinds.put(SNMPDiscovery.OID_SYS_CONTACT, octetString("netops@example.com"));
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("core-sw-01.corp.local."));
        varbinds.put(SNMPDiscovery.OID_SYS_LOCATION, octetString("Rack A2"));

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 4242, 0, 0, varbinds);
        SNMPDiscovery.SnmpResponse parsed = SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 4242);
        assertNotNull(parsed);

        DeviceInfo device = SNMPDiscovery.buildDeviceInfo("192.168.1.10", parsed);
        assertEquals("192.168.1.10", device.getIp());
        assertNotNull(device.getHostname());
        assertEquals("core-sw-01.corp.local", device.getHostname().getValue());
        assertEquals(1, device.getHostname().getPriority());

        assertNotNull(device.getOs());
        assertEquals("Cisco IOS", device.getOs().getValue());
        assertEquals(1, device.getOs().getPriority());

        assertEquals("Cisco", device.getVendor());
        assertNotNull(device.getModel());
        assertEquals("C2960", device.getModel().getValue());
        assertEquals(0, device.getModel().getPriority());

        assertTrue(device.getOpenPorts().isEmpty());
        assertEquals("v2c", device.getExtraDetails().get("SNMP_VERSION"));
        assertEquals("public", device.getExtraDetails().get("SNMP_COMMUNITY"));
        assertEquals("1.3.6.1.4.1.9.1.1208", device.getExtraDetails().get("SNMP_SYS_OID"));
        assertEquals("core-sw-01.corp.local", device.getExtraDetails().get("SNMP_SYS_NAME"));
        assertEquals("3d 4h 15m 22s", device.getExtraDetails().get("SNMP_UPTIME"));
        assertEquals("netops@example.com", device.getExtraDetails().get("SNMP_CONTACT"));
        assertEquals("Rack A2", device.getExtraDetails().get("SNMP_LOCATION"));
        assertEquals("Network Switch (SNMP)", device.getExtraDetails().get("device_type"));
        assertNotNull(device.getExtraDetails().get("SNMP_SYS_DESCR"));
    }

    @Test
    public void parseAndBuildDevice_synologyNasWithNetSnmpOid_infersVendorAndLinuxOs() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_DESCR,
                octetString("Linux synology 4.4.180+ #42962 SMP x86_64 Synology DS920+"));
        varbinds.put(SNMPDiscovery.OID_SYS_OBJECT_ID, oidTlv("1.3.6.1.4.1.8072.3.2.10"));
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("DISKSTATION"));

        // Generic Net-SNMP enterprise ID must not resolve to a vendor
        assertNull(SNMPDiscovery.resolveVendorFromOid("1.3.6.1.4.1.8072.3.2.10"));
        assertNull(SNMPDiscovery.resolveVendorFromOid("1.3.6.1.4.1.2021.250.10"));

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 77, 0, 0, varbinds);
        SNMPDiscovery.SnmpResponse parsed = SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 77);
        assertNotNull(parsed);

        DeviceInfo device = SNMPDiscovery.buildDeviceInfo("192.168.1.20", parsed);
        assertEquals("DISKSTATION", device.getHostname().getValue());
        assertEquals("Synology", device.getVendor());
        assertEquals("Linux", device.getOs().getValue());
        assertEquals("DS920+", device.getModel().getValue());
        assertEquals("NAS (SNMP)", device.getExtraDetails().get("device_type"));
    }

    @Test
    public void parseAndBuildDevice_hpPrinterResponse_setsVendorAndPrinterDeviceType() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_DESCR,
                octetString("HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM V.42.08 HP LaserJet Pro M404dn"));
        varbinds.put(SNMPDiscovery.OID_SYS_OBJECT_ID, oidTlv("1.3.6.1.4.1.11.2.3.9.1"));
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("NPI123456"));

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 88, 0, 0, varbinds);
        SNMPDiscovery.SnmpResponse parsed = SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 88);
        assertNotNull(parsed);

        DeviceInfo device = SNMPDiscovery.buildDeviceInfo("192.168.1.30", parsed);
        assertEquals("HP", device.getVendor());
        assertEquals("Printer (SNMP)", device.getExtraDetails().get("device_type"));
        assertNotNull(device.getModel());
        assertTrue(device.getModel().getValue().contains("LaserJet"));
        assertEquals("NPI123456", device.getHostname().getValue());
    }

    @Test
    public void parseAndBuildDevice_windowsHostResponse_setsMicrosoftVendorAndWindowsOs() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_DESCR,
                octetString("Hardware: Intel64 Family 6 Model 158 Stepping 10 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 19045 Multiprocessor Free)"));
        varbinds.put(SNMPDiscovery.OID_SYS_OBJECT_ID, oidTlv("1.3.6.1.4.1.311.1.1.3.1.2"));
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("WIN-PC-01"));

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 99, 0, 0, varbinds);
        SNMPDiscovery.SnmpResponse parsed = SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 99);
        assertNotNull(parsed);

        DeviceInfo device = SNMPDiscovery.buildDeviceInfo("192.168.1.40", parsed);
        assertEquals("Microsoft", device.getVendor());
        assertEquals("Windows", device.getOs().getValue());
        assertEquals(1, device.getOs().getPriority());
        assertEquals("WIN-PC-01", device.getHostname().getValue());
    }

    @Test
    public void parseGetResponse_mismatchedRequestId_returnsNull() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("router-01"));

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 1001, 0, 0, varbinds);
        assertNull(SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 9999));
        assertNotNull(SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 1001));
    }

    @Test
    public void parseGetResponse_noSuchObjectAndNullVarbinds_skipsMissingValues() {
        Map<String, byte[]> varbinds = new LinkedHashMap<>();
        varbinds.put(SNMPDiscovery.OID_SYS_DESCR, new byte[]{(byte) 0x80, 0x00}); // noSuchObject
        varbinds.put(SNMPDiscovery.OID_SYS_OBJECT_ID, new byte[]{(byte) 0x81, 0x00}); // noSuchInstance
        varbinds.put(SNMPDiscovery.OID_SYS_UPTIME, new byte[]{(byte) 0x82, 0x00}); // endOfMibView
        varbinds.put(SNMPDiscovery.OID_SYS_CONTACT, new byte[]{0x05, 0x00}); // NULL
        varbinds.put(SNMPDiscovery.OID_SYS_NAME, octetString("minimal-agent"));
        varbinds.put(SNMPDiscovery.OID_SYS_LOCATION, new byte[]{0x40, 0x04, 10, 0, 0, 1}); // unexpected type IpAddress

        byte[] respBytes = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 555, 0, 0, varbinds);
        SNMPDiscovery.SnmpResponse parsed = SNMPDiscovery.parseGetResponse(respBytes, respBytes.length, 555);
        assertNotNull(parsed);
        assertNull(parsed.sysDescr);
        assertNull(parsed.sysObjectId);
        assertNull(parsed.sysUpTimeTicks);
        assertNull(parsed.sysContact);
        assertNull(parsed.sysLocation);
        assertEquals("minimal-agent", parsed.sysName);
    }

    @Test
    public void parseGetResponse_malformedTruncatedOrInvalidBer_returnsNullWithoutThrowing() {
        assertNull(SNMPDiscovery.parseGetResponse(null, 0, null));
        assertNull(SNMPDiscovery.parseGetResponse(new byte[0], 0, null));
        assertNull(SNMPDiscovery.parseGetResponse(new byte[]{0x30, 0x10, 0x02}, 3, null));
        // Indefinite length (0x80)
        assertNull(SNMPDiscovery.parseGetResponse(new byte[]{0x30, (byte) 0x80, 0x00, 0x00}, 4, null));
        // Excessive length bytes (0x85 -> 5 length bytes)
        assertNull(SNMPDiscovery.parseGetResponse(new byte[]{0x30, (byte) 0x85, 0, 0, 0, 0, 1}, 7, null));
        // Length out of bounds relative to length parameter
        assertNull(SNMPDiscovery.parseGetResponse(new byte[]{0x30, 0x05, 0x02, 0x01, 0x01}, 3, null));
        // Wrong PDU tag (GetRequest 0xA0 instead of GetResponse 0xA2)
        byte[] requestPkt = SNMPDiscovery.buildGetRequest(
                SNMPDiscovery.SNMP_VERSION_2C, "public", 123, SNMPDiscovery.SYSTEM_OIDS);
        assertNull(SNMPDiscovery.parseGetResponse(requestPkt, requestPkt.length, 123));
        // Unterminated OID continuation bit (0x80)
        Map<String, byte[]> badOid = new LinkedHashMap<>();
        badOid.put(SNMPDiscovery.OID_SYS_OBJECT_ID, new byte[]{0x06, 0x02, 0x2B, (byte) 0x81});
        byte[] badOidPkt = buildResponsePacket(SNMPDiscovery.SNMP_VERSION_2C, "public", 12, 0, 0, badOid);
        assertNull(SNMPDiscovery.parseGetResponse(badOidPkt, badOidPkt.length, 12));
    }

    @Test
    public void buildDeviceInfo_ignoresGenericAndEmptyHostnameValues() {
        String[] genericNames = {"", "   ", "unknown", "Unknown", "Desconocido", "localhost", "N/A", "Not Configured", "none"};
        for (String name : genericNames) {
            SNMPDiscovery.SnmpResponse resp = new SNMPDiscovery.SnmpResponse(
                    SNMPDiscovery.SNMP_VERSION_2C,
                    "public",
                    1,
                    0,
                    0,
                    "Unknown",
                    null,
                    null,
                    "N/A",
                    name,
                    "none"
            );
            DeviceInfo device = SNMPDiscovery.buildDeviceInfo("192.168.1.99", resp);
            assertNull("Hostname should be null for: " + name, device.getHostname());
            assertNull(device.getExtraDetails().get("SNMP_SYS_NAME"));
            assertNull(device.getExtraDetails().get("SNMP_SYS_DESCR"));
            assertNull(device.getExtraDetails().get("SNMP_CONTACT"));
            assertNull(device.getExtraDetails().get("SNMP_LOCATION"));
        }
    }

    @Test
    public void formatUptime_formatsVariousDurations() {
        assertEquals("0s", SNMPDiscovery.formatUptime(-5));
        assertEquals("0s", SNMPDiscovery.formatUptime(99));
        assertEquals("45s", SNMPDiscovery.formatUptime(4500));
        assertEquals("2m 5s", SNMPDiscovery.formatUptime(12500));
        assertEquals("1h 0m 3s", SNMPDiscovery.formatUptime(360300));
        assertEquals("3d 4h 15m 22s", SNMPDiscovery.formatUptime(27_452_200L));
    }

    @Test
    public void queryHost_againstLoopbackUdpMockAgent_v2cAndV1Fallback() throws Exception {
        AtomicBoolean running = new AtomicBoolean(true);
        try (DatagramSocket server = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(150);
            int port = server.getLocalPort();

            Thread agentThread = new Thread(() -> {
                byte[] buf = new byte[2048];
                while (running.get()) {
                    try {
                        DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                        server.receive(pkt);
                        ParsedRequest req = decodeRequest(Arrays.copyOf(pkt.getData(), pkt.getLength()));

                        // Respond to v1 with community "legacy" only
                        if (req.version == SNMPDiscovery.SNMP_VERSION_1 && "legacy".equals(req.community)) {
                            Map<String, byte[]> vb = new LinkedHashMap<>();
                            if (req.oids.size() > 1) {
                                // Simulate minimal SNMPv1 agent returning noSuchName on multi-varbind
                                byte[] err = buildResponsePacket(
                                        SNMPDiscovery.SNMP_VERSION_1, req.community, req.requestId, 2, 2, vb);
                                server.send(new DatagramPacket(err, err.length, pkt.getAddress(), pkt.getPort()));
                            } else {
                                vb.put(SNMPDiscovery.OID_SYS_DESCR, octetString("RouterOS RB750Gr3"));
                                byte[] ok = buildResponsePacket(
                                        SNMPDiscovery.SNMP_VERSION_1, req.community, req.requestId, 0, 0, vb);
                                server.send(new DatagramPacket(ok, ok.length, pkt.getAddress(), pkt.getPort()));
                            }
                        } else if (req.version == SNMPDiscovery.SNMP_VERSION_2C && "corp".equals(req.community)) {
                            Map<String, byte[]> vb = new LinkedHashMap<>();
                            vb.put(SNMPDiscovery.OID_SYS_NAME, octetString("loopback-sw"));
                            vb.put(SNMPDiscovery.OID_SYS_OBJECT_ID, oidTlv("1.3.6.1.4.1.14988.1"));
                            byte[] ok = buildResponsePacket(
                                    SNMPDiscovery.SNMP_VERSION_2C, req.community, req.requestId, 0, 0, vb);
                            server.send(new DatagramPacket(ok, ok.length, pkt.getAddress(), pkt.getPort()));
                        }
                    } catch (SocketTimeoutException ignored) {
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
            agentThread.start();

            try {
                // 1. Community fallback with v2c ("public" misses, "corp" succeeds)
                SNMPDiscovery.SnmpResponse v2Resp = SNMPDiscovery.queryHost(
                        "127.0.0.1", port, Arrays.asList("public", "corp"), 250, false, null);
                assertNotNull(v2Resp);
                assertEquals(SNMPDiscovery.SNMP_VERSION_2C, v2Resp.version);
                assertEquals("corp", v2Resp.community);
                assertEquals("loopback-sw", v2Resp.sysName);

                // 2. trySnmpV1 = false should NOT discover v1-only agent
                SNMPDiscovery.SnmpResponse v1Disabled = SNMPDiscovery.queryHost(
                        "127.0.0.1", port, Collections.singletonList("legacy"), 200, false, null);
                assertNull(v1Disabled);

                // 3. trySnmpV1 = true falls back to v1 and retries single sysDescr.0 after errorStatus=2
                SNMPDiscovery.SnmpResponse v1Enabled = SNMPDiscovery.queryHost(
                        "127.0.0.1", port, Collections.singletonList("legacy"), 250, true, null);
                assertNotNull(v1Enabled);
                assertEquals(SNMPDiscovery.SNMP_VERSION_1, v1Enabled.version);
                assertEquals("RouterOS RB750Gr3", v1Enabled.sysDescr);
                DeviceInfo v1Device = SNMPDiscovery.buildDeviceInfo("127.0.0.1", v1Enabled);
                assertEquals("v1", v1Device.getExtraDetails().get("SNMP_VERSION"));
                assertEquals("MikroTik", v1Device.getVendor());
                assertEquals("RouterOS", v1Device.getOs().getValue());
                assertEquals("RB750Gr3", v1Device.getModel().getValue());
                assertEquals("Router (SNMP)", v1Device.getExtraDetails().get("device_type"));
            } finally {
                running.set(false);
                agentThread.join(1000);
            }
        }
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        SNMPDiscovery discovery = new SNMPDiscovery("public", 500, 10, false);
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    // ==================== Test BER Helpers ====================

    private static byte[] buildResponsePacket(
            int version,
            String community,
            int requestId,
            int errorStatus,
            int errorIndex,
            Map<String, byte[]> varbinds
    ) {
        ByteArrayOutputStream vbList = new ByteArrayOutputStream();
        for (Map.Entry<String, byte[]> entry : varbinds.entrySet()) {
            ByteArrayOutputStream vb = new ByteArrayOutputStream();
            writeTlv(vb, SNMPDiscovery.TAG_OID, encodeOid(entry.getKey()));
            vb.write(entry.getValue(), 0, entry.getValue().length);
            writeTlv(vbList, SNMPDiscovery.TAG_SEQUENCE, vb.toByteArray());
        }

        ByteArrayOutputStream pdu = new ByteArrayOutputStream();
        writeTlv(pdu, SNMPDiscovery.TAG_INTEGER, SNMPDiscovery.encodeInteger(requestId));
        writeTlv(pdu, SNMPDiscovery.TAG_INTEGER, SNMPDiscovery.encodeInteger(errorStatus));
        writeTlv(pdu, SNMPDiscovery.TAG_INTEGER, SNMPDiscovery.encodeInteger(errorIndex));
        writeTlv(pdu, SNMPDiscovery.TAG_SEQUENCE, vbList.toByteArray());

        ByteArrayOutputStream msg = new ByteArrayOutputStream();
        writeTlv(msg, SNMPDiscovery.TAG_INTEGER, SNMPDiscovery.encodeInteger(version));
        writeTlv(msg, SNMPDiscovery.TAG_OCTET_STRING, community.getBytes(StandardCharsets.UTF_8));
        writeTlv(msg, SNMPDiscovery.TAG_GET_RESPONSE_PDU, pdu.toByteArray());

        ByteArrayOutputStream outer = new ByteArrayOutputStream();
        writeTlv(outer, SNMPDiscovery.TAG_SEQUENCE, msg.toByteArray());
        return outer.toByteArray();
    }

    private static byte[] octetString(String value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeTlv(out, SNMPDiscovery.TAG_OCTET_STRING, value.getBytes(StandardCharsets.UTF_8));
        return out.toByteArray();
    }

    private static byte[] oidTlv(String oid) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeTlv(out, SNMPDiscovery.TAG_OID, encodeOid(oid));
        return out.toByteArray();
    }

    private static byte[] timeTicksTlv(long ticks) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeTlv(out, SNMPDiscovery.TAG_TIMETICKS, SNMPDiscovery.encodeInteger(ticks));
        return out.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBase128(out, Long.parseLong(parts[0]) * 40L + Long.parseLong(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            writeBase128(out, Long.parseLong(parts[i]));
        }
        return out.toByteArray();
    }

    private static void writeBase128(ByteArrayOutputStream out, long value) {
        byte[] tmp = new byte[10];
        int idx = 0;
        tmp[idx++] = (byte) (value & 0x7F);
        long rem = value >>> 7;
        while (rem != 0) {
            tmp[idx++] = (byte) ((rem & 0x7F) | 0x80);
            rem >>>= 7;
        }
        for (int i = idx - 1; i >= 0; i--) {
            out.write(tmp[i]);
        }
    }

    private static void writeTlv(ByteArrayOutputStream out, int tag, byte[] content) {
        out.write(tag & 0xFF);
        int len = content.length;
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xFF) {
            out.write(0x81);
            out.write(len);
        } else {
            out.write(0x82);
            out.write((len >> 8) & 0xFF);
            out.write(len & 0xFF);
        }
        out.write(content, 0, len);
    }

    private static ParsedRequest decodeRequest(byte[] data) {
        int[] pos = {0};
        assertEquals(SNMPDiscovery.TAG_SEQUENCE, data[pos[0]++] & 0xFF);
        readLength(data, pos);

        assertEquals(SNMPDiscovery.TAG_INTEGER, data[pos[0]++] & 0xFF);
        int verLen = readLength(data, pos);
        int version = (int) readSignedInt(data, pos, verLen);

        assertEquals(SNMPDiscovery.TAG_OCTET_STRING, data[pos[0]++] & 0xFF);
        int commLen = readLength(data, pos);
        String community = new String(data, pos[0], commLen, StandardCharsets.UTF_8);
        pos[0] += commLen;

        int pduTag = data[pos[0]++] & 0xFF;
        readLength(data, pos);

        assertEquals(SNMPDiscovery.TAG_INTEGER, data[pos[0]++] & 0xFF);
        int reqIdLen = readLength(data, pos);
        int requestId = (int) readSignedInt(data, pos, reqIdLen);

        // error-status & error-index
        assertEquals(SNMPDiscovery.TAG_INTEGER, data[pos[0]++] & 0xFF);
        int errStatusLen = readLength(data, pos);
        pos[0] += errStatusLen;
        assertEquals(SNMPDiscovery.TAG_INTEGER, data[pos[0]++] & 0xFF);
        int errIndexLen = readLength(data, pos);
        pos[0] += errIndexLen;

        assertEquals(SNMPDiscovery.TAG_SEQUENCE, data[pos[0]++] & 0xFF);
        int vbListLen = readLength(data, pos);
        int vbListEnd = pos[0] + vbListLen;

        List<String> oids = new ArrayList<>();
        while (pos[0] < vbListEnd) {
            assertEquals(SNMPDiscovery.TAG_SEQUENCE, data[pos[0]++] & 0xFF);
            int vbLen = readLength(data, pos);
            int vbEnd = pos[0] + vbLen;
            assertEquals(SNMPDiscovery.TAG_OID, data[pos[0]++] & 0xFF);
            int oidLen = readLength(data, pos);
            oids.add(readOid(data, pos[0], oidLen));
            pos[0] = vbEnd;
        }

        return new ParsedRequest(version, community, pduTag, requestId, oids);
    }

    private static int readLength(byte[] data, int[] pos) {
        int first = data[pos[0]++] & 0xFF;
        if (first < 0x80) return first;
        int n = first & 0x7F;
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (data[pos[0]++] & 0xFF);
        }
        return len;
    }

    private static long readSignedInt(byte[] data, int[] pos, int len) {
        long val = (data[pos[0]] & 0x80) != 0 ? -1L : 0L;
        for (int i = 0; i < len; i++) {
            val = (val << 8) | (data[pos[0]++] & 0xFF);
        }
        return val;
    }

    private static String readOid(byte[] data, int start, int len) {
        int pos = start;
        int end = start + len;
        long firstSub = 0;
        while (pos < end) {
            int b = data[pos++] & 0xFF;
            firstSub = (firstSub << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) break;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(firstSub < 40 ? 0 : (firstSub < 80 ? 1 : 2)).append('.')
                .append(firstSub < 40 ? firstSub : (firstSub < 80 ? firstSub - 40 : firstSub - 80));
        while (pos < end) {
            long sub = 0;
            while (pos < end) {
                int b = data[pos++] & 0xFF;
                sub = (sub << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) break;
            }
            sb.append('.').append(sub);
        }
        return sb.toString();
    }

    private static final class ParsedRequest {
        final int version;
        final String community;
        final int pduTag;
        final int requestId;
        final List<String> oids;

        ParsedRequest(int version, String community, int pduTag, int requestId, List<String> oids) {
            this.version = version;
            this.community = community;
            this.pduTag = pduTag;
            this.requestId = requestId;
            this.oids = oids;
        }
    }
}
