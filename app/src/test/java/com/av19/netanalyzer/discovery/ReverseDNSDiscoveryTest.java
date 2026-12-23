package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class ReverseDNSDiscoveryTest {

    @Test
    public void getName_returnsReverseDns() {
        ReverseDNSDiscovery discovery = new ReverseDNSDiscovery();
        assertEquals("Reverse DNS", discovery.getName());
    }

    @Test
    public void buildAndParsePtr_validCompressedResponse_extractsFqdn() throws Exception {
        int txId = 0x1234;
        byte[] query = ReverseDNSDiscovery.buildPtrQuery(txId, "192.168.0.15");
        assertNotNull(query);
        assertEquals(0x12, query[0] & 0xFF);
        assertEquals(0x34, query[1] & 0xFF);
        assertEquals(0x01, query[2] & 0xFF); // RD=1
        assertEquals(1, query[5] & 0xFF);    // QDCOUNT=1

        byte[] resp = buildPtrResponse(txId, 0x8500, "15.0.168.192.in-addr.arpa", "Galaxy-S24-Lab.lan");
        assertEquals("Galaxy-S24-Lab.lan", ReverseDNSDiscovery.parsePtrResponse(resp, resp.length, txId));
    }

    @Test
    public void parsePtrResponse_nxdomainWrongTxIdOrMalformed_returnsNull() throws Exception {
        byte[] nxdomain = buildPtrResponse(0x2222, 0x8503, "27.0.168.192.in-addr.arpa", null);
        assertNull(ReverseDNSDiscovery.parsePtrResponse(nxdomain, nxdomain.length, 0x2222));

        byte[] ok = buildPtrResponse(0x3333, 0x8500, "15.0.168.192.in-addr.arpa", "iPhone-de-Lab.lan");
        assertNull(ReverseDNSDiscovery.parsePtrResponse(ok, ok.length, 0x9999));

        assertNull(ReverseDNSDiscovery.parsePtrResponse(null, 0, 1));
        assertNull(ReverseDNSDiscovery.parsePtrResponse(new byte[6], 6, 1));

        // Cyclic compression pointer safety
        byte[] cyclic = new byte[]{
                0x00, 0x01, (byte) 0x85, 0x00,
                0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                (byte) 0xC0, 0x0C
        };
        assertNull(ReverseDNSDiscovery.parsePtrResponse(cyclic, cyclic.length, 1));
    }

    @Test
    public void cleanAndValidateHostname_stripsLocalSuffixesAndRejectsSyntheticIps() {
        assertEquals("Galaxy-S24-Lab", ReverseDNSDiscovery.cleanAndValidateHostname("Galaxy-S24-Lab.lan.", "192.168.0.228"));
        assertEquals("iPhone-de-Ana", ReverseDNSDiscovery.cleanAndValidateHostname("iPhone-de-Ana.fritz.box", "192.168.0.12"));
        assertEquals("Pixel-8", ReverseDNSDiscovery.cleanAndValidateHostname("Pixel-8.home.arpa", "192.168.0.18"));

        assertNull(ReverseDNSDiscovery.cleanAndValidateHostname("host-192-168-0-11.lan", "192.168.0.11"));
        assertNull(ReverseDNSDiscovery.cleanAndValidateHostname("192_168_0_11", "192.168.0.11"));
        assertNull(ReverseDNSDiscovery.cleanAndValidateHostname("192.168.0.11", "192.168.0.11"));
        assertNull(ReverseDNSDiscovery.cleanAndValidateHostname("unknown.lan", "192.168.0.11"));
        assertNull(ReverseDNSDiscovery.cleanAndValidateHostname("localhost", "192.168.0.11"));
    }

    @Test
    public void applyReverseDnsResult_setsPriority1HostnameAndMobileHints() {
        DeviceInfo galaxy = new DeviceInfo("192.168.0.228", null, null, new ArrayList<>());
        ReverseDNSDiscovery.applyReverseDnsResult(galaxy, "Galaxy-S24-Lab", "Galaxy-S24-Lab.lan", "192.168.0.1");

        assertEquals("Galaxy-S24-Lab", galaxy.getHostname().getValue());
        assertEquals(1, galaxy.getHostname().getPriority());
        assertEquals("Samsung", galaxy.getVendor());
        assertEquals(0, galaxy.getVendorPriority());
        assertEquals("Android", galaxy.getOs().getValue());
        assertEquals(0, galaxy.getOs().getPriority());
        assertEquals("Android Phone (Reverse DNS)", galaxy.getExtraDetails().get("device_type"));
        assertEquals("Galaxy-S24-Lab.lan", galaxy.getExtraDetails().get("RDNS_FQDN"));
        assertEquals("192.168.0.1", galaxy.getExtraDetails().get("RDNS_SERVER"));

        DeviceInfo iphone = new DeviceInfo("192.168.0.230", null, null, new ArrayList<>());
        ReverseDNSDiscovery.applyReverseDnsResult(iphone, "iPhone-de-Lab", "iPhone-de-Lab.lan", "192.168.0.1");
        assertEquals("Apple", iphone.getVendor());
        assertEquals("iOS", iphone.getOs().getValue());
        assertEquals("iPhone (Reverse DNS)", iphone.getExtraDetails().get("device_type"));
    }

    @Test
    public void resolveDnsServers_filtersPublicDnsAndSupportsCustomOverride() {
        assertTrue(ReverseDNSDiscovery.isPrivateIpv4("192.168.0.1"));
        assertTrue(ReverseDNSDiscovery.isPrivateIpv4("10.0.0.1"));
        assertTrue(ReverseDNSDiscovery.isPrivateIpv4("172.16.5.1"));
        assertFalse(ReverseDNSDiscovery.isPrivateIpv4("8.8.8.8"));
        assertFalse(ReverseDNSDiscovery.isPrivateIpv4("1.1.1.1"));

        NetworkInfo net = new NetworkInfo(
                "192.168.0.32", "255.255.255.0", 24, "192.168.0.0",
                "192.168.0.1", new ArrayList<>(Arrays.asList("8.8.8.8", "1.1.1.1")),
                "WiFi", true, true, false, 0, 0, "Test", "00:11:22:33:44:55", -50, 100, 2400
        );

        List<String> privateOnly = ReverseDNSDiscovery.resolveDnsServers(net, true, "");
        assertEquals(List.of("192.168.0.1"), privateOnly);

        List<String> withOverride = ReverseDNSDiscovery.resolveDnsServers(net, true, "192.168.0.225");
        assertEquals(Arrays.asList("192.168.0.225", "192.168.0.1"), withOverride);

        List<String> allowPublic = ReverseDNSDiscovery.resolveDnsServers(net, false, "");
        assertEquals(Arrays.asList("8.8.8.8", "1.1.1.1", "192.168.0.1"), allowPublic);
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        ReverseDNSDiscovery discovery = new ReverseDNSDiscovery(300, 10, 0, true, "");
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    private static byte[] buildPtrResponse(int txId, int flags, String arpaName, String targetFqdn) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(txId & 0xFFFF);
        dos.writeShort(flags & 0xFFFF);
        dos.writeShort(1); // QDCOUNT
        dos.writeShort(targetFqdn != null ? 1 : 0); // ANCOUNT
        dos.writeShort(0);
        dos.writeShort(0);

        int qOffset = baos.size();
        writeDnsName(dos, arpaName);
        dos.writeShort(ReverseDNSDiscovery.TYPE_PTR);
        dos.writeShort(ReverseDNSDiscovery.CLASS_IN);

        if (targetFqdn != null) {
            dos.writeShort(0xC000 | qOffset); // compressed owner
            dos.writeShort(ReverseDNSDiscovery.TYPE_PTR);
            dos.writeShort(ReverseDNSDiscovery.CLASS_IN);
            dos.writeInt(120);
            byte[] rdata = encodeDnsName(targetFqdn);
            dos.writeShort(rdata.length);
            dos.write(rdata);
        }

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
