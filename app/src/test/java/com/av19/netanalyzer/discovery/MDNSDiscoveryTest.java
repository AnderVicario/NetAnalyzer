package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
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
import java.util.HashSet;
import java.util.List;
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
