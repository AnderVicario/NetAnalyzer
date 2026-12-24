package com.av19.netanalyzer.discovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.CancellationToken;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class NetBIOSDiscoveryTest {

    @Test
    public void getName_returnsNetbios() {
        NetBIOSDiscovery discovery = new NetBIOSDiscovery();
        assertEquals("NetBIOS", discovery.getName());
    }

    @Test
    public void buildNBSTATRequest_producesValid50BytePacket() {
        byte[] req = NetBIOSDiscovery.buildNBSTATRequest();
        assertNotNull(req);
        assertEquals(50, req.length);
        // Questions == 1
        assertEquals(0x00, req[4] & 0xFF);
        assertEquals(0x01, req[5] & 0xFF);
        // Name length == 0x20, starts with "CK" ('*' encoded)
        assertEquals(0x20, req[12] & 0xFF);
        assertEquals('C', req[13] & 0xFF);
        assertEquals('K', req[14] & 0xFF);
        // Terminator 0x00
        assertEquals(0x00, req[45] & 0xFF);
        // Type NBSTAT (0x0021), Class IN (0x0001)
        assertEquals(0x00, req[46] & 0xFF);
        assertEquals(0x21, req[47] & 0xFF);
        assertEquals(0x00, req[48] & 0xFF);
        assertEquals(0x01, req[49] & 0xFF);
    }

    @Test
    public void parseAndCreateDevice_extractsHostnameWorkgroupAndMac() throws Exception {
        byte[] resp = buildNbstatResponse(
                0x1234,
                0x8400,
                "WORKSTATION-01",
                "WORKGROUP",
                new byte[]{0x02, 0x42, (byte) 0xAC, 0x10, 0x00, 0x01}
        );

        NetBIOSDiscovery.NetBIOSResult parsed = NetBIOSDiscovery.parseNBSTATResponse(resp, resp.length);
        assertNotNull(parsed);
        assertEquals("WORKSTATION-01", parsed.hostname);
        assertEquals("WORKGROUP", parsed.workgroup);
        assertEquals("02:42:AC:10:00:01", parsed.mac);

        DeviceInfo withWg = NetBIOSDiscovery.createDeviceInfo("192.168.0.221", parsed, true);
        assertNotNull(withWg.getHostname());
        assertEquals("WORKSTATION-01", withWg.getHostname().getValue());
        assertEquals(1, withWg.getHostname().getPriority());
        assertEquals("02:42:AC:10:00:01", withWg.getMac());
        assertEquals(3, withWg.getMacPriority());
        assertNull(withWg.getExtraDetails().get("mac"));
        assertEquals("WORKGROUP", withWg.getExtraDetails().get("NETBIOS_WORKGROUP"));

        DeviceInfo withoutWg = NetBIOSDiscovery.createDeviceInfo("192.168.0.221", parsed, false);
        assertEquals("WORKSTATION-01", withoutWg.getHostname().getValue());
        assertNull(withoutWg.getExtraDetails().get("NETBIOS_WORKGROUP"));

        // All-zero MAC must be ignored
        byte[] zeroMacResp = buildNbstatResponse(
                0x1235,
                0x8400,
                "ZERO-MAC-HOST",
                null,
                new byte[]{0, 0, 0, 0, 0, 0}
        );
        NetBIOSDiscovery.NetBIOSResult zeroMacParsed =
                NetBIOSDiscovery.parseNBSTATResponse(zeroMacResp, zeroMacResp.length);
        assertNotNull(zeroMacParsed);
        assertEquals("ZERO-MAC-HOST", zeroMacParsed.hostname);
        assertNull(zeroMacParsed.mac);
        DeviceInfo zeroMacDevice = NetBIOSDiscovery.createDeviceInfo("192.168.0.222", zeroMacParsed, true);
        assertNull(zeroMacDevice.getMac());
        assertNull(zeroMacDevice.getExtraDetails().get("mac"));
    }

    @Test
    public void parseNBSTATResponse_malformedTruncatedOrQuery_returnsNull() throws Exception {
        assertNull(NetBIOSDiscovery.parseNBSTATResponse(null, 0));
        assertNull(NetBIOSDiscovery.parseNBSTATResponse(new byte[5], 5));

        // Query packet (QR=0) must return null
        byte[] req = NetBIOSDiscovery.buildNBSTATRequest();
        assertNull(NetBIOSDiscovery.parseNBSTATResponse(req, req.length));

        // Non-zero RCODE must return null
        byte[] errResp = buildNbstatResponse(0x1111, 0x8403, "HOST", null, new byte[6]);
        assertNull(NetBIOSDiscovery.parseNBSTATResponse(errResp, errResp.length));

        // Truncated valid response
        byte[] valid = buildNbstatResponse(
                0x2222,
                0x8400,
                "TRUNCATED",
                "DOMAIN",
                new byte[]{0x02, 0x42, 0x10, 0x20, 0x30, 0x40}
        );
        assertNull(NetBIOSDiscovery.parseNBSTATResponse(valid, valid.length - 10));
    }

    @Test
    public void queryNodeStatus_loopbackUdpMockAgent_respectsRetries() throws Exception {
        AtomicBoolean running = new AtomicBoolean(true);
        AtomicInteger attemptsSeen = new AtomicInteger(0);

        try (DatagramSocket server = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(150);
            int port = server.getLocalPort();

            Thread agentThread = new Thread(() -> {
                byte[] buf = new byte[1024];
                while (running.get()) {
                    try {
                        DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                        server.receive(pkt);
                        int count = attemptsSeen.incrementAndGet();
                        // Drop the very first packet to simulate timeout loss
                        if (count == 1) {
                            continue;
                        }
                        byte[] data = pkt.getData();
                        int txId = ((data[0] & 0xFF) << 8) | (data[1] & 0xFF);
                        byte[] reply = buildNbstatResponse(
                                txId,
                                0x8400,
                                "RETRY-HOST",
                                "CORP",
                                new byte[]{0x02, 0x42, (byte) 0xAC, 0x10, 0x00, 0x09}
                        );
                        server.send(new DatagramPacket(reply, reply.length, pkt.getAddress(), pkt.getPort()));
                    } catch (SocketTimeoutException ignored) {
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
            agentThread.start();

            try {
                // With retries=0, first dropped packet returns null
                NetBIOSDiscovery.NetBIOSResult noRetry = NetBIOSDiscovery.queryNodeStatus(
                        "127.0.0.1", port, 150, 0, null);
                assertNull(noRetry);

                // Reset counter: drop first, reply on retry
                attemptsSeen.set(0);
                NetBIOSDiscovery.NetBIOSResult withRetry = NetBIOSDiscovery.queryNodeStatus(
                        "127.0.0.1", port, 150, 1, null);
                assertNotNull(withRetry);
                assertEquals("RETRY-HOST", withRetry.hostname);
                assertEquals("CORP", withRetry.workgroup);
                assertEquals("02:42:AC:10:00:09", withRetry.mac);
            } finally {
                running.set(false);
                agentThread.join(1000);
            }
        }
    }

    @Test
    public void discover_withCancelledToken_returnsEmptyListImmediately() {
        NetBIOSDiscovery discovery = new NetBIOSDiscovery(500, 10, 0, true);
        CancellationToken token = new CancellationToken();
        token.cancel();

        List<DeviceInfo> result = discovery.discover(null, token, null);
        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    private static byte[] buildNbstatResponse(
            int txId,
            int flags,
            String uniqueName,
            String groupName,
            byte[] mac
    ) throws IOException {
        ByteArrayOutputStream rrStream = new ByteArrayOutputStream();
        DataOutputStream rrDos = new DataOutputStream(rrStream);

        int count = (uniqueName != null ? 1 : 0) + (groupName != null ? 1 : 0);
        rrDos.writeByte(count);

        if (uniqueName != null) {
            writePaddedName(rrDos, uniqueName);
            rrDos.writeByte(0x00); // suffix
            rrDos.writeShort(0x0400); // unique name
        }
        if (groupName != null) {
            writePaddedName(rrDos, groupName);
            rrDos.writeByte(0x00); // suffix
            rrDos.writeShort(0x8400); // group name
        }
        rrDos.write(mac);
        rrDos.flush();
        byte[] rrData = rrStream.toByteArray();

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(txId);
        dos.writeShort(flags);
        dos.writeShort(0); // questions
        dos.writeShort(1); // answerRRs
        dos.writeShort(0); // authorityRRs
        dos.writeShort(0); // additionalRRs

        // Encoded wildcard name length 32 + 32 bytes + terminator
        dos.writeByte(0x20);
        dos.writeByte('C');
        dos.writeByte('K');
        for (int i = 1; i < 16; i++) {
            dos.writeByte('A');
            dos.writeByte('A');
        }
        dos.writeByte(0x00);

        dos.writeShort(0x0021); // NBSTAT
        dos.writeShort(0x0001); // IN
        dos.writeInt(0);        // TTL
        dos.writeShort(rrData.length);
        dos.write(rrData);
        dos.flush();
        return baos.toByteArray();
    }

    private static void writePaddedName(DataOutputStream dos, String name) throws IOException {
        byte[] padded = new byte[15];
        for (int i = 0; i < 15; i++) {
            padded[i] = ' ';
        }
        byte[] raw = name.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(raw, 0, padded, 0, Math.min(raw.length, 15));
        dos.write(padded);
    }
}
