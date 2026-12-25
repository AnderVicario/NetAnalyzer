package com.av19.netanalyzer.probe;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

public class TelnetProbeTest {

    @Test
    public void supports_identifiesTelnetPortsAndRejectsOthers() {
        TelnetProbe probe = new TelnetProbe();
        assertTrue(probe.supports(23, "TELNET"));
        assertTrue(probe.supports(23, null));
        assertTrue(probe.supports(2323, "UNKNOWN"));
        assertTrue(probe.supports(2023, "telnet"));

        PortProbe registered = PortProbeRegistry.findProbe(23, "TELNET");
        assertNotNull(registered);
        assertEquals(TelnetProbe.PROBE_ID, registered.getId());

        assertFalse(probe.supports(992, "TELNETS"));
        assertFalse(probe.supports(22, "SSH"));
        assertFalse(probe.supports(80, "HTTP"));
    }

    @Test
    public void negotiatesIacAndCapturesBannerAndOptions() throws Exception {
        AtomicReference<byte[]> receivedReply = new AtomicReference<>(new byte[0]);
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(1500);
                    OutputStream out = socket.getOutputStream();
                    InputStream in = socket.getInputStream();

                    // IAC DO TERMINAL-TYPE (24), IAC WILL ECHO (1)
                    out.write(new byte[]{(byte) 255, (byte) 253, 24, (byte) 255, (byte) 251, 1});
                    out.flush();

                    byte[] reply = readExactBytes(in, 6);
                    receivedReply.set(reply);

                    // Send ANSI-colored banner after negotiation
                    String banner = "\u001B[1;32mRouterOS 7.14\u001B[0m\r\nLogin: ";
                    out.write(banner.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 1500, 200);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.join(3000);

            assertArrayEquals(
                    new byte[]{(byte) 255, (byte) 252, 24, (byte) 255, (byte) 254, 1},
                    receivedReply.get()
            );
            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("TELNET", result.methodUsed);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Plaintext (unencrypted)"));
            assertTrue(result.summary.contains("Login prompt detected"));
            String output = result.formatOutput();
            assertTrue(output.contains("RouterOS 7.14"));
            assertTrue(output.contains("Login:"));
            assertFalse(output.contains("\u001B["));
            assertTrue(output.contains("Server options (WILL): ECHO"));
            assertTrue(output.contains("Server requests (DO): TERMINAL-TYPE"));
        }
    }

    @Test
    public void detectsEncryptionOptionAndDirectShellPrompt() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    OutputStream out = socket.getOutputStream();
                    // IAC WILL START_TLS (46) + BusyBox direct shell prompt
                    out.write(new byte[]{(byte) 255, (byte) 251, 46});
                    out.write("BusyBox v1.35.0\r\n/ # ".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 1500, 200);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("TELNET · TLS", result.methodUsed);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Encryption: Supported (ENCRYPT/START_TLS)"));
            assertTrue(result.summary.contains("Interactive shell/CLI prompt detected"));
            String output = result.formatOutput();
            assertTrue(output.contains("BusyBox v1.35.0"));
            assertTrue(output.contains("/ #"));
            assertTrue(output.contains("START_TLS"));
        }
    }

    @Test
    public void handlesIacSubnegotiationCleanly() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    OutputStream out = socket.getOutputStream();
                    // IAC SB TERMINAL-TYPE 01 IAC SE followed by banner
                    out.write(new byte[]{(byte) 255, (byte) 250, 24, 1, (byte) 255, (byte) 240});
                    out.write("Welcome\r\nPassword: ".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 1500, 200);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Password prompt detected"));
            String output = result.formatOutput();
            assertTrue(output.contains("Welcome"));
            assertTrue(output.contains("Password:"));
        }
    }

    @Test
    public void probe_failsGracefullyOnClosedPort() throws Exception {
        int unusedPort;
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            unusedPort = server.getLocalPort();
        }

        TelnetProbe probe = new TelnetProbe(1000, 1000, 200);
        PortProbeResult result = probe.probe("127.0.0.1", unusedPort, "TELNET", null);

        assertFalse(result.success);
        assertEquals(TelnetProbe.PROBE_ID, result.probeName);
        assertNotNull(result.errorMessage);
    }

    @Test
    public void silentServer_wakesUpOnCrLfNudge() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(1500);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    byte[] req = readExactBytes(in, 2);
                    if (req.length == 2 && req[0] == '\r' && req[1] == '\n') {
                        out.write("Router CLI\r\nUsername: ".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    }
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 200, 150);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("TELNET", result.methodUsed);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Login prompt detected"));
            String output = result.formatOutput();
            assertTrue(output.contains("Router CLI"));
            assertTrue(output.contains("Username:"));
        }
    }

    @Test
    public void silentDenonAvrServer_detectedViaReadOnlyQueries() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(2000);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    StringBuilder cmdBuf = new StringBuilder();
                    int b;
                    while ((b = in.read()) != -1) {
                        if (b == '\r') {
                            String cmd = cmdBuf.toString();
                            cmdBuf.setLength(0);
                            if ("PW?".equals(cmd)) {
                                out.write("PWSTANDBY\r".getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                            } else if ("ZM?".equals(cmd)) {
                                out.write("ZMOFF\r".getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                            } else if ("SI?".equals(cmd)) {
                                out.write("SITV\rSVOFF\r".getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                            } else if ("MV?".equals(cmd)) {
                                out.write("MV575\rMVMAX 91\r".getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                                break;
                            }
                        } else if (b != '\n') {
                            cmdBuf.append((char) b);
                        }
                    }
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 150, 120);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("TELNET · AVR", result.methodUsed);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Denon / Marantz AVR Control"));
            assertTrue(result.summary.contains("Power: STANDBY"));
            assertTrue(result.summary.contains("Source: TV"));
            assertTrue(result.summary.contains("Vol: 57.5"));
            String output = result.formatOutput();
            assertTrue(output.contains("PW? -> PWSTANDBY"));
            assertTrue(output.contains("ZM? -> ZMOFF"));
            assertTrue(output.contains("SI? -> SITV / SVOFF"));
            assertTrue(output.contains("MV? -> MV575 / MVMAX 91"));
        }
    }

    @Test
    public void customCommand_sendsCommandAndReturnsResponse() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(1500);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    byte[] req = readExactBytes(in, 8);
                    String received = new String(req, StandardCharsets.UTF_8);
                    if ("STATUS\r\n".equals(received)) {
                        out.write("OK 1.2\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    }
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 200, 150);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", "STATUS");
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            String output = result.formatOutput();
            assertTrue(output.contains("Command sent: STATUS"));
            assertTrue(output.contains("OK 1.2"));
        }
    }

    @Test
    public void completelySilentServer_reportsSilentServiceCleanly() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    Thread.sleep(1500);
                } catch (IOException | InterruptedException ignored) {
                }
            });
            serverThread.start();

            TelnetProbe probe = new TelnetProbe(1500, 150, 120);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "TELNET", null);
            serverThread.interrupt();
            serverThread.join(3000);

            assertTrue("Expected silent service success, error=" + result.errorMessage, result.success);
            assertEquals("TELNET", result.methodUsed);
            assertNotNull(result.summary);
            assertTrue(result.summary.contains("Silent TCP service"));
        }
    }

    private static byte[] readExactBytes(InputStream in, int count) throws IOException {
        byte[] buf = new byte[count];
        int offset = 0;
        while (offset < count) {
            int n = in.read(buf, offset, count - offset);
            if (n < 0) {
                break;
            }
            offset += n;
        }
        return buf;
    }
}
