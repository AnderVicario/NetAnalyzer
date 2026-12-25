package com.av19.netanalyzer.probe;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class SshAuthMethodsProbeTest {

    @Test
    public void supports_identifiesSshPortsAndServiceNames() {
        SshAuthMethodsProbe probe = new SshAuthMethodsProbe();
        assertTrue(probe.supports(22, "SSH"));
        assertTrue(probe.supports(22, null));
        assertTrue(probe.supports(2222, "UNKNOWN"));
        assertTrue(probe.supports(2022, "SSH"));
        assertTrue(probe.supports(2022, "sftp"));
        assertTrue(probe.supports(2022, "openssh"));
        assertTrue(probe.supports(2022, "ssh-alt"));
        assertTrue(probe.supports(2022, "dropbear-ssh"));

        PortProbe registered = PortProbeRegistry.findProbe(22, "SSH");
        assertNotNull(registered);
        assertEquals(SshAuthMethodsProbe.PROBE_ID, registered.getId());

        assertFalse(probe.supports(80, "HTTP"));
        assertFalse(probe.supports(443, "HTTPS"));
        assertFalse(probe.supports(445, "MICROSOFT-DS"));
    }

    @Test
    public void resolveUsername_usesProvidedOrGeneratesFiveLowercaseLetters() {
        assertEquals("admin", SshAuthMethodsProbe.resolveUsername("  admin  "));
        assertEquals("alice", SshAuthMethodsProbe.resolveUsername("alice\r\n"));

        String generated1 = SshAuthMethodsProbe.resolveUsername(null);
        String generated2 = SshAuthMethodsProbe.resolveUsername("   ");
        assertTrue("Expected 5 lowercase letters, got: " + generated1, generated1.matches("[a-z]{5}"));
        assertTrue("Expected 5 lowercase letters, got: " + generated2, generated2.matches("[a-z]{5}"));
    }

    @Test
    public void parseAuthMethods_handlesLoggerAndExceptionFormats() {
        assertEquals(
                Arrays.asList("publickey", "password"),
                SshAuthMethodsProbe.parseAuthMethodsFromLogLine("Authentications that can continue: publickey,password")
        );
        assertEquals(
                Arrays.asList("publickey", "keyboard-interactive", "password"),
                SshAuthMethodsProbe.parseAuthMethodsFromLogLine(
                        "INFO: Authentications that can continue: publickey, keyboard-interactive, password, publickey"
                )
        );
        assertTrue(SshAuthMethodsProbe.parseAuthMethodsFromLogLine("Connecting to 192.168.1.1 port 22").isEmpty());
        assertTrue(SshAuthMethodsProbe.parseAuthMethodsFromLogLine(null).isEmpty());

        assertEquals(
                Arrays.asList("publickey", "password"),
                SshAuthMethodsProbe.parseAuthMethodsFromException("Auth fail for methods 'publickey,password'")
        );
        assertTrue(SshAuthMethodsProbe.parseAuthMethodsFromException("Connection refused").isEmpty());
    }

    @Test
    public void formatOutputLines_includesServerUserMethodsAndOptionalBanner() {
        List<String> lines = SshAuthMethodsProbe.formatOutputLines(
                "SSH-2.0-OpenSSH_9.6",
                "abcde",
                Arrays.asList("publickey", "password"),
                "This is a private system.\nAuthorized use only."
        );
        assertEquals("Server: SSH-2.0-OpenSSH_9.6", lines.get(0));
        assertEquals("User probed: abcde", lines.get(1));
        assertEquals("Supported authentication methods:", lines.get(2));
        assertEquals("  - publickey", lines.get(3));
        assertEquals("  - password", lines.get(4));
        assertEquals("Banner:", lines.get(5));
        assertEquals("  This is a private system.", lines.get(6));
        assertEquals("  Authorized use only.", lines.get(7));

        List<String> noBanner = SshAuthMethodsProbe.formatOutputLines(
                null,
                "user1",
                Collections.emptyList(),
                "   "
        );
        assertEquals("User probed: user1", noBanner.get(0));
        assertEquals("Supported authentication methods:", noBanner.get(1));
        assertEquals("  (none reported)", noBanner.get(2));
        assertEquals(3, noBanner.size());
    }

    @Test
    public void probe_failsGracefullyOnNonSshBannerServer() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    OutputStream out = socket.getOutputStream();
                    out.write("NOT-SSH\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (IOException ignored) {
                }
            });
            serverThread.start();

            SshAuthMethodsProbe probe = new SshAuthMethodsProbe(1500, 1500);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "SSH", "testuser");
            serverThread.join(3000);

            assertFalse(result.success);
            assertEquals(SshAuthMethodsProbe.PROBE_ID, result.probeName);
            assertNotNull(result.errorMessage);
            assertFalse(result.errorMessage.trim().isEmpty());
        }
    }

    @Test
    public void probe_failsGracefullyOnClosedPort() throws Exception {
        int unusedPort;
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            unusedPort = server.getLocalPort();
        }

        SshAuthMethodsProbe probe = new SshAuthMethodsProbe(1000, 1000);
        PortProbeResult result = probe.probe("127.0.0.1", unusedPort, "SSH", null);

        assertFalse(result.success);
        assertEquals(SshAuthMethodsProbe.PROBE_ID, result.probeName);
        assertNotNull(result.errorMessage);
    }
}
