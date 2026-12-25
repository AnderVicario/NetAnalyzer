package com.av19.netanalyzer.probe;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class HttpHeadersProbeTest {

    @Test
    public void headSuccess_returnsHeadersAndHeadRequestType() throws Exception {
        List<String> receivedMethods = Collections.synchronizedList(new ArrayList<>());
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> handleSingleRequest(server, receivedMethods, method ->
                    "HTTP/1.1 200 OK\r\n"
                            + "Server: TestServer/1.0\r\n"
                            + "Content-Type: text/html\r\n"
                            + "Connection: close\r\n"
                            + "\r\n"));
            serverThread.start();

            HttpHeadersProbe probe = new HttpHeadersProbe(1500, 1500);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "HTTP", "/");
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("HEAD", result.methodUsed);
            assertEquals("http", result.scheme);
            assertEquals(Integer.valueOf(200), result.statusCode);
            assertEquals("HTTP/1.1 200 OK", result.statusLine);
            assertTrue(result.rawLines.contains("Server: TestServer/1.0"));
            assertTrue(result.rawLines.contains("(Request type: HEAD)"));
            assertEquals(Collections.singletonList("HEAD"), receivedMethods);
        }
    }

    @Test
    public void headReturns405_fallsBackToGetWithoutHangingOnBody() throws Exception {
        List<String> receivedMethods = Collections.synchronizedList(new ArrayList<>());
        AtomicInteger counter = new AtomicInteger(0);

        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                while (counter.get() < 2) {
                    handleSingleRequest(server, receivedMethods, method -> {
                        counter.incrementAndGet();
                        if ("HEAD".equals(method)) {
                            return "HTTP/1.1 405 Method Not Allowed\r\n"
                                    + "Allow: GET\r\n"
                                    + "Connection: close\r\n"
                                    + "\r\n";
                        }
                        // Large body that should not be read completely by the probe
                        StringBuilder body = new StringBuilder();
                        for (int i = 0; i < 4096; i++) {
                            body.append('A');
                        }
                        return "HTTP/1.1 200 OK\r\n"
                                + "Server: GetOnly/2.0\r\n"
                                + "Content-Length: " + body.length() + "\r\n"
                                + "Connection: close\r\n"
                                + "\r\n"
                                + body;
                    });
                }
            });
            serverThread.start();

            HttpHeadersProbe probe = new HttpHeadersProbe(1500, 1500);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "HTTP", "/status");
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("GET", result.methodUsed);
            assertEquals(Integer.valueOf(200), result.statusCode);
            assertTrue(result.rawLines.contains("Server: GetOnly/2.0"));
            assertTrue(result.rawLines.contains("(Request type: GET)"));
            assertFalse(result.formatOutput().contains("AAAA"));
            assertEquals(2, receivedMethods.size());
            assertEquals("HEAD", receivedMethods.get(0));
            assertEquals("GET", receivedMethods.get(1));
        }
    }

    @Test
    public void headClosesConnection_fallsBackToGet() throws Exception {
        List<String> receivedMethods = Collections.synchronizedList(new ArrayList<>());
        AtomicInteger counter = new AtomicInteger(0);

        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                while (counter.get() < 2) {
                    handleSingleRequest(server, receivedMethods, method -> {
                        counter.incrementAndGet();
                        if ("HEAD".equals(method)) {
                            return null; // Close immediately without response
                        }
                        return "HTTP/1.1 302 Found\r\n"
                                + "Location: /login\r\n"
                                + "Connection: close\r\n"
                                + "\r\n";
                    });
                }
            });
            serverThread.start();

            HttpHeadersProbe probe = new HttpHeadersProbe(1500, 1500);
            PortProbeResult result = probe.probe("127.0.0.1", server.getLocalPort(), "HTTP", "/");
            serverThread.join(3000);

            assertTrue("Expected probe success, error=" + result.errorMessage, result.success);
            assertEquals("GET", result.methodUsed);
            assertEquals(Integer.valueOf(302), result.statusCode);
            assertTrue(result.rawLines.contains("Location: /login"));
            assertTrue(result.rawLines.contains("(Request type: GET)"));
        }
    }

    @Test
    public void normalizePath_and_buildBrowserUrl_handleSchemesPortsAndIpv6() {
        assertEquals("/", HttpHeadersProbe.normalizePath(null));
        assertEquals("/", HttpHeadersProbe.normalizePath("   "));
        assertEquals("/admin", HttpHeadersProbe.normalizePath("admin"));
        String sanitized = HttpHeadersProbe.normalizePath("/test\r\nInjected: 1");
        assertEquals("/testInjected: 1", sanitized);
        assertFalse(sanitized.contains("\r"));
        assertFalse(sanitized.contains("\n"));

        assertEquals("http://192.168.1.1", HttpHeadersProbe.buildBrowserUrl("192.168.1.1", 80, "HTTP", null, "/"));
        assertEquals("https://192.168.1.1", HttpHeadersProbe.buildBrowserUrl("192.168.1.1", 443, "HTTPS", null, "/"));
        assertEquals("http://192.168.1.1:8080/ui", HttpHeadersProbe.buildBrowserUrl("192.168.1.1", 8080, "HTTP-PROXY", null, "ui"));
        assertEquals("https://192.168.1.1:8443", HttpHeadersProbe.buildBrowserUrl("192.168.1.1", 8443, "HTTPS-ALT", null, "/"));
        assertEquals("https://192.168.1.1:8080", HttpHeadersProbe.buildBrowserUrl("192.168.1.1", 8080, "HTTP-PROXY", "https", "/"));
        assertEquals("http://[fe80::1]:8080/status", HttpHeadersProbe.buildBrowserUrl("fe80::1", 8080, "HTTP", null, "/status"));
    }

    @Test
    public void supports_identifiesHttpVariantsAndRejectsNonHttpPorts() {
        HttpHeadersProbe probe = new HttpHeadersProbe();
        assertTrue(probe.supports(80, "HTTP"));
        assertTrue(probe.supports(443, "HTTPS"));
        assertTrue(probe.supports(8080, "HTTP-PROXY"));
        assertTrue(probe.supports(8443, "HTTPS-ALT"));
        assertTrue(probe.supports(631, "IPP"));
        assertTrue(probe.supports(12345, "HTTP-ALT"));
        assertNotNull(PortProbeRegistry.findProbe(8080, "HTTP-PROXY"));

        assertFalse(probe.supports(22, "SSH"));
        assertFalse(probe.supports(53, "DOMAIN"));
        assertFalse(probe.supports(445, "MICROSOFT-DS"));
        assertFalse(probe.supports(3306, "MYSQL"));
    }

    private interface ResponseBuilder {
        String build(String method);
    }

    private static void handleSingleRequest(ServerSocket server, List<String> receivedMethods, ResponseBuilder builder) {
        try (Socket socket = server.accept()) {
            socket.setSoTimeout(1500);
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
            String requestLine = reader.readLine();
            if (requestLine == null) {
                return;
            }
            String method = requestLine.split(" ")[0];
            receivedMethods.add(method);

            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                // Consume request headers
            }

            String response = builder.build(method);
            if (response != null) {
                OutputStream out = socket.getOutputStream();
                out.write(response.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }
}
