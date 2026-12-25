package com.av19.netanalyzer.probe;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class HttpHeadersProbe implements PortProbe {

    public static final String PROBE_ID = "http-headers";
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 4000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 2500;
    private static final int MAX_HEADER_LINES = 128;
    private static final int MAX_HEADER_BYTES = 16 * 1024;

    private static final Pattern STATUS_LINE_PATTERN =
            Pattern.compile("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})(?:\\s+.*)?$");

    private static final Set<Integer> HTTP_LIKE_PORTS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            80, 81, 443, 591, 631, 3000, 5000, 5001, 7000, 8000, 8008, 8080, 8081, 8088, 8443, 8880, 8888, 9000, 9090, 9443
    )));

    private static final Set<Integer> HTTPS_LIKE_PORTS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            443, 4443, 5001, 8443, 9443
    )));

    private static final Set<String> HTTP_EXACT_SERVICES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "ipp", "ipps", "www", "www-http", "upnp", "chromecast", "wsdapi"
    )));

    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    public HttpHeadersProbe() {
        this(DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS);
    }

    public HttpHeadersProbe(int connectTimeoutMs, int readTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    @NonNull
    @Override
    public String getId() {
        return PROBE_ID;
    }

    @Override
    public boolean supports(int port, @Nullable String serviceName) {
        return isHttpLike(port, serviceName);
    }

    public static boolean isHttpLike(int port, @Nullable String serviceName) {
        if (serviceName != null) {
            String lower = serviceName.trim().toLowerCase(Locale.ROOT);
            if (lower.contains("http") || HTTP_EXACT_SERVICES.contains(lower)) {
                return true;
            }
        }
        return HTTP_LIKE_PORTS.contains(port);
    }

    public static boolean isLikelyHttps(int port, @Nullable String serviceName) {
        if (serviceName != null) {
            String lower = serviceName.trim().toLowerCase(Locale.ROOT);
            if (lower.contains("https") || lower.contains("ssl") || lower.contains("tls") || "ipps".equals(lower)) {
                return true;
            }
        }
        return HTTPS_LIKE_PORTS.contains(port);
    }

    @NonNull
    public static String normalizePath(@Nullable String path) {
        if (path == null) {
            return "/";
        }
        String sanitized = path.replace("\r", "").replace("\n", "").trim();
        if (sanitized.isEmpty()) {
            return "/";
        }
        if (!sanitized.startsWith("/")) {
            return "/" + sanitized;
        }
        return sanitized;
    }

    @NonNull
    public static String buildBrowserUrl(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String detectedScheme,
            @Nullable String path
    ) {
        String scheme = (detectedScheme != null && !detectedScheme.trim().isEmpty())
                ? detectedScheme.trim().toLowerCase(Locale.ROOT)
                : (isLikelyHttps(port, serviceName) ? "https" : "http");

        String formattedHost = (host.contains(":") && !host.startsWith("["))
                ? "[" + host + "]"
                : host;

        boolean isDefaultPort = ("http".equals(scheme) && port == 80)
                || ("https".equals(scheme) && port == 443);

        StringBuilder url = new StringBuilder();
        url.append(scheme).append("://").append(formattedHost);
        if (!isDefaultPort) {
            url.append(':').append(port);
        }

        String normalizedPath = normalizePath(path);
        if (!"/".equals(normalizedPath)) {
            url.append(normalizedPath);
        }
        return url.toString();
    }

    @NonNull
    @Override
    public PortProbeResult probe(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String path
    ) {
        return probe(host, port, serviceName, path, false);
    }

    @NonNull
    public PortProbeResult probe(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String path,
            boolean useGet
    ) {
        String normalizedPath = normalizePath(path);
        String primaryScheme = isLikelyHttps(port, serviceName) ? "https" : "http";
        String fallbackScheme = "https".equals(primaryScheme) ? "http" : "https";

        AttemptResult primary = executeForScheme(host, port, normalizedPath, primaryScheme, useGet);
        if (primary.success) {
            if ("http".equals(primaryScheme) && shouldRetryWithHttps(primary.statusCode, primary.rawLines)) {
                AttemptResult tlsAttempt = executeForScheme(host, port, normalizedPath, "https", useGet);
                if (tlsAttempt.success) {
                    return toSuccessResult(tlsAttempt);
                }
            }
            return toSuccessResult(primary);
        }

        // Scheme fallback for LAN devices serving HTTP on an HTTPS port or vice versa
        if (primary.shouldTryAlternateScheme) {
            AttemptResult alternate = executeForScheme(host, port, normalizedPath, fallbackScheme, useGet);
            if (alternate.success) {
                return toSuccessResult(alternate);
            }
        }

        String error = primary.errorMessage != null ? primary.errorMessage : "Header request failed";
        return PortProbeResult.failure(PROBE_ID, error);
    }

    private PortProbeResult toSuccessResult(AttemptResult attempt) {
        List<String> lines = new ArrayList<>(attempt.rawLines);
        lines.add("(Request type: " + attempt.requestType + ")");
        return PortProbeResult.success(
                PROBE_ID,
                attempt.requestType,
                attempt.scheme,
                attempt.statusCode,
                attempt.statusLine,
                lines,
                attempt.tlsSummary
        );
    }

    private AttemptResult executeForScheme(
            String host,
            int port,
            String path,
            String scheme,
            boolean useGet
    ) {
        if (useGet) {
            return sendHttpRequest(host, port, path, scheme, "GET");
        }

        AttemptResult headAttempt = sendHttpRequest(host, port, path, scheme, "HEAD");
        if (headAttempt.success && !shouldFallbackFromHead(headAttempt.statusCode)) {
            return headAttempt;
        }

        // If TLS handshake itself failed on HTTPS port, don't waste a second TLS attempt before trying HTTP
        if (headAttempt.tlsHandshakeFailed) {
            return headAttempt;
        }

        AttemptResult getAttempt = sendHttpRequest(host, port, path, scheme, "GET");
        if (getAttempt.success) {
            return getAttempt;
        }
        return headAttempt.success ? headAttempt : getAttempt;
    }

    private static boolean shouldFallbackFromHead(@Nullable Integer statusCode) {
        if (statusCode == null) {
            return true;
        }
        return statusCode == 405 || statusCode == 501 || statusCode == 400;
    }

    private static boolean shouldRetryWithHttps(@Nullable Integer statusCode, List<String> lines) {
        if (statusCode == null || statusCode != 400) {
            return false;
        }
        for (String line : lines) {
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.contains("https") || lower.contains("tls") || lower.contains("ssl")) {
                return true;
            }
        }
        return false;
    }

    private AttemptResult sendHttpRequest(
            String host,
            int port,
            String path,
            String scheme,
            String method
    ) {
        boolean useTls = "https".equals(scheme);
        Socket rawSocket = null;
        Socket activeSocket = null;
        try {
            rawSocket = new Socket();
            rawSocket.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            rawSocket.setSoTimeout(readTimeoutMs);

            String tlsSummary = null;
            if (useTls) {
                SSLSocketFactory factory = createDiagnosticSslSocketFactory();
                SSLSocket sslSocket = (SSLSocket) factory.createSocket(rawSocket, host, port, true);
                sslSocket.setSoTimeout(readTimeoutMs);
                try {
                    sslSocket.startHandshake();
                } catch (SSLException sslEx) {
                    closeQuietly(sslSocket);
                    return AttemptResult.failure(
                            scheme,
                            method,
                            "TLS handshake failed: " + safeMessage(sslEx),
                            true,
                            true
                    );
                }
                tlsSummary = extractTlsSummary(sslSocket.getSession());
                activeSocket = sslSocket;
            } else {
                activeSocket = rawSocket;
            }

            String hostHeader = formatHostHeader(host, port, scheme);
            String request = method + " " + path + " HTTP/1.1\r\n"
                    + "Host: " + hostHeader + "\r\n"
                    + "User-Agent: NetAnalyzer\r\n"
                    + "Accept: */*\r\n"
                    + "Connection: close\r\n"
                    + "\r\n";

            OutputStream out = activeSocket.getOutputStream();
            out.write(request.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();

            List<String> lines = readHeaderLines(activeSocket.getInputStream());
            if (lines.isEmpty()) {
                return AttemptResult.failure(scheme, method, "Empty response", true, false);
            }

            String statusLine = lines.get(0);
            Matcher matcher = STATUS_LINE_PATTERN.matcher(statusLine);
            if (!matcher.matches()) {
                return AttemptResult.failure(
                        scheme,
                        method,
                        "Non-HTTP response: " + statusLine,
                        true,
                        false
                );
            }

            int statusCode = Integer.parseInt(matcher.group(1));
            return AttemptResult.success(scheme, method, statusCode, statusLine, lines, tlsSummary);
        } catch (IOException e) {
            return AttemptResult.failure(
                    scheme,
                    method,
                    safeMessage(e),
                    true,
                    false
            );
        } catch (Exception e) {
            return AttemptResult.failure(
                    scheme,
                    method,
                    safeMessage(e),
                    false,
                    false
            );
        } finally {
            if (activeSocket != null) {
                closeQuietly(activeSocket);
            } else if (rawSocket != null) {
                closeQuietly(rawSocket);
            }
        }
    }

    private static List<String> readHeaderLines(InputStream in) throws IOException {
        List<String> lines = new ArrayList<>();
        StringBuilder lineBuf = new StringBuilder();
        int totalBytes = 0;

        while (lines.size() < MAX_HEADER_LINES && totalBytes < MAX_HEADER_BYTES) {
            int b = in.read();
            if (b == -1) {
                if (lineBuf.length() > 0) {
                    lines.add(lineBuf.toString());
                }
                break;
            }
            totalBytes++;
            if (b == '\r') {
                continue;
            }
            if (b == '\n') {
                if (lineBuf.length() == 0) {
                    // End of HTTP headers
                    break;
                }
                lines.add(lineBuf.toString());
                lineBuf.setLength(0);
            } else {
                lineBuf.append((char) (b & 0xFF));
            }
        }
        return lines;
    }

    private static String formatHostHeader(String host, int port, String scheme) {
        String formattedHost = (host.contains(":") && !host.startsWith("["))
                ? "[" + host + "]"
                : host;
        boolean defaultPort = ("http".equals(scheme) && port == 80)
                || ("https".equals(scheme) && port == 443);
        return defaultPort ? formattedHost : formattedHost + ":" + port;
    }

    /**
     * Locally-scoped SSLContext for inspecting LAN services that commonly use self-signed
     * or IP-mismatched certificates. Does not modify global SSL/TLS defaults.
     */
    private static SSLSocketFactory createDiagnosticSslSocketFactory() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
                new X509TrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0];
                    }
                }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustAll, new SecureRandom());
        return context.getSocketFactory();
    }

    @Nullable
    private static String extractTlsSummary(@Nullable SSLSession session) {
        if (session == null) {
            return null;
        }
        try {
            Certificate[] certs = session.getPeerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate x509 = (X509Certificate) certs[0];
                String subject = x509.getSubjectX500Principal() != null
                        ? x509.getSubjectX500Principal().getName()
                        : null;
                String issuer = x509.getIssuerX500Principal() != null
                        ? x509.getIssuerX500Principal().getName()
                        : null;
                StringBuilder sb = new StringBuilder();
                if (subject != null && !subject.isEmpty()) {
                    sb.append("Subject: ").append(subject);
                }
                if (issuer != null && !issuer.isEmpty()) {
                    if (sb.length() > 0) sb.append('\n');
                    sb.append("Issuer: ").append(issuer);
                }
                return sb.length() > 0 ? sb.toString() : null;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static String safeMessage(Throwable t) {
        String msg = t.getMessage();
        if (msg == null || msg.trim().isEmpty()) {
            return t.getClass().getSimpleName();
        }
        return msg.trim();
    }

    private static void closeQuietly(@Nullable Socket socket) {
        if (socket == null) return;
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    private static final class AttemptResult {
        final boolean success;
        final String scheme;
        final String requestType;
        @Nullable
        final Integer statusCode;
        @Nullable
        final String statusLine;
        final List<String> rawLines;
        @Nullable
        final String tlsSummary;
        @Nullable
        final String errorMessage;
        final boolean shouldTryAlternateScheme;
        final boolean tlsHandshakeFailed;

        private AttemptResult(
                boolean success,
                String scheme,
                String requestType,
                @Nullable Integer statusCode,
                @Nullable String statusLine,
                List<String> rawLines,
                @Nullable String tlsSummary,
                @Nullable String errorMessage,
                boolean shouldTryAlternateScheme,
                boolean tlsHandshakeFailed
        ) {
            this.success = success;
            this.scheme = scheme;
            this.requestType = requestType;
            this.statusCode = statusCode;
            this.statusLine = statusLine;
            this.rawLines = rawLines;
            this.tlsSummary = tlsSummary;
            this.errorMessage = errorMessage;
            this.shouldTryAlternateScheme = shouldTryAlternateScheme;
            this.tlsHandshakeFailed = tlsHandshakeFailed;
        }

        static AttemptResult success(
                String scheme,
                String requestType,
                int statusCode,
                String statusLine,
                List<String> rawLines,
                @Nullable String tlsSummary
        ) {
            return new AttemptResult(
                    true, scheme, requestType, statusCode, statusLine, rawLines, tlsSummary, null, false, false
            );
        }

        static AttemptResult failure(
                String scheme,
                String requestType,
                String errorMessage,
                boolean shouldTryAlternateScheme,
                boolean tlsHandshakeFailed
        ) {
            return new AttemptResult(
                    false, scheme, requestType, null, null, Collections.emptyList(), null,
                    errorMessage, shouldTryAlternateScheme, tlsHandshakeFailed
            );
        }
    }
}
