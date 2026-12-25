package com.av19.netanalyzer.probe;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class TelnetProbe implements PortProbe {

    public static final String PROBE_ID = "telnet-banner";

    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 2500;
    private static final int DEFAULT_READ_TIMEOUT_MS = 800;
    private static final int DEFAULT_IDLE_READ_TIMEOUT_MS = 350;
    private static final int NUDGE_TIMEOUT_MS = 450;
    private static final int AVR_QUERY_TIMEOUT_MS = 300;
    private static final int MAX_BYTES = 4096;
    private static final long MAX_DURATION_MS = 3500L;

    // RFC 854 Telnet command bytes
    private static final int IAC = 255;
    private static final int DONT = 254;
    private static final int DO = 253;
    private static final int WONT = 252;
    private static final int WILL = 251;
    private static final int SB = 250;
    private static final int SE = 240;

    // Common encryption-related options
    private static final int OPT_ENCRYPT = 38;
    private static final int OPT_START_TLS = 46;

    private static final Pattern ANSI_CSI_PATTERN =
            Pattern.compile("\\u001B\\[[0-9;?]*[ -/]*[@-~]");
    private static final Pattern ANSI_ESC_PATTERN =
            Pattern.compile("\\u001B[@-Z\\\\-_]");
    private static final Pattern CONTROL_CHARS_PATTERN =
            Pattern.compile("[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]");
    private static final Pattern DENON_POWER_PATTERN =
            Pattern.compile("^PW(ON|STANDBY)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern DENON_ZONE_PATTERN =
            Pattern.compile("^ZM(ON|OFF)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern DENON_SOURCE_PATTERN =
            Pattern.compile("^SI(.+)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern DENON_VOLUME_PATTERN =
            Pattern.compile("^MV(\\d{2,3})$", Pattern.CASE_INSENSITIVE);

    private static final Map<Integer, String> OPTION_NAMES;

    static {
        Map<Integer, String> names = new HashMap<>();
        names.put(0, "BINARY");
        names.put(1, "ECHO");
        names.put(3, "SUPPRESS-GO-AHEAD");
        names.put(5, "STATUS");
        names.put(6, "TIMING-MARK");
        names.put(24, "TERMINAL-TYPE");
        names.put(31, "NAWS");
        names.put(32, "TERMINAL-SPEED");
        names.put(33, "REMOTE-FLOW-CONTROL");
        names.put(34, "LINEMODE");
        names.put(35, "X-DISPLAY-LOCATION");
        names.put(36, "ENVIRON");
        names.put(37, "AUTHENTICATION");
        names.put(OPT_ENCRYPT, "ENCRYPT");
        names.put(39, "NEW-ENVIRON");
        names.put(42, "CHARSET");
        names.put(OPT_START_TLS, "START_TLS");
        OPTION_NAMES = Collections.unmodifiableMap(names);
    }

    private enum ParseState {
        DATA,
        IAC_CMD,
        IAC_OPT,
        IAC_SB,
        IAC_SB_IAC
    }

    private static final class TelnetSessionState {
        final ByteArrayOutputStream textBuf = new ByteArrayOutputStream();
        final ByteArrayOutputStream replyBuf = new ByteArrayOutputStream();
        final Set<Integer> serverWillOptions = new LinkedHashSet<>();
        final Set<Integer> serverDoOptions = new LinkedHashSet<>();
        final Set<Integer> repliedWontOptions = new LinkedHashSet<>();
        final Set<Integer> repliedDontOptions = new LinkedHashSet<>();
        ParseState parseState = ParseState.DATA;
        int pendingCmd = 0;
        int totalReadBytes = 0;

        boolean hasOptions() {
            return !serverWillOptions.isEmpty() || !serverDoOptions.isEmpty();
        }

        boolean supportsEncryption() {
            return serverWillOptions.contains(OPT_ENCRYPT)
                    || serverDoOptions.contains(OPT_ENCRYPT)
                    || serverWillOptions.contains(OPT_START_TLS)
                    || serverDoOptions.contains(OPT_START_TLS);
        }

        void resetText() {
            textBuf.reset();
        }

        String getCleanedText() {
            return cleanBannerText(textBuf.toByteArray());
        }
    }

    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final int idleReadTimeoutMs;

    public TelnetProbe() {
        this(DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS, DEFAULT_IDLE_READ_TIMEOUT_MS);
    }

    public TelnetProbe(int connectTimeoutMs, int readTimeoutMs, int idleReadTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
        this.idleReadTimeoutMs = idleReadTimeoutMs;
    }

    @NonNull
    @Override
    public String getId() {
        return PROBE_ID;
    }

    @Override
    public boolean supports(int port, @Nullable String serviceName) {
        if (port == 23 || port == 2323) {
            return true;
        }
        if (serviceName != null) {
            String lower = serviceName.trim().toLowerCase(Locale.ROOT);
            return "telnet".equals(lower);
        }
        return false;
    }

    @NonNull
    @Override
    public PortProbeResult probe(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String param
    ) {
        String customCommand = sanitizeCommand(param);
        Socket socket = null;
        try {
            socket = new Socket();
            socket.connect(new InetSocketAddress(host, port), connectTimeoutMs);

            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TelnetSessionState state = new TelnetSessionState();
            long deadlineMs = System.currentTimeMillis() + MAX_DURATION_MS;
            int nudgeTimeoutMs = Math.min(readTimeoutMs, NUDGE_TIMEOUT_MS);

            // Custom command mode
            if (customCommand != null) {
                readIntoState(socket, in, out, state, Math.min(idleReadTimeoutMs, readTimeoutMs), idleReadTimeoutMs, deadlineMs);
                state.resetText();

                out.write((customCommand + "\r\n").getBytes(StandardCharsets.UTF_8));
                out.flush();

                long cmdDeadline = Math.max(deadlineMs, System.currentTimeMillis() + 1500L);
                readIntoState(socket, in, out, state, Math.max(nudgeTimeoutMs, idleReadTimeoutMs), idleReadTimeoutMs, cmdDeadline);

                String response = state.getCleanedText();
                boolean supportsEncryption = state.supportsEncryption();
                List<String> lines = new ArrayList<>();
                lines.add("Command sent: " + customCommand);
                lines.add("Response:");
                if (response.isEmpty()) {
                    lines.add("  (No response received)");
                } else {
                    for (String line : response.split("\n", -1)) {
                        lines.add("  " + line);
                    }
                }
                appendOptionsLines(lines, state.serverWillOptions, state.serverDoOptions);
                String transportLine = supportsEncryption
                        ? "Encryption: Supported (ENCRYPT/START_TLS)"
                        : "Transport: Plaintext (unencrypted)";
                String summary = transportLine + "\nCommand: " + (response.isEmpty() ? "No response" : "Response received");
                String badgeMethod = supportsEncryption ? "TELNET · TLS" : "TELNET";
                return PortProbeResult.success(PROBE_ID, badgeMethod, null, null, null, lines, summary);
            }

            // Phase 1: Passive wait for unsolicited banner / IAC negotiation
            readIntoState(socket, in, out, state, readTimeoutMs, idleReadTimeoutMs, deadlineMs);
            String cleanedBanner = state.getCleanedText();
            if (!cleanedBanner.isEmpty() || state.hasOptions()) {
                return buildStandardResult(state, cleanedBanner);
            }

            // Phase 2: Generic CRLF wake-up nudge
            out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            readIntoState(socket, in, out, state, nudgeTimeoutMs, idleReadTimeoutMs, deadlineMs);
            cleanedBanner = state.getCleanedText();
            if (!cleanedBanner.isEmpty() || state.hasOptions()) {
                return buildStandardResult(state, cleanedBanner);
            }

            // Phase 3: Denon / Marantz AVR Control Protocol read-only probe
            out.write("PW?\r".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            readIntoState(socket, in, out, state, nudgeTimeoutMs, Math.min(idleReadTimeoutMs, AVR_QUERY_TIMEOUT_MS), deadlineMs);
            String pwResponse = state.getCleanedText();
            if (isDenonPowerResponse(pwResponse)) {
                Map<String, String> avrResponses = new LinkedHashMap<>();
                avrResponses.put("PW?", pwResponse);

                int avrReadMs = Math.min(idleReadTimeoutMs, AVR_QUERY_TIMEOUT_MS);
                String[] extraQueries = {"ZM?", "SI?", "MV?"};
                for (String query : extraQueries) {
                    if (System.currentTimeMillis() >= deadlineMs || state.totalReadBytes >= MAX_BYTES) {
                        break;
                    }
                    state.resetText();
                    out.write((query + "\r").getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    readIntoState(socket, in, out, state, avrReadMs, avrReadMs, deadlineMs);
                    String reply = state.getCleanedText();
                    if (!reply.isEmpty()) {
                        avrResponses.put(query, reply);
                    }
                }
                return buildDenonAvrResult(avrResponses);
            }

            if (!pwResponse.isEmpty()) {
                return buildStandardResult(state, pwResponse);
            }

            // Phase 4: TCP connected cleanly but service stays completely silent
            List<String> silentLines = new ArrayList<>();
            silentLines.add("Connected to port " + port + ", but no unsolicited banner was received.");
            silentLines.add("The service also stayed silent after sending CRLF and PW?.");
            silentLines.add("Tip: enter a protocol command above to query it interactively.");
            String silentSummary = "Transport: Plaintext (unencrypted)\nPrompt: Silent TCP service (no unsolicited banner)";
            return PortProbeResult.success(PROBE_ID, "TELNET", null, null, null, silentLines, silentSummary);
        } catch (IOException e) {
            return PortProbeResult.failure(PROBE_ID, safeMessage(e));
        } finally {
            closeQuietly(socket);
        }
    }

    private static PortProbeResult buildStandardResult(TelnetSessionState state, String cleanedBanner) {
        boolean supportsEncryption = state.supportsEncryption();
        String summary = buildSummary(supportsEncryption, cleanedBanner);
        List<String> outputLines = formatOutputLines(cleanedBanner, state.serverWillOptions, state.serverDoOptions);
        String badgeMethod = supportsEncryption ? "TELNET · TLS" : "TELNET";
        return PortProbeResult.success(
                PROBE_ID,
                badgeMethod,
                null,
                null,
                null,
                outputLines,
                summary
        );
    }

    private static PortProbeResult buildDenonAvrResult(Map<String, String> avrResponses) {
        String power = null;
        String zone = null;
        String source = null;
        String volume = null;

        List<String> rawLines = new ArrayList<>();
        rawLines.add("Detected protocol: Denon / Marantz AVR Control");
        rawLines.add("Read-only queries:");

        for (Map.Entry<String, String> entry : avrResponses.entrySet()) {
            String cmd = entry.getKey();
            String reply = entry.getValue();
            String[] replyLines = reply.split("\n");
            for (String line : replyLines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;

                Matcher pwMatcher = DENON_POWER_PATTERN.matcher(trimmed);
                if (power == null && pwMatcher.find()) {
                    power = pwMatcher.group(1).toUpperCase(Locale.ROOT);
                }
                Matcher zmMatcher = DENON_ZONE_PATTERN.matcher(trimmed);
                if (zone == null && zmMatcher.find()) {
                    zone = zmMatcher.group(1).toUpperCase(Locale.ROOT);
                }
                Matcher siMatcher = DENON_SOURCE_PATTERN.matcher(trimmed);
                if (source == null && siMatcher.matches()) {
                    source = siMatcher.group(1).trim();
                }
                Matcher mvMatcher = DENON_VOLUME_PATTERN.matcher(trimmed);
                if (volume == null && mvMatcher.matches()) {
                    volume = formatDenonVolume(mvMatcher.group(1));
                }
            }
            rawLines.add("  " + cmd + " -> " + reply.replace("\n", " / "));
        }

        List<String> statusParts = new ArrayList<>();
        if (power != null) statusParts.add("Power: " + power);
        if (zone != null) statusParts.add("Zone: " + zone);
        if (source != null) statusParts.add("Source: " + source);
        if (volume != null) statusParts.add("Vol: " + volume);

        StringBuilder summary = new StringBuilder();
        summary.append("Protocol: Denon / Marantz AVR Control (plaintext)");
        if (!statusParts.isEmpty()) {
            summary.append('\n');
            for (int i = 0; i < statusParts.size(); i++) {
                if (i > 0) summary.append(" · ");
                summary.append(statusParts.get(i));
            }
        }

        return PortProbeResult.success(
                PROBE_ID,
                "TELNET · AVR",
                null,
                null,
                null,
                rawLines,
                summary.toString()
        );
    }

    private static boolean isDenonPowerResponse(@Nullable String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        for (String line : text.split("\n")) {
            if (DENON_POWER_PATTERN.matcher(line.trim()).find()) {
                return true;
            }
        }
        return false;
    }

    private static String formatDenonVolume(String rawDigits) {
        if (rawDigits.length() == 3) {
            return rawDigits.substring(0, 2) + "." + rawDigits.substring(2);
        }
        return rawDigits;
    }

    private static void readIntoState(
            Socket socket,
            InputStream in,
            OutputStream out,
            TelnetSessionState state,
            int firstReadTimeoutMs,
            int maxIdleTimeoutMs,
            long deadlineMs
    ) throws IOException {
        boolean gotAnyInPhase = false;
        byte[] chunk = new byte[512];

        while (state.totalReadBytes < MAX_BYTES && System.currentTimeMillis() < deadlineMs) {
            long remainingMs = deadlineMs - System.currentTimeMillis();
            int timeoutMs = gotAnyInPhase ? maxIdleTimeoutMs : firstReadTimeoutMs;
            timeoutMs = (int) Math.max(50L, Math.min(timeoutMs, remainingMs));
            socket.setSoTimeout(timeoutMs);

            int n;
            try {
                n = in.read(chunk);
            } catch (SocketTimeoutException timeoutEx) {
                break;
            }
            if (n < 0) {
                break;
            }
            if (n == 0) {
                continue;
            }

            gotAnyInPhase = true;
            state.totalReadBytes += n;
            state.replyBuf.reset();

            for (int i = 0; i < n; i++) {
                int b = chunk[i] & 0xFF;
                switch (state.parseState) {
                    case DATA:
                        if (b == IAC) {
                            state.parseState = ParseState.IAC_CMD;
                        } else {
                            state.textBuf.write(b);
                        }
                        break;
                    case IAC_CMD:
                        if (b == IAC) {
                            state.textBuf.write(IAC);
                            state.parseState = ParseState.DATA;
                        } else if (b == DO || b == DONT || b == WILL || b == WONT) {
                            state.pendingCmd = b;
                            state.parseState = ParseState.IAC_OPT;
                        } else if (b == SB) {
                            state.parseState = ParseState.IAC_SB;
                        } else {
                            state.parseState = ParseState.DATA;
                        }
                        break;
                    case IAC_OPT:
                        if (state.pendingCmd == DO) {
                            state.serverDoOptions.add(b);
                            if (state.repliedWontOptions.add(b)) {
                                state.replyBuf.write(IAC);
                                state.replyBuf.write(WONT);
                                state.replyBuf.write(b);
                            }
                        } else if (state.pendingCmd == WILL) {
                            state.serverWillOptions.add(b);
                            if (state.repliedDontOptions.add(b)) {
                                state.replyBuf.write(IAC);
                                state.replyBuf.write(DONT);
                                state.replyBuf.write(b);
                            }
                        }
                        state.parseState = ParseState.DATA;
                        break;
                    case IAC_SB:
                        if (b == IAC) {
                            state.parseState = ParseState.IAC_SB_IAC;
                        }
                        break;
                    case IAC_SB_IAC:
                        if (b == SE) {
                            state.parseState = ParseState.DATA;
                        } else if (b != IAC) {
                            state.parseState = ParseState.IAC_SB;
                        }
                        break;
                }
            }

            if (state.replyBuf.size() > 0) {
                out.write(state.replyBuf.toByteArray());
                out.flush();
            }
        }
    }

    @Nullable
    private static String sanitizeCommand(@Nullable String raw) {
        if (raw == null) {
            return null;
        }
        String sanitized = raw.replace("\r", "").replace("\n", "").trim();
        return sanitized.isEmpty() ? null : sanitized;
    }

    @NonNull
    public static String cleanBannerText(@NonNull byte[] rawBytes) {
        if (rawBytes.length == 0) {
            return "";
        }
        String text = new String(rawBytes, StandardCharsets.UTF_8);
        text = ANSI_CSI_PATTERN.matcher(text).replaceAll("");
        text = ANSI_ESC_PATTERN.matcher(text).replaceAll("");
        text = text.replace("\r\n", "\n").replace('\r', '\n');
        text = CONTROL_CHARS_PATTERN.matcher(text).replaceAll("");

        String[] lines = text.split("\n", -1);
        int start = 0;
        int end = lines.length - 1;
        while (start <= end && lines[start].trim().isEmpty()) {
            start++;
        }
        while (end >= start && lines[end].trim().isEmpty()) {
            end--;
        }
        if (start > end) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = start; i <= end; i++) {
            if (i > start) {
                sb.append('\n');
            }
            sb.append(lines[i]);
        }
        return sb.toString();
    }

    @NonNull
    public static String formatOptionName(int optionCode) {
        String name = OPTION_NAMES.get(optionCode);
        return name != null ? name : "OPT-" + optionCode;
    }

    @NonNull
    private static String buildSummary(boolean supportsEncryption, @NonNull String cleanedBanner) {
        String transportLine = supportsEncryption
                ? "Encryption: Supported (ENCRYPT/START_TLS)"
                : "Transport: Plaintext (unencrypted)";
        String promptLine = "Prompt: " + detectPromptDescription(cleanedBanner);
        return transportLine + "\n" + promptLine;
    }

    @NonNull
    private static String detectPromptDescription(@NonNull String cleanedBanner) {
        if (cleanedBanner.isEmpty()) {
            return "IAC negotiation only (no banner text)";
        }
        String[] lines = cleanedBanner.split("\n");
        String lastLine = "";
        for (int i = lines.length - 1; i >= 0; i--) {
            String trimmed = lines[i].trim();
            if (!trimmed.isEmpty()) {
                lastLine = trimmed;
                break;
            }
        }
        String lower = lastLine.toLowerCase(Locale.ROOT);
        if (lower.contains("password") || lower.contains("passcode")) {
            return "Password prompt detected";
        }
        if (lower.contains("login") || lower.contains("username") || lower.contains("user:")) {
            return "Login prompt detected";
        }
        if (lower.endsWith("#") || lower.endsWith("$") || lower.endsWith(">")) {
            return "Interactive shell/CLI prompt detected";
        }
        return "Banner received";
    }

    @NonNull
    private static List<String> formatOutputLines(
            @NonNull String cleanedBanner,
            @NonNull Set<Integer> serverWillOptions,
            @NonNull Set<Integer> serverDoOptions
    ) {
        List<String> lines = new ArrayList<>();
        lines.add("Banner:");
        if (cleanedBanner.isEmpty()) {
            lines.add("  (No banner text received)");
        } else {
            for (String bannerLine : cleanedBanner.split("\n", -1)) {
                lines.add("  " + bannerLine);
            }
        }
        appendOptionsLines(lines, serverWillOptions, serverDoOptions);
        return lines;
    }

    private static void appendOptionsLines(
            @NonNull List<String> lines,
            @NonNull Set<Integer> serverWillOptions,
            @NonNull Set<Integer> serverDoOptions
    ) {
        if (!serverWillOptions.isEmpty()) {
            lines.add("Server options (WILL): " + joinOptions(serverWillOptions));
        }
        if (!serverDoOptions.isEmpty()) {
            lines.add("Server requests (DO): " + joinOptions(serverDoOptions));
        }
    }

    @NonNull
    private static String joinOptions(@NonNull Set<Integer> options) {
        StringBuilder sb = new StringBuilder();
        for (Integer opt : options) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(formatOptionName(opt));
        }
        return sb.toString();
    }

    private static String safeMessage(Throwable t) {
        String msg = t.getMessage();
        if (msg == null || msg.trim().isEmpty()) {
            return t.getClass().getSimpleName();
        }
        return msg.trim();
    }

    private static void closeQuietly(@Nullable Socket socket) {
        if (socket == null) {
            return;
        }
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }
}
