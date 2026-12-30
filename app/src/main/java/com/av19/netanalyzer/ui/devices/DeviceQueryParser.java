package com.av19.netanalyzer.ui.devices;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Parses free-text and auditor operator tokens from the Devices search bar.
 * Supported operators:
 * <ul>
 *     <li>{@code port:22}, {@code :22}, {@code port:80,443}, {@code port:22+443}, {@code port:8000-8100}</li>
 *     <li>{@code -port:443} / {@code !port:443} / {@code -:443}</li>
 *     <li>{@code ports:>3}, {@code ports:0}, {@code ports:1-5}</li>
 *     <li>{@code ip:192.168.1.} or {@code ip:192.168.1.0/24}</li>
 *     <li>{@code mac:aa:bb} or {@code mac:laa}</li>
 *     <li>{@code svc:ssh}, {@code os:linux}, {@code vendor:hp}, {@code host:nas}</li>
 *     <li>{@code proto:snmp|wsd|netbios|mdns|ssdp|rdns|web}, {@code snmp:public}</li>
 *     <li>Any operator or plain word prefixed with {@code -} or {@code !} negates that condition.</li>
 * </ul>
 */
public final class DeviceQueryParser {

    public enum TokenType {
        PORT_INCLUDE,
        PORT_EXCLUDE,
        PORT_COUNT,
        IP,
        MAC,
        SERVICE,
        OS,
        VENDOR,
        HOST,
        PROTO,
        SNMP,
        FREE_TEXT
    }

    public static final class QueryToken {
        @NonNull
        public final TokenType type;
        @NonNull
        public final String value;
        public final boolean negated;
        @NonNull
        public final String rawToken;
        @Nullable
        public final PortMatcher.ParsedExpression portExpression;

        private QueryToken(
                @NonNull TokenType type,
                @NonNull String value,
                boolean negated,
                @NonNull String rawToken,
                @Nullable PortMatcher.ParsedExpression portExpression
        ) {
            this.type = type;
            this.value = value;
            this.negated = negated;
            this.rawToken = rawToken;
            this.portExpression = portExpression;
        }

        public boolean isStructuredOperator() {
            return type != TokenType.FREE_TEXT || negated;
        }

        @NonNull
        public String formatBadgeLabel() {
            String prefix = negated ? "-" : "";
            switch (type) {
                case PORT_INCLUDE:
                    return "port:" + value;
                case PORT_EXCLUDE:
                    return "-port:" + value;
                case PORT_COUNT:
                    return prefix + "ports:" + value;
                case IP:
                    return prefix + "ip:" + value;
                case MAC:
                    return prefix + "mac:" + value;
                case SERVICE:
                    return prefix + "svc:" + value;
                case OS:
                    return prefix + "os:" + value;
                case VENDOR:
                    return prefix + "vendor:" + value;
                case HOST:
                    return prefix + "host:" + value;
                case PROTO:
                    return prefix + "proto:" + value;
                case SNMP:
                    return prefix + "snmp:" + value;
                case FREE_TEXT:
                default:
                    return prefix + value;
            }
        }
    }

    private DeviceQueryParser() {
    }

    @NonNull
    public static List<QueryToken> parse(@Nullable String query) {
        if (query == null) {
            return Collections.emptyList();
        }
        String trimmed = query.trim();
        if (trimmed.isEmpty()) {
            return Collections.emptyList();
        }

        String[] rawParts = trimmed.split("\\s+");
        List<QueryToken> tokens = new ArrayList<>(rawParts.length);
        for (String raw : rawParts) {
            if (raw.isEmpty()) {
                continue;
            }
            tokens.add(parseToken(raw));
        }
        return Collections.unmodifiableList(tokens);
    }

    @NonNull
    private static QueryToken parseToken(@NonNull String raw) {
        boolean negated = false;
        String working = raw;
        if ((working.startsWith("-") || working.startsWith("!")) && working.length() > 1) {
            negated = true;
            working = working.substring(1);
        }

        String lower = working.toLowerCase(Locale.ROOT);

        // Explicit port syntax: "port:<expr>" or ":<expr>"
        String portCandidate = null;
        if (lower.startsWith("port:") && working.length() > 5) {
            portCandidate = working.substring(5);
        } else if (working.startsWith(":") && working.length() > 1) {
            portCandidate = working.substring(1);
        }
        if (portCandidate != null) {
            PortMatcher.ParsedExpression parsedPorts = PortMatcher.parse(portCandidate);
            if (parsedPorts.valid) {
                return new QueryToken(
                        negated ? TokenType.PORT_EXCLUDE : TokenType.PORT_INCLUDE,
                        portCandidate,
                        negated,
                        raw,
                        parsedPorts
                );
            }
            return new QueryToken(TokenType.FREE_TEXT, lower, negated, raw, null);
        }

        int colonIdx = lower.indexOf(':');
        if (colonIdx > 0 && colonIdx < lower.length() - 1) {
            String key = lower.substring(0, colonIdx);
            String val = lower.substring(colonIdx + 1);
            switch (key) {
                case "ports":
                    return new QueryToken(TokenType.PORT_COUNT, val, negated, raw, null);
                case "ip":
                    return new QueryToken(TokenType.IP, val, negated, raw, null);
                case "mac":
                    return new QueryToken(TokenType.MAC, val, negated, raw, null);
                case "svc":
                case "service":
                    return new QueryToken(TokenType.SERVICE, val, negated, raw, null);
                case "os":
                    return new QueryToken(TokenType.OS, val, negated, raw, null);
                case "vendor":
                    return new QueryToken(TokenType.VENDOR, val, negated, raw, null);
                case "host":
                case "hostname":
                    return new QueryToken(TokenType.HOST, val, negated, raw, null);
                case "proto":
                case "protocol":
                    return new QueryToken(TokenType.PROTO, val, negated, raw, null);
                case "snmp":
                    return new QueryToken(TokenType.SNMP, val, negated, raw, null);
                default:
                    break;
            }
        }

        return new QueryToken(TokenType.FREE_TEXT, lower, negated, raw, null);
    }

    @NonNull
    public static String removeRawToken(@Nullable String query, @NonNull String rawTokenToRemove) {
        if (query == null || query.trim().isEmpty()) {
            return "";
        }
        String[] parts = query.trim().split("\\s+");
        List<String> kept = new ArrayList<>();
        boolean removedOnce = false;
        for (String part : parts) {
            if (!removedOnce && part.equals(rawTokenToRemove)) {
                removedOnce = true;
                continue;
            }
            kept.add(part);
        }
        return String.join(" ", kept);
    }
}
