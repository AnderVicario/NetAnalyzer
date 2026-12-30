package com.av19.netanalyzer.ui.devices;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.DeviceInfo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Parses and evaluates explicit port expressions such as:
 * {@code 22}, {@code 80,443,8080}, {@code 22+443}, or {@code 8000-8100}.
 */
public final class PortMatcher {

    public static final class PortRange {
        public final int start;
        public final int end;

        public PortRange(int start, int end) {
            this.start = start;
            this.end = end;
        }

        public boolean contains(int port) {
            return port >= start && port <= end;
        }

        @NonNull
        public String format() {
            return start == end ? String.valueOf(start) : start + "-" + end;
        }
    }

    /**
     * A group represents an AND clause of OR port ranges.
     * Example: "22+80,443" -> group1=[22], group2=[80, 443] (must match 22 AND (80 OR 443)).
     * Example: "22,80,8000-8080" -> single group=[22, 80, 8000-8080] (must match any).
     */
    public static final class ParsedExpression {
        public final List<List<PortRange>> andGroups;
        public final boolean valid;

        private ParsedExpression(List<List<PortRange>> andGroups, boolean valid) {
            this.andGroups = andGroups;
            this.valid = valid;
        }

        public boolean isEmpty() {
            return andGroups.isEmpty();
        }
    }

    private PortMatcher() {
    }

    @NonNull
    public static ParsedExpression parse(@Nullable String expression) {
        if (expression == null || expression.trim().isEmpty()) {
            return new ParsedExpression(Collections.emptyList(), false);
        }
        String cleaned = expression.replaceAll("\\s+", "");
        if (cleaned.isEmpty()) {
            return new ParsedExpression(Collections.emptyList(), false);
        }

        String[] plusParts = cleaned.split("\\+", -1);
        List<List<PortRange>> groups = new ArrayList<>();
        for (String plusPart : plusParts) {
            if (plusPart.isEmpty()) {
                return new ParsedExpression(Collections.emptyList(), false);
            }
            String[] commaParts = plusPart.split(",", -1);
            List<PortRange> orRanges = new ArrayList<>();
            for (String token : commaParts) {
                if (token.isEmpty()) {
                    continue;
                }
                PortRange range = parseSingleRange(token);
                if (range == null) {
                    return new ParsedExpression(Collections.emptyList(), false);
                }
                orRanges.add(range);
            }
            if (orRanges.isEmpty()) {
                return new ParsedExpression(Collections.emptyList(), false);
            }
            groups.add(Collections.unmodifiableList(orRanges));
        }

        return new ParsedExpression(Collections.unmodifiableList(groups), !groups.isEmpty());
    }

    @Nullable
    private static PortRange parseSingleRange(@NonNull String token) {
        int dashIdx = token.indexOf('-');
        if (dashIdx < 0) {
            Integer port = parsePortNumber(token);
            return port != null ? new PortRange(port, port) : null;
        }
        if (dashIdx == 0 || dashIdx == token.length() - 1 || token.indexOf('-', dashIdx + 1) >= 0) {
            return null;
        }
        Integer start = parsePortNumber(token.substring(0, dashIdx));
        Integer end = parsePortNumber(token.substring(dashIdx + 1));
        if (start == null || end == null || start > end) {
            return null;
        }
        return new PortRange(start, end);
    }

    @Nullable
    public static Integer parsePortNumber(@Nullable String value) {
        if (value == null || value.isEmpty() || value.length() > 5) {
            return null;
        }
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return null;
            }
        }
        try {
            int port = Integer.parseInt(value);
            return (port >= 1 && port <= 65535) ? port : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean matchesInclude(
            @Nullable List<Integer> openPorts,
            @NonNull ParsedExpression expr,
            @NonNull DeviceFilterState.PortMatchMode mode
    ) {
        if (!expr.valid || expr.isEmpty()) {
            return true;
        }
        if (openPorts == null || openPorts.isEmpty()) {
            return false;
        }
        // If user used '+' explicitly, honor AND between '+' groups regardless of UI toggle
        if (expr.andGroups.size() > 1) {
            for (List<PortRange> orGroup : expr.andGroups) {
                if (!matchesAnyInGroup(openPorts, orGroup)) {
                    return false;
                }
            }
            return true;
        }
        List<PortRange> singleGroup = expr.andGroups.get(0);
        if (mode == DeviceFilterState.PortMatchMode.ALL) {
            for (PortRange range : singleGroup) {
                if (!matchesRange(openPorts, range)) {
                    return false;
                }
            }
            return true;
        }
        return matchesAnyInGroup(openPorts, singleGroup);
    }

    public static boolean matchesAny(@Nullable List<Integer> openPorts, @NonNull ParsedExpression expr) {
        if (!expr.valid || expr.isEmpty() || openPorts == null || openPorts.isEmpty()) {
            return false;
        }
        for (List<PortRange> group : expr.andGroups) {
            if (matchesAnyInGroup(openPorts, group)) {
                return true;
            }
        }
        return false;
    }

    public static void collectMatchedPorts(
            @Nullable List<Integer> openPorts,
            @NonNull ParsedExpression expr,
            @NonNull Set<Integer> out
    ) {
        if (!expr.valid || expr.isEmpty() || openPorts == null || openPorts.isEmpty()) {
            return;
        }
        for (Integer port : openPorts) {
            if (port == null || port <= 0 || port > 65535) {
                continue;
            }
            for (List<PortRange> group : expr.andGroups) {
                for (PortRange range : group) {
                    if (range.contains(port)) {
                        out.add(port);
                    }
                }
            }
        }
    }

    /**
     * Adds or removes an exact port from a comma-separated port expression string.
     */
    @NonNull
    public static String togglePortInExpression(@Nullable String currentExpr, int port, boolean shouldContain) {
        List<String> tokens = new ArrayList<>();
        if (currentExpr != null && !currentExpr.trim().isEmpty()) {
            for (String part : currentExpr.split("[,+]")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    tokens.add(trimmed);
                }
            }
        }

        String portStr = String.valueOf(port);
        Set<String> updated = new LinkedHashSet<>();
        boolean alreadyExact = false;
        for (String token : tokens) {
            if (token.equals(portStr)) {
                alreadyExact = true;
                if (shouldContain) {
                    updated.add(token);
                }
            } else {
                updated.add(token);
            }
        }
        if (shouldContain && !alreadyExact) {
            updated.add(portStr);
        }
        return String.join(", ", updated);
    }

    public static boolean containsExactPort(@Nullable String expr, int port) {
        if (expr == null || expr.trim().isEmpty()) {
            return false;
        }
        String portStr = String.valueOf(port);
        for (String part : expr.split("[,+]")) {
            if (part.trim().equals(portStr)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesAnyInGroup(@NonNull List<Integer> openPorts, @NonNull List<PortRange> group) {
        for (PortRange range : group) {
            if (matchesRange(openPorts, range)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesRange(@NonNull List<Integer> openPorts, @NonNull PortRange range) {
        for (Integer port : openPorts) {
            if (port != null && range.contains(port)) {
                return true;
            }
        }
        return false;
    }

    public static boolean matchesNumericComparator(@Nullable List<Integer> openPorts, @NonNull String expr) {
        int count = 0;
        if (openPorts != null) {
            for (Integer p : openPorts) {
                if (p != null && p > 0 && p <= 65535) {
                    count++;
                }
            }
        }
        String trimmed = expr.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        if (trimmed.startsWith(">=")) {
            Integer n = parseNonNegativeInt(trimmed.substring(2));
            return n != null && count >= n;
        }
        if (trimmed.startsWith("<=")) {
            Integer n = parseNonNegativeInt(trimmed.substring(2));
            return n != null && count <= n;
        }
        if (trimmed.startsWith(">")) {
            Integer n = parseNonNegativeInt(trimmed.substring(1));
            return n != null && count > n;
        }
        if (trimmed.startsWith("<")) {
            Integer n = parseNonNegativeInt(trimmed.substring(1));
            return n != null && count < n;
        }
        int dash = trimmed.indexOf('-');
        if (dash > 0 && dash < trimmed.length() - 1) {
            Integer min = parseNonNegativeInt(trimmed.substring(0, dash));
            Integer max = parseNonNegativeInt(trimmed.substring(dash + 1));
            return min != null && max != null && count >= min && count <= max;
        }
        Integer exact = parseNonNegativeInt(trimmed);
        return exact != null && count == exact;
    }

    @Nullable
    private static Integer parseNonNegativeInt(@NonNull String raw) {
        if (raw.isEmpty() || raw.length() > 6) {
            return null;
        }
        for (int i = 0; i < raw.length(); i++) {
            if (!Character.isDigit(raw.charAt(i))) {
                return null;
            }
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean matchesDevicePorts(@NonNull DeviceInfo device, @NonNull DeviceFilterState state) {
        List<Integer> openPorts = device.getOpenPorts();
        if (!state.getIncludePortsExpr().trim().isEmpty()) {
            ParsedExpression includeExpr = parse(state.getIncludePortsExpr());
            if (!includeExpr.valid) {
                return false;
            }
            if (!matchesInclude(openPorts, includeExpr, state.getPortMatchMode())) {
                return false;
            }
        }
        if (!state.getExcludePortsExpr().trim().isEmpty()) {
            ParsedExpression excludeExpr = parse(state.getExcludePortsExpr());
            if (excludeExpr.valid && matchesAny(openPorts, excludeExpr)) {
                return false;
            }
        }
        return true;
    }
}
