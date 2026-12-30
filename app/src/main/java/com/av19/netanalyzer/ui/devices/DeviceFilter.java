package com.av19.netanalyzer.ui.devices;

import static com.av19.netanalyzer.utils.NetUtils.compareIps;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.probe.PortProbeRegistry;
import com.av19.netanalyzer.utils.FingerprintManager;
import com.av19.netanalyzer.utils.NetUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public final class DeviceFilter {

    public enum QuickFilter {
        ALL,
        OPEN_PORTS,
        REMOTE_ACCESS,
        WEB,
        CLEARTEXT,
        SNMP,
        PRIVATE_MAC,
        UNIDENTIFIED,
        NO_PORTS,
        INFRA,
        SERVICES,
        NETWORK,
        MEDIA,
        PRINTERS,
        SERVERS_NAS,
        COMPUTERS,
        MOBILE
    }

    public static final class QuickFilterOption {
        @NonNull
        public final QuickFilter filter;
        public final int count;

        public QuickFilterOption(@NonNull QuickFilter filter, int count) {
            this.filter = filter;
            this.count = count;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof QuickFilterOption)) return false;
            QuickFilterOption that = (QuickFilterOption) o;
            return count == that.count && filter == that.filter;
        }

        @Override
        public int hashCode() {
            int result = filter.hashCode();
            result = 31 * result + count;
            return result;
        }
    }

    public static final class PortFrequency {
        public final int port;
        @Nullable
        public final String serviceName;
        public final int count;

        public PortFrequency(int port, @Nullable String serviceName, int count) {
            this.port = port;
            this.serviceName = serviceName;
            this.count = count;
        }
    }

    public static final class FilterResult {
        @NonNull
        public final List<DeviceInfo> devices;
        @NonNull
        public final Map<DeviceInfo, Set<Integer>> matchedPortsByDevice;
        public final boolean portFilterActive;

        public FilterResult(
                @NonNull List<DeviceInfo> devices,
                @NonNull Map<DeviceInfo, Set<Integer>> matchedPortsByDevice,
                boolean portFilterActive
        ) {
            this.devices = devices;
            this.matchedPortsByDevice = matchedPortsByDevice;
            this.portFilterActive = portFilterActive;
        }
    }

    private static final Set<Integer> REMOTE_ACCESS_PORTS = new HashSet<>(Arrays.asList(
            22, 23, 3389, 5900, 5901, 5985, 5986
    ));

    private static final Set<Integer> CLEARTEXT_PORTS = new HashSet<>(Arrays.asList(
            21, 23, 69, 110, 139, 143, 445, 513, 514
    ));

    private DeviceFilter() {
    }

    @NonNull
    public static List<QuickFilter> availableFilters(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices
    ) {
        List<QuickFilter> result = new ArrayList<>();
        result.add(QuickFilter.ALL);
        if (devices.isEmpty()) {
            return result;
        }

        List<DeviceUiModel> models = mapAll(ctx, devices);
        QuickFilter[] candidates = new QuickFilter[]{
                QuickFilter.OPEN_PORTS,
                QuickFilter.SERVICES,
                QuickFilter.NETWORK,
                QuickFilter.MEDIA,
                QuickFilter.PRINTERS,
                QuickFilter.SERVERS_NAS,
                QuickFilter.COMPUTERS,
                QuickFilter.MOBILE
        };
        for (QuickFilter candidate : candidates) {
            for (int i = 0; i < devices.size(); i++) {
                if (matchesQuickFilter(ctx, devices.get(i), models.get(i), candidate)) {
                    result.add(candidate);
                    break;
                }
            }
        }
        return result;
    }

    @NonNull
    public static List<QuickFilterOption> availableAuditorFilters(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices
    ) {
        List<QuickFilterOption> result = new ArrayList<>();
        result.add(new QuickFilterOption(QuickFilter.ALL, devices.size()));
        if (devices.isEmpty()) {
            return result;
        }

        List<DeviceUiModel> models = mapAll(ctx, devices);
        QuickFilter[] candidates = new QuickFilter[]{
                QuickFilter.OPEN_PORTS,
                QuickFilter.REMOTE_ACCESS,
                QuickFilter.WEB,
                QuickFilter.CLEARTEXT,
                QuickFilter.SNMP,
                QuickFilter.PRIVATE_MAC,
                QuickFilter.UNIDENTIFIED,
                QuickFilter.NO_PORTS,
                QuickFilter.INFRA,
                QuickFilter.SERVICES
        };
        for (QuickFilter candidate : candidates) {
            int count = 0;
            for (int i = 0; i < devices.size(); i++) {
                if (matchesQuickFilter(ctx, devices.get(i), models.get(i), candidate)) {
                    count++;
                }
            }
            if (count > 0) {
                result.add(new QuickFilterOption(candidate, count));
            }
        }
        return result;
    }

    @NonNull
    public static List<PortFrequency> computePortFrequencies(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices
    ) {
        Map<Integer, Integer> counts = new LinkedHashMap<>();
        Map<Integer, String> serviceNames = new HashMap<>();

        for (DeviceInfo device : devices) {
            List<Integer> ports = device.getOpenPorts();
            if (ports == null || ports.isEmpty()) {
                continue;
            }
            Set<Integer> seenOnDevice = new HashSet<>();
            for (Integer port : ports) {
                if (port == null || port <= 0 || port > 65535 || !seenOnDevice.add(port)) {
                    continue;
                }
                counts.put(port, counts.getOrDefault(port, 0) + 1);
                if (!serviceNames.containsKey(port)) {
                    String svc = NetUtils.getPortServiceName(ctx, "top1000.txt", port, device);
                    if (svc != null && !svc.trim().isEmpty()) {
                        serviceNames.put(port, svc.trim());
                    }
                }
            }
        }

        List<PortFrequency> result = new ArrayList<>(counts.size());
        for (Map.Entry<Integer, Integer> entry : counts.entrySet()) {
            int port = entry.getKey();
            result.add(new PortFrequency(port, serviceNames.get(port), entry.getValue()));
        }
        result.sort((a, b) -> {
            int countCmp = Integer.compare(b.count, a.count);
            return countCmp != 0 ? countCmp : Integer.compare(a.port, b.port);
        });
        return result;
    }

    @NonNull
    public static List<String> availableWorkgroups(@NonNull List<DeviceInfo> devices) {
        Set<String> groups = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (DeviceInfo device : devices) {
            Map<String, String> extra = device.getExtraDetails();
            if (extra == null) continue;
            String wg = extra.get("NETBIOS_WORKGROUP");
            if (wg != null && !wg.trim().isEmpty()) {
                groups.add(wg.trim());
            }
        }
        return new ArrayList<>(groups);
    }

    @NonNull
    public static Map<DeviceFilterState.ProtocolEvidence, Integer> countProtocols(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices
    ) {
        Map<DeviceFilterState.ProtocolEvidence, Integer> counts = new LinkedHashMap<>();
        for (DeviceFilterState.ProtocolEvidence proto : DeviceFilterState.ProtocolEvidence.values()) {
            counts.put(proto, 0);
        }
        for (DeviceInfo device : devices) {
            for (DeviceFilterState.ProtocolEvidence proto : DeviceFilterState.ProtocolEvidence.values()) {
                if (matchesProtocol(ctx, device, proto)) {
                    counts.put(proto, counts.get(proto) + 1);
                }
            }
        }
        return counts;
    }

    @NonNull
    public static Map<DeviceFilterState.IdentityFilter, Integer> countIdentityFilters(
            @NonNull List<DeviceInfo> devices
    ) {
        Map<DeviceFilterState.IdentityFilter, Integer> counts = new LinkedHashMap<>();
        for (DeviceFilterState.IdentityFilter filter : DeviceFilterState.IdentityFilter.values()) {
            counts.put(filter, 0);
        }
        for (DeviceInfo device : devices) {
            for (DeviceFilterState.IdentityFilter filter : DeviceFilterState.IdentityFilter.values()) {
                if (matchesIdentityFilter(device, filter)) {
                    counts.put(filter, counts.get(filter) + 1);
                }
            }
        }
        return counts;
    }

    @NonNull
    public static List<DeviceInfo> filter(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices,
            @Nullable String query,
            @NonNull QuickFilter quickFilter
    ) {
        DeviceFilterState state = new DeviceFilterState();
        state.setQuery(query);
        if (quickFilter != QuickFilter.ALL) {
            state.getQuickFilters().add(quickFilter);
        }
        return filter(ctx, devices, state).devices;
    }

    @NonNull
    public static FilterResult filter(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices,
            @NonNull DeviceFilterState state
    ) {
        List<DeviceQueryParser.QueryToken> tokens = DeviceQueryParser.parse(state.getQuery());
        boolean hasIncludePortExpr = !state.getIncludePortsExpr().trim().isEmpty();
        PortMatcher.ParsedExpression sheetIncludePorts = hasIncludePortExpr
                ? PortMatcher.parse(state.getIncludePortsExpr())
                : null;

        List<PortMatcher.ParsedExpression> queryIncludePorts = new ArrayList<>();
        for (DeviceQueryParser.QueryToken token : tokens) {
            if (token.type == DeviceQueryParser.TokenType.PORT_INCLUDE && token.portExpression != null) {
                queryIncludePorts.add(token.portExpression);
            }
        }

        boolean portFilterActive = (sheetIncludePorts != null && sheetIncludePorts.valid)
                || !queryIncludePorts.isEmpty();

        List<DeviceInfo> matched = new ArrayList<>();
        Map<DeviceInfo, DeviceUiModel> modelCache = new HashMap<>(devices.size());
        Map<DeviceInfo, Set<Integer>> matchedPortsByDevice = new HashMap<>();

        for (DeviceInfo device : devices) {
            DeviceUiModel model = DeviceUiMapper.map(ctx, device);
            modelCache.put(device, model);

            if (!matchesState(ctx, device, model, state, tokens)) {
                continue;
            }
            matched.add(device);

            if (portFilterActive) {
                Set<Integer> matchedPorts = new TreeSet<>();
                if (sheetIncludePorts != null && sheetIncludePorts.valid) {
                    PortMatcher.collectMatchedPorts(device.getOpenPorts(), sheetIncludePorts, matchedPorts);
                }
                for (PortMatcher.ParsedExpression expr : queryIncludePorts) {
                    PortMatcher.collectMatchedPorts(device.getOpenPorts(), expr, matchedPorts);
                }
                if (!matchedPorts.isEmpty()) {
                    matchedPortsByDevice.put(device, Collections.unmodifiableSet(matchedPorts));
                }
            }
        }

        sortDevices(matched, modelCache, state.getSortOrder());
        return new FilterResult(matched, matchedPortsByDevice, portFilterActive);
    }

    private static void sortDevices(
            @NonNull List<DeviceInfo> devices,
            @NonNull Map<DeviceInfo, DeviceUiModel> modelCache,
            @NonNull DeviceFilterState.SortOrder sortOrder
    ) {
        switch (sortOrder) {
            case OPEN_PORTS_DESC:
                devices.sort((a, b) -> {
                    int cmp = Integer.compare(openPortCount(b), openPortCount(a));
                    return cmp != 0 ? cmp : compareIps(a.getIp(), b.getIp());
                });
                break;
            case NAME_ASC:
                devices.sort((a, b) -> {
                    DeviceUiModel ma = modelCache.get(a);
                    DeviceUiModel mb = modelCache.get(b);
                    String na = ma != null && ma.title != null ? ma.title : "";
                    String nb = mb != null && mb.title != null ? mb.title : "";
                    int cmp = na.compareToIgnoreCase(nb);
                    return cmp != 0 ? cmp : compareIps(a.getIp(), b.getIp());
                });
                break;
            case VENDOR_ASC:
                devices.sort((a, b) -> {
                    String va = a.getVendor() != null ? a.getVendor().trim() : "";
                    String vb = b.getVendor() != null ? b.getVendor().trim() : "";
                    if (va.isEmpty() != vb.isEmpty()) {
                        return va.isEmpty() ? 1 : -1;
                    }
                    int cmp = va.compareToIgnoreCase(vb);
                    return cmp != 0 ? cmp : compareIps(a.getIp(), b.getIp());
                });
                break;
            case IP_ASC:
            default:
                devices.sort((a, b) -> compareIps(a.getIp(), b.getIp()));
                break;
        }
    }

    private static boolean matchesState(
            @NonNull Context ctx,
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull DeviceFilterState state,
            @NonNull List<DeviceQueryParser.QueryToken> tokens
    ) {
        // 1. Multi-select Quick Filters (AND)
        for (QuickFilter qf : state.getQuickFilters()) {
            if (!matchesQuickFilter(ctx, device, model, qf)) {
                return false;
            }
        }

        // 2. Sheet port expressions & port count range
        if (!PortMatcher.matchesDevicePorts(device, state)) {
            return false;
        }
        if (!matchesPortCountRange(device, state.getPortCountRange())) {
            return false;
        }

        // 3. Protocols / evidence (OR within selected protocols)
        if (!state.getProtocols().isEmpty()) {
            boolean anyProto = false;
            for (DeviceFilterState.ProtocolEvidence proto : state.getProtocols()) {
                if (matchesProtocol(ctx, device, proto)) {
                    anyProto = true;
                    break;
                }
            }
            if (!anyProto) {
                return false;
            }
        }

        // 4. Identity filters (AND across selected identity constraints)
        for (DeviceFilterState.IdentityFilter idFilter : state.getIdentityFilters()) {
            if (!matchesIdentityFilter(device, idFilter)) {
                return false;
            }
        }

        // 5. Roles (OR within roles)
        if (!state.getRoles().isEmpty()) {
            boolean anyRole = false;
            for (DeviceUiModel.RoleType role : state.getRoles()) {
                if (model.expandedRoles.contains(role)) {
                    anyRole = true;
                    break;
                }
            }
            if (!anyRole) {
                return false;
            }
        }

        // 6. Categories (OR within categories)
        if (!state.getCategories().isEmpty()) {
            boolean anyCat = false;
            for (DeviceFilterState.DeviceCategory cat : state.getCategories()) {
                if (matchesCategory(device, model, cat)) {
                    anyCat = true;
                    break;
                }
            }
            if (!anyCat) {
                return false;
            }
        }

        // 7. IP prefix / CIDR from sheet
        if (!state.getIpFilter().isEmpty() && !matchesIpPattern(device.getIp(), state.getIpFilter())) {
            return false;
        }

        // 8. Workgroup from sheet
        if (!state.getWorkgroup().isEmpty()) {
            String wg = extraValue(device, "NETBIOS_WORKGROUP");
            if (wg == null || !wg.equalsIgnoreCase(state.getWorkgroup())) {
                return false;
            }
        }

        // 9. Query tokens (AND across tokens, each token supports negation)
        if (!tokens.isEmpty() && !matchesTokens(ctx, device, model, tokens)) {
            return false;
        }

        return true;
    }

    private static boolean matchesPortCountRange(
            @NonNull DeviceInfo device,
            @NonNull DeviceFilterState.PortCountRange range
    ) {
        int count = openPortCount(device);
        switch (range) {
            case ZERO:
                return count == 0;
            case ONE_TO_TWO:
                return count >= 1 && count <= 2;
            case THREE_TO_FIVE:
                return count >= 3 && count <= 5;
            case MORE_THAN_FIVE:
                return count > 5;
            case ANY:
            default:
                return true;
        }
    }

    private static boolean matchesQuickFilter(
            @NonNull Context ctx,
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull QuickFilter filter
    ) {
        switch (filter) {
            case ALL:
                return true;
            case OPEN_PORTS:
                return openPortCount(device) > 0;
            case NO_PORTS:
                return openPortCount(device) == 0;
            case REMOTE_ACCESS:
                return hasAnyPort(device, REMOTE_ACCESS_PORTS);
            case WEB:
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.WEB_UI);
            case CLEARTEXT:
                return hasCleartextExposure(device);
            case SNMP:
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.SNMP);
            case PRIVATE_MAC:
                return matchesIdentityFilter(device, DeviceFilterState.IdentityFilter.PRIVATE_MAC_LAA);
            case UNIDENTIFIED:
                return matchesIdentityFilter(device, DeviceFilterState.IdentityFilter.UNIDENTIFIED);
            case INFRA:
                return matchesCategory(device, model, DeviceFilterState.DeviceCategory.INFRA_NETWORK)
                        || matchesCategory(device, model, DeviceFilterState.DeviceCategory.SERVERS_NAS);
            case SERVICES:
                return !model.services.isEmpty();
            case NETWORK:
                return Boolean.TRUE.equals(device.getIsCurrent())
                        || Boolean.TRUE.equals(device.getIsGateway())
                        || Boolean.TRUE.equals(device.getIsDNS());
            case MEDIA:
                return matchesCategory(device, model, DeviceFilterState.DeviceCategory.MEDIA);
            case PRINTERS:
                return matchesCategory(device, model, DeviceFilterState.DeviceCategory.PRINTERS);
            case SERVERS_NAS:
                return model.icon == DeviceUiModel.DeviceIcon.NAS
                        || model.icon == DeviceUiModel.DeviceIcon.SWITCH
                        || model.icon == DeviceUiModel.DeviceIcon.CAMERA;
            case COMPUTERS:
                return matchesCategory(device, model, DeviceFilterState.DeviceCategory.COMPUTERS);
            case MOBILE:
                return matchesCategory(device, model, DeviceFilterState.DeviceCategory.MOBILE);
            default:
                return true;
        }
    }

    private static boolean matchesCategory(
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull DeviceFilterState.DeviceCategory category
    ) {
        switch (category) {
            case INFRA_NETWORK:
                return Boolean.TRUE.equals(device.getIsGateway())
                        || Boolean.TRUE.equals(device.getIsDNS())
                        || model.icon == DeviceUiModel.DeviceIcon.ROUTER
                        || model.icon == DeviceUiModel.DeviceIcon.DNS
                        || model.icon == DeviceUiModel.DeviceIcon.SWITCH;
            case SERVERS_NAS:
                return model.icon == DeviceUiModel.DeviceIcon.NAS;
            case CAMERAS:
                return model.icon == DeviceUiModel.DeviceIcon.CAMERA;
            case PRINTERS:
                return model.icon == DeviceUiModel.DeviceIcon.PRINTER;
            case COMPUTERS:
                return model.icon == DeviceUiModel.DeviceIcon.COMPUTER;
            case MEDIA:
                return model.icon == DeviceUiModel.DeviceIcon.TV
                        || model.icon == DeviceUiModel.DeviceIcon.SPEAKER;
            case MOBILE:
                return model.icon == DeviceUiModel.DeviceIcon.PHONE
                        || model.icon == DeviceUiModel.DeviceIcon.TABLET;
            default:
                return false;
        }
    }

    public static boolean matchesProtocol(
            @NonNull Context ctx,
            @NonNull DeviceInfo device,
            @NonNull DeviceFilterState.ProtocolEvidence proto
    ) {
        switch (proto) {
            case SNMP:
                return hasAnyExtraKey(device, "SNMP_VERSION", "SNMP_COMMUNITY", "SNMP_SYS_DESCR", "SNMP_SYS_OID", "SNMP_SYS_NAME")
                        || hasPort(device, 161);
            case SNMP_WEAK:
                String comm = extraValue(device, "SNMP_COMMUNITY");
                String ver = extraValue(device, "SNMP_VERSION");
                if (comm != null && !comm.isEmpty()) return true;
                return ver != null && (ver.contains("1") || ver.contains("2"));
            case MDNS:
                return hasAnyExtraKey(device, "mdns_services");
            case SSDP:
                return hasAnyExtraKey(device, "ssdp_services", "ST", "USN", "LOCATION");
            case WSD_ONVIF:
                return hasAnyExtraKey(device, "WSD_TYPES", "WSD_SCOPES", "WSD_XADDRS", "WSD_ENDPOINT");
            case NETBIOS:
                return hasAnyExtraKey(device, "NETBIOS_WORKGROUP") || hasPort(device, 137) || hasPort(device, 139);
            case RDNS:
                return hasAnyExtraKey(device, "RDNS_FQDN", "RDNS_SERVER");
            case WEB_UI:
                if (hasAnyExtraKey(device, "presentation_url")) {
                    return true;
                }
                List<Integer> ports = device.getOpenPorts();
                if (ports != null) {
                    for (Integer port : ports) {
                        if (port == null || port <= 0 || port > 65535) continue;
                        String svc = NetUtils.getPortServiceName(ctx, "top1000.txt", port, device);
                        if (PortProbeRegistry.isWebPort(port, svc)) {
                            return true;
                        }
                    }
                }
                return false;
            default:
                return false;
        }
    }

    public static boolean matchesIdentityFilter(
            @NonNull DeviceInfo device,
            @NonNull DeviceFilterState.IdentityFilter filter
    ) {
        String hostname = device.getHostname() != null ? trimOrNull(device.getHostname().getValue()) : null;
        String model = device.getModel() != null ? trimOrNull(device.getModel().getValue()) : null;
        String vendor = trimOrNull(device.getVendor());
        DeviceInfo.PriorityValue osPv = device.getOs();
        String osValue = osPv != null ? trimOrNull(osPv.getValue()) : null;
        boolean osConfirmed = osValue != null && osPv.getPriority() >= 0;
        boolean osEstimatedOnly = osValue != null && osPv.getPriority() < 0;

        switch (filter) {
            case HAS_HOSTNAME:
                return hostname != null;
            case UNIDENTIFIED:
                return hostname == null && model == null && vendor == null && !osConfirmed;
            case PRIVATE_MAC_LAA:
                return "Private / Randomized (LAA)".equals(extraValue(device, "mac_type"))
                        || FingerprintManager.isLocallyAdministeredMac(device.getMac());
            case CONFIRMED_OS:
                return osConfirmed;
            case TTL_ONLY_OS:
                return osEstimatedOnly;
            default:
                return false;
        }
    }

    private static boolean hasCleartextExposure(@NonNull DeviceInfo device) {
        if (hasAnyPort(device, CLEARTEXT_PORTS)) {
            return true;
        }
        boolean hasHttp = hasPort(device, 80) || hasPort(device, 8080);
        boolean hasHttps = hasPort(device, 443) || hasPort(device, 8443);
        if (hasHttp && !hasHttps) {
            return true;
        }
        if (hasPort(device, 161) || hasAnyExtraKey(device, "SNMP_VERSION", "SNMP_COMMUNITY")) {
            String ver = extraValue(device, "SNMP_VERSION");
            if (ver == null || !ver.contains("3")) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesTokens(
            @NonNull Context ctx,
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull List<DeviceQueryParser.QueryToken> tokens
    ) {
        String haystack = null;
        for (DeviceQueryParser.QueryToken token : tokens) {
            boolean tokenMatched;
            switch (token.type) {
                case PORT_INCLUDE:
                    tokenMatched = token.portExpression != null
                            && PortMatcher.matchesInclude(device.getOpenPorts(), token.portExpression, DeviceFilterState.PortMatchMode.ANY);
                    break;
                case PORT_EXCLUDE:
                    tokenMatched = token.portExpression == null
                            || !PortMatcher.matchesAny(device.getOpenPorts(), token.portExpression);
                    if (!tokenMatched) {
                        return false;
                    }
                    continue;
                case PORT_COUNT:
                    tokenMatched = PortMatcher.matchesNumericComparator(device.getOpenPorts(), token.value);
                    break;
                case IP:
                    tokenMatched = matchesIpPattern(device.getIp(), token.value);
                    break;
                case MAC:
                    tokenMatched = matchesMacQuery(device, token.value);
                    break;
                case SERVICE:
                    tokenMatched = matchesServiceQuery(device, model, token.value);
                    break;
                case OS:
                    tokenMatched = matchesOsQuery(device, token.value);
                    break;
                case VENDOR:
                    tokenMatched = containsIgnoreCase(device.getVendor(), token.value);
                    break;
                case HOST:
                    tokenMatched = matchesHostQuery(device, token.value);
                    break;
                case PROTO:
                    tokenMatched = matchesProtoQuery(ctx, device, token.value);
                    break;
                case SNMP:
                    tokenMatched = matchesSnmpQuery(device, token.value);
                    break;
                case FREE_TEXT:
                default:
                    if (haystack == null) {
                        haystack = buildSearchHaystack(device, model);
                    }
                    tokenMatched = haystack.contains(token.value);
                    break;
            }
            if (token.negated ? tokenMatched : !tokenMatched) {
                return false;
            }
        }
        return true;
    }

    private static boolean matchesMacQuery(@NonNull DeviceInfo device, @NonNull String value) {
        if ("laa".equals(value) || "private".equals(value) || "random".equals(value)) {
            return matchesIdentityFilter(device, DeviceFilterState.IdentityFilter.PRIVATE_MAC_LAA);
        }
        return containsIgnoreCase(device.getMac(), value);
    }

    private static boolean matchesServiceQuery(
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull String value
    ) {
        for (String svc : model.services) {
            if (containsIgnoreCase(svc, value)) {
                return true;
            }
        }
        for (DeviceUiModel.PortChip chip : model.ports) {
            if (containsIgnoreCase(chip.serviceName, value)) {
                return true;
            }
        }
        return containsIgnoreCase(extraValue(device, "mdns_services"), value)
                || containsIgnoreCase(extraValue(device, "ssdp_services"), value);
    }

    private static boolean matchesOsQuery(@NonNull DeviceInfo device, @NonNull String value) {
        if ("confirmed".equals(value)) {
            return matchesIdentityFilter(device, DeviceFilterState.IdentityFilter.CONFIRMED_OS);
        }
        if ("estimated".equals(value) || "ttl".equals(value)) {
            return matchesIdentityFilter(device, DeviceFilterState.IdentityFilter.TTL_ONLY_OS);
        }
        String osVal = device.getOs() != null ? device.getOs().getValue() : null;
        return containsIgnoreCase(osVal, value);
    }

    private static boolean matchesHostQuery(@NonNull DeviceInfo device, @NonNull String value) {
        String hostname = device.getHostname() != null ? device.getHostname().getValue() : null;
        return containsIgnoreCase(hostname, value)
                || containsIgnoreCase(extraValue(device, "RDNS_FQDN"), value)
                || containsIgnoreCase(extraValue(device, "SNMP_SYS_NAME"), value);
    }

    private static boolean matchesProtoQuery(
            @NonNull Context ctx,
            @NonNull DeviceInfo device,
            @NonNull String value
    ) {
        switch (value) {
            case "snmp":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.SNMP);
            case "mdns":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.MDNS);
            case "ssdp":
            case "upnp":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.SSDP);
            case "wsd":
            case "onvif":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.WSD_ONVIF);
            case "netbios":
            case "smb":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.NETBIOS);
            case "rdns":
            case "dns":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.RDNS);
            case "web":
            case "http":
                return matchesProtocol(ctx, device, DeviceFilterState.ProtocolEvidence.WEB_UI);
            default:
                return false;
        }
    }

    private static boolean matchesSnmpQuery(@NonNull DeviceInfo device, @NonNull String value) {
        return containsIgnoreCase(extraValue(device, "SNMP_COMMUNITY"), value)
                || containsIgnoreCase(extraValue(device, "SNMP_VERSION"), value)
                || containsIgnoreCase(extraValue(device, "SNMP_SYS_DESCR"), value)
                || containsIgnoreCase(extraValue(device, "SNMP_SYS_NAME"), value)
                || containsIgnoreCase(extraValue(device, "SNMP_LOCATION"), value);
    }

    public static boolean matchesIpPattern(@Nullable String deviceIp, @NonNull String pattern) {
        if (deviceIp == null || deviceIp.trim().isEmpty()) {
            return false;
        }
        String trimmedIp = deviceIp.trim();
        String trimmedPattern = pattern.trim();
        int slashIdx = trimmedPattern.indexOf('/');
        if (slashIdx > 0 && slashIdx < trimmedPattern.length() - 1) {
            String networkIp = trimmedPattern.substring(0, slashIdx);
            String prefixStr = trimmedPattern.substring(slashIdx + 1);
            Integer ipInt = tryParseIpv4(trimmedIp);
            Integer netInt = tryParseIpv4(networkIp);
            Integer prefix = parsePrefixLength(prefixStr);
            if (ipInt != null && netInt != null && prefix != null && prefix >= 0 && prefix <= 32) {
                int mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix));
                return (ipInt & mask) == (netInt & mask);
            }
        }
        return trimmedIp.toLowerCase(Locale.ROOT).contains(trimmedPattern.toLowerCase(Locale.ROOT));
    }

    @Nullable
    private static Integer parsePrefixLength(@NonNull String raw) {
        if (raw.isEmpty() || raw.length() > 2) {
            return null;
        }
        for (int i = 0; i < raw.length(); i++) {
            if (!Character.isDigit(raw.charAt(i))) {
                return null;
            }
        }
        int val = Integer.parseInt(raw);
        return (val >= 0 && val <= 32) ? val : null;
    }

    @Nullable
    private static Integer tryParseIpv4(@NonNull String ip) {
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        int result = 0;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) {
                    return null;
                }
            }
            int octet = Integer.parseInt(part);
            if (octet < 0 || octet > 255) {
                return null;
            }
            result = (result << 8) | octet;
        }
        return result;
    }

    private static List<DeviceUiModel> mapAll(@NonNull Context ctx, @NonNull List<DeviceInfo> devices) {
        List<DeviceUiModel> models = new ArrayList<>(devices.size());
        for (DeviceInfo device : devices) {
            models.add(DeviceUiMapper.map(ctx, device));
        }
        return models;
    }

    private static int openPortCount(@NonNull DeviceInfo device) {
        List<Integer> ports = device.getOpenPorts();
        if (ports == null || ports.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (Integer port : ports) {
            if (port != null && port > 0 && port <= 65535) {
                count++;
            }
        }
        return count;
    }

    private static boolean hasPort(@NonNull DeviceInfo device, int target) {
        List<Integer> ports = device.getOpenPorts();
        return ports != null && ports.contains(target);
    }

    private static boolean hasAnyPort(@NonNull DeviceInfo device, @NonNull Set<Integer> targets) {
        List<Integer> ports = device.getOpenPorts();
        if (ports == null || ports.isEmpty()) {
            return false;
        }
        for (Integer port : ports) {
            if (port != null && targets.contains(port)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnyExtraKey(@NonNull DeviceInfo device, @NonNull String... keys) {
        Map<String, String> extra = device.getExtraDetails();
        if (extra == null || extra.isEmpty()) {
            return false;
        }
        for (String key : keys) {
            String val = extra.get(key);
            if (val != null && !val.trim().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    @Nullable
    private static String extraValue(@NonNull DeviceInfo device, @NonNull String key) {
        Map<String, String> extra = device.getExtraDetails();
        if (extra == null) return null;
        return trimOrNull(extra.get(key));
    }

    private static boolean containsIgnoreCase(@Nullable String haystack, @NonNull String needle) {
        if (haystack == null || needle.isEmpty()) {
            return false;
        }
        return haystack.toLowerCase(Locale.ROOT).contains(needle.toLowerCase(Locale.ROOT));
    }

    @Nullable
    private static String trimOrNull(@Nullable String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    @NonNull
    private static String buildSearchHaystack(@NonNull DeviceInfo device, @NonNull DeviceUiModel model) {
        StringBuilder sb = new StringBuilder(256);

        append(sb, device.getIp());
        append(sb, device.getMac());
        append(sb, device.getVendor());
        append(sb, device.getHostname() != null ? device.getHostname().getValue() : null);
        append(sb, device.getModel() != null ? device.getModel().getValue() : null);
        append(sb, device.getOs() != null ? device.getOs().getValue() : null);
        if (device.getTtl() != null) {
            append(sb, String.valueOf(device.getTtl()));
        }

        append(sb, model.title);
        append(sb, model.deviceTypeChip);
        for (DeviceUiModel.RoleType role : model.expandedRoles) {
            append(sb, role.name());
            if (role == DeviceUiModel.RoleType.CURRENT) {
                append(sb, "current device este dispositivo");
            } else if (role == DeviceUiModel.RoleType.GATEWAY) {
                append(sb, "gateway router");
            } else if (role == DeviceUiModel.RoleType.DNS) {
                append(sb, "dns");
            }
        }
        for (String service : model.services) {
            append(sb, service);
        }
        for (DeviceUiModel.PortChip portChip : model.ports) {
            append(sb, String.valueOf(portChip.port));
            append(sb, portChip.serviceName);
            append(sb, portChip.formatDisplay());
        }
        if (device.getOpenPorts() != null) {
            for (Integer port : device.getOpenPorts()) {
                if (port != null) {
                    append(sb, String.valueOf(port));
                }
            }
        }
        Map<String, String> extra = device.getExtraDetails();
        if (extra != null) {
            for (String value : extra.values()) {
                append(sb, value);
            }
        }
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    private static void append(@NonNull StringBuilder sb, @Nullable String value) {
        if (value != null && !value.trim().isEmpty()) {
            sb.append(value.trim()).append('\n');
        }
    }
}
