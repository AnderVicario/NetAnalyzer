package com.av19.netanalyzer.ui.devices;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.DeviceInfo;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class DeviceFilter {

    public enum QuickFilter {
        ALL,
        OPEN_PORTS,
        SERVICES,
        NETWORK,
        MEDIA,
        PRINTERS,
        SERVERS_NAS,
        COMPUTERS,
        MOBILE
    }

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

        List<DeviceUiModel> models = new ArrayList<>(devices.size());
        for (DeviceInfo device : devices) {
            models.add(DeviceUiMapper.map(ctx, device));
        }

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
                if (matchesQuickFilter(devices.get(i), models.get(i), candidate)) {
                    result.add(candidate);
                    break;
                }
            }
        }
        return result;
    }

    @NonNull
    public static List<DeviceInfo> filter(
            @NonNull Context ctx,
            @NonNull List<DeviceInfo> devices,
            @Nullable String query,
            @NonNull QuickFilter quickFilter
    ) {
        String normalizedQuery = query != null ? query.trim().toLowerCase(Locale.ROOT) : "";
        String[] tokens = normalizedQuery.isEmpty() ? new String[0] : normalizedQuery.split("\\s+");

        List<DeviceInfo> filtered = new ArrayList<>();
        for (DeviceInfo device : devices) {
            DeviceUiModel model = DeviceUiMapper.map(ctx, device);
            if (!matchesQuickFilter(device, model, quickFilter)) {
                continue;
            }
            if (tokens.length > 0 && !matchesTokens(device, model, tokens)) {
                continue;
            }
            filtered.add(device);
        }
        return filtered;
    }

    private static boolean matchesQuickFilter(
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull QuickFilter filter
    ) {
        switch (filter) {
            case ALL:
                return true;
            case OPEN_PORTS:
                return device.getOpenPorts() != null && !device.getOpenPorts().isEmpty();
            case SERVICES:
                return !model.services.isEmpty();
            case NETWORK:
                return Boolean.TRUE.equals(device.getIsCurrent())
                        || Boolean.TRUE.equals(device.getIsGateway())
                        || Boolean.TRUE.equals(device.getIsDNS());
            case MEDIA:
                return model.icon == DeviceUiModel.DeviceIcon.TV
                        || model.icon == DeviceUiModel.DeviceIcon.SPEAKER;
            case PRINTERS:
                return model.icon == DeviceUiModel.DeviceIcon.PRINTER;
            case SERVERS_NAS:
                return model.icon == DeviceUiModel.DeviceIcon.NAS
                        || model.icon == DeviceUiModel.DeviceIcon.SWITCH
                        || model.icon == DeviceUiModel.DeviceIcon.CAMERA;
            case COMPUTERS:
                return model.icon == DeviceUiModel.DeviceIcon.COMPUTER;
            case MOBILE:
                return model.icon == DeviceUiModel.DeviceIcon.PHONE
                        || model.icon == DeviceUiModel.DeviceIcon.TABLET;
            default:
                return true;
        }
    }

    private static boolean matchesTokens(
            @NonNull DeviceInfo device,
            @NonNull DeviceUiModel model,
            @NonNull String[] tokens
    ) {
        List<Integer> openPorts = device.getOpenPorts();
        String haystack = buildSearchHaystack(device, model);

        for (String token : tokens) {
            if (token.isEmpty()) {
                continue;
            }
            String explicitPort = parseExplicitPortToken(token);
            if (explicitPort != null) {
                if (!matchesOpenPortNumber(openPorts, explicitPort)) {
                    return false;
                }
            } else if (!haystack.contains(token)) {
                return false;
            }
        }
        return true;
    }

    @Nullable
    private static String parseExplicitPortToken(@NonNull String token) {
        String candidate = null;
        if (token.startsWith("port:") && token.length() > 5) {
            candidate = token.substring(5);
        } else if (token.startsWith(":") && token.length() > 1) {
            candidate = token.substring(1);
        }
        if (candidate == null) {
            return null;
        }
        for (int i = 0; i < candidate.length(); i++) {
            if (!Character.isDigit(candidate.charAt(i))) {
                return null;
            }
        }
        return candidate;
    }

    private static boolean matchesOpenPortNumber(@Nullable List<Integer> openPorts, @NonNull String portQuery) {
        if (openPorts == null || openPorts.isEmpty()) {
            return false;
        }
        for (Integer port : openPorts) {
            if (port != null && String.valueOf(port).equals(portQuery)) {
                return true;
            }
        }
        return false;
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
