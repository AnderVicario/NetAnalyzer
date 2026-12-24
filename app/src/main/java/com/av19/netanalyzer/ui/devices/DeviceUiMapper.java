package com.av19.netanalyzer.ui.devices;

import android.content.Context;

import androidx.annotation.NonNull;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.utils.NetUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public final class DeviceUiMapper {

    private static final List<String> TECHNICAL_KEY_ORDER = Arrays.asList(
            "LOCATION",
            "ST",
            "USN",
            "udn",
            "SERVER",
            "RDNS_SERVER",
            "WSD_TYPES",
            "WSD_SCOPES",
            "WSD_XADDRS",
            "WSD_ENDPOINT",
            "SNMP_SYS_NAME",
            "SNMP_SYS_OID",
            "SNMP_COMMUNITY"
    );

    private static final Set<String> HANDLED_EXTRA_KEYS = new LinkedHashSet<>(Arrays.asList(
            "mac",
            "device_type",
            "mac_type",
            "mdns_services",
            "ssdp_services",
            "NETBIOS_WORKGROUP",
            "RDNS_FQDN",
            "presentation_url",
            "serial_number",
            "SNMP_SYS_DESCR",
            "SNMP_LOCATION",
            "SNMP_CONTACT",
            "SNMP_UPTIME",
            "SNMP_VERSION"
    ));

    private DeviceUiMapper() {
    }

    @NonNull
    public static DeviceUiModel map(@NonNull Context ctx, @NonNull DeviceInfo device) {
        boolean isCurrent = Boolean.TRUE.equals(device.getIsCurrent());
        boolean isGateway = Boolean.TRUE.equals(device.getIsGateway());
        boolean isDns = Boolean.TRUE.equals(device.getIsDNS());

        Map<String, String> extra = device.getExtraDetails() != null
                ? device.getExtraDetails()
                : Collections.emptyMap();

        String ip = device.getIp();
        String subtitle = !isBlank(ip) ? ip : ctx.getString(R.string.unknown_ip);

        // Header badge (solo roles especiales; dispositivos normales no muestran EN LÍNEA)
        DeviceUiModel.HeaderBadge headerBadge;
        if (isCurrent) {
            headerBadge = DeviceUiModel.HeaderBadge.CURRENT;
        } else if (isGateway) {
            headerBadge = DeviceUiModel.HeaderBadge.GATEWAY;
        } else if (isDns) {
            headerBadge = DeviceUiModel.HeaderBadge.DNS;
        } else {
            headerBadge = DeviceUiModel.HeaderBadge.NONE;
        }

        // Todos los roles activos (permite GATEWAY + DNS simultáneos)
        List<DeviceUiModel.RoleType> expandedRoles = new ArrayList<>();
        if (isCurrent) expandedRoles.add(DeviceUiModel.RoleType.CURRENT);
        if (isGateway) expandedRoles.add(DeviceUiModel.RoleType.GATEWAY);
        if (isDns) expandedRoles.add(DeviceUiModel.RoleType.DNS);

        String deviceType = trimOrNull(extra.get("device_type"));
        String hostname = pvValue(device.getHostname());
        String model = pvValue(device.getModel());
        String vendor = trimOrNull(device.getVendor());
        DeviceInfo.PriorityValue osPv = device.getOs();
        String osValue = pvValue(osPv);
        boolean osIsEstimated = osPv != null && osPv.getPriority() < 0;

        // Título priorizado sin mostrar el fallback genérico de TTL ("Linux / Android / macOS / iOS")
        String title = resolveTitle(ctx, hostname, model, vendor, deviceType, osValue, osIsEstimated, isCurrent, isGateway, isDns);

        DeviceUiModel.DeviceIcon icon = resolveIcon(isCurrent, isGateway, isDns, deviceType, hostname, osValue, model, osIsEstimated);

        // Secciones estructuradas
        List<DeviceUiModel.DetailSection> sections = new ArrayList<>();

        // 1. IDENTIDAD
        List<DeviceUiModel.DetailRow> identityRows = new ArrayList<>();
        if (!isBlank(hostname)) {
            identityRows.add(new DeviceUiModel.DetailRow("hostname", ctx.getString(R.string.label_hostname), hostname));
        }
        String rdnsFqdn = trimOrNull(extra.get("RDNS_FQDN"));
        if (!isBlank(rdnsFqdn) && !rdnsFqdn.equalsIgnoreCase(hostname != null ? hostname : "")) {
            identityRows.add(new DeviceUiModel.DetailRow("RDNS_FQDN", ctx.getString(R.string.label_rdns_fqdn), rdnsFqdn));
        }
        String workgroup = trimOrNull(extra.get("NETBIOS_WORKGROUP"));
        if (!isBlank(workgroup)) {
            identityRows.add(new DeviceUiModel.DetailRow("NETBIOS_WORKGROUP", ctx.getString(R.string.label_workgroup), workgroup));
        }
        if (!identityRows.isEmpty()) {
            sections.add(new DeviceUiModel.DetailSection(ctx.getString(R.string.section_identity_clean), identityRows));
        }

        // 2. HARDWARE
        List<DeviceUiModel.DetailRow> hardwareRows = new ArrayList<>();
        String mac = trimOrNull(device.getMac());
        if (!isBlank(mac)) {
            hardwareRows.add(new DeviceUiModel.DetailRow("mac", ctx.getString(R.string.label_mac_clean), mac));
        }
        String macType = trimOrNull(extra.get("mac_type"));
        if (!isBlank(macType)) {
            String displayMacType = "Private / Randomized (LAA)".equals(macType)
                    ? ctx.getString(R.string.mac_type_private_laa)
                    : macType;
            hardwareRows.add(new DeviceUiModel.DetailRow("mac_type", ctx.getString(R.string.label_mac_type), displayMacType));
        }
        if (!isBlank(vendor)) {
            hardwareRows.add(new DeviceUiModel.DetailRow("vendor", ctx.getString(R.string.label_vendor_clean), vendor));
        }
        String serial = trimOrNull(extra.get("serial_number"));
        if (!isBlank(serial)) {
            hardwareRows.add(new DeviceUiModel.DetailRow("serial_number", ctx.getString(R.string.label_serial_number), serial));
        }
        if (!hardwareRows.isEmpty()) {
            sections.add(new DeviceUiModel.DetailSection(ctx.getString(R.string.section_hardware_clean), hardwareRows));
        }

        // 3. SISTEMA (incluye TTL aunque falten SO y Modelo)
        List<DeviceUiModel.DetailRow> systemRows = new ArrayList<>();
        if (!isBlank(osValue)) {
            String displayOs = osIsEstimated
                    ? osValue + " " + ctx.getString(R.string.label_os_estimated_suffix)
                    : osValue;
            systemRows.add(new DeviceUiModel.DetailRow("os", ctx.getString(R.string.label_os_clean), displayOs));
        }
        if (!isBlank(model)) {
            systemRows.add(new DeviceUiModel.DetailRow("model", ctx.getString(R.string.label_model_clean), model));
        }
        if (device.getTtl() != null && device.getTtl() > 0) {
            systemRows.add(new DeviceUiModel.DetailRow("ttl", ctx.getString(R.string.label_ttl_clean), String.valueOf(device.getTtl())));
        }
        if (!systemRows.isEmpty()) {
            sections.add(new DeviceUiModel.DetailSection(ctx.getString(R.string.section_system_clean), systemRows));
        }

        // 4. DETALLES ÚTILES (SNMP legible, web URL)
        List<DeviceUiModel.DetailRow> detailsRows = new ArrayList<>();
        addRowIfPresent(detailsRows, extra, "presentation_url", ctx.getString(R.string.label_presentation_url));
        addRowIfPresent(detailsRows, extra, "SNMP_SYS_DESCR", ctx.getString(R.string.label_snmp_descr));
        addRowIfPresent(detailsRows, extra, "SNMP_LOCATION", ctx.getString(R.string.label_snmp_location));
        addRowIfPresent(detailsRows, extra, "SNMP_CONTACT", ctx.getString(R.string.label_snmp_contact));
        addRowIfPresent(detailsRows, extra, "SNMP_UPTIME", ctx.getString(R.string.label_snmp_uptime));
        addRowIfPresent(detailsRows, extra, "SNMP_VERSION", ctx.getString(R.string.label_snmp_version));
        if (!detailsRows.isEmpty()) {
            sections.add(new DeviceUiModel.DetailSection(ctx.getString(R.string.section_details_clean), detailsRows));
        }

        // 5. SERVICIOS (chips combinados y deduplicados de mDNS + SSDP)
        List<String> services = collectServiceChips(ctx, extra.get("mdns_services"), extra.get("ssdp_services"));

        // 6. PUERTOS ABIERTOS (sin "(UNKNOWN)")
        List<DeviceUiModel.PortChip> portChips = new ArrayList<>();
        if (device.getOpenPorts() != null && !device.getOpenPorts().isEmpty()) {
            List<Integer> sorted = new ArrayList<>(device.getOpenPorts());
            Collections.sort(sorted);
            for (Integer port : sorted) {
                if (port == null || port <= 0 || port > 65535) continue;
                String svcName = NetUtils.getPortServiceName(ctx, "top1000.txt", port, device);
                portChips.add(new DeviceUiModel.PortChip(port, svcName));
            }
        }

        // 7. DETALLES TÉCNICOS (sub-desplegable colapsado por defecto, orden determinista)
        List<DeviceUiModel.DetailRow> technicalRows = new ArrayList<>();
        for (String key : TECHNICAL_KEY_ORDER) {
            String val = trimOrNull(extra.get(key));
            if (!isBlank(val)) {
                technicalRows.add(new DeviceUiModel.DetailRow(key, key, val));
            }
        }
        Set<String> remainingKeys = new TreeSet<>();
        for (String key : extra.keySet()) {
            if (!HANDLED_EXTRA_KEYS.contains(key) && !TECHNICAL_KEY_ORDER.contains(key)) {
                remainingKeys.add(key);
            }
        }
        for (String key : remainingKeys) {
            String val = trimOrNull(extra.get(key));
            if (!isBlank(val)) {
                technicalRows.add(new DeviceUiModel.DetailRow(key, key, val));
            }
        }

        return new DeviceUiModel(
                ip,
                title,
                subtitle,
                headerBadge,
                expandedRoles,
                deviceType,
                icon,
                sections,
                services,
                portChips,
                technicalRows
        );
    }

    private static String resolveTitle(
            Context ctx,
            String hostname,
            String model,
            String vendor,
            String deviceType,
            String osValue,
            boolean osIsEstimated,
            boolean isCurrent,
            boolean isGateway,
            boolean isDns
    ) {
        if (!isBlank(hostname)) {
            return hostname;
        }
        if (!isBlank(model)) {
            return model;
        }
        if (!isBlank(vendor)) {
            return vendor;
        }
        if (!isBlank(osValue) && !osIsEstimated) {
            return osValue;
        }
        if (isCurrent) {
            return ctx.getString(R.string.device_title_current);
        }
        if (isGateway) {
            return ctx.getString(R.string.device_title_gateway);
        }
        if (isDns) {
            return ctx.getString(R.string.device_title_dns);
        }
        if (!isBlank(deviceType) && !"Likely Mobile / Private MAC".equals(deviceType)) {
            return deviceType;
        }
        return ctx.getString(R.string.device_default_title);
    }

    private static DeviceUiModel.DeviceIcon resolveIcon(
            boolean isCurrent,
            boolean isGateway,
            boolean isDns,
            String deviceType,
            String hostname,
            String osValue,
            String model,
            boolean osIsEstimated
    ) {
        if (isCurrent) return DeviceUiModel.DeviceIcon.PHONE;
        if (isGateway) return DeviceUiModel.DeviceIcon.ROUTER;
        if (isDns) return DeviceUiModel.DeviceIcon.DNS;

        String combined = ((deviceType != null ? deviceType : "")
                + " " + (model != null ? model : "")
                + " " + (hostname != null ? hostname : "")
                + " " + (!osIsEstimated && osValue != null ? osValue : "")).toLowerCase(Locale.ROOT);

        if (combined.contains("printer")) return DeviceUiModel.DeviceIcon.PRINTER;
        if (combined.contains("camera") || combined.contains("onvif")) return DeviceUiModel.DeviceIcon.CAMERA;
        if (combined.contains("tv") || combined.contains("cast") || combined.contains("media renderer") || combined.contains("apple tv")) {
            return DeviceUiModel.DeviceIcon.TV;
        }
        if (combined.contains("speaker") || combined.contains("audio") || combined.contains("homepod")) {
            return DeviceUiModel.DeviceIcon.SPEAKER;
        }
        if (combined.contains("nas") || combined.contains("media server")) return DeviceUiModel.DeviceIcon.NAS;
        if (combined.contains("switch") || combined.contains("router") || combined.contains("gateway")) {
            return DeviceUiModel.DeviceIcon.SWITCH;
        }
        if (combined.contains("ipad") || combined.contains("tablet")) return DeviceUiModel.DeviceIcon.TABLET;
        if (combined.contains("iphone") || combined.contains("phone") || combined.contains("android") || combined.contains("mobile")) {
            return DeviceUiModel.DeviceIcon.PHONE;
        }
        if (combined.contains("mac") || combined.contains("windows") || combined.contains("laptop") || combined.contains("computer")) {
            return DeviceUiModel.DeviceIcon.COMPUTER;
        }
        return DeviceUiModel.DeviceIcon.GENERIC;
    }

    private static void addRowIfPresent(List<DeviceUiModel.DetailRow> out, Map<String, String> extra, String key, String label) {
        String val = trimOrNull(extra.get(key));
        if (!isBlank(val)) {
            out.add(new DeviceUiModel.DetailRow(key, label, val));
        }
    }

    private static List<String> collectServiceChips(Context ctx, String mdnsRaw, String ssdpRaw) {
        Set<String> items = new LinkedHashSet<>();
        int extraMoreCount = 0;
        extraMoreCount += addCommaSeparated(items, mdnsRaw);
        extraMoreCount += addCommaSeparated(items, ssdpRaw);
        List<String> result = new ArrayList<>(items);
        if (extraMoreCount > 0) {
            result.add(ctx.getString(R.string.services_more_format, extraMoreCount));
        }
        return result;
    }

    private static int addCommaSeparated(Set<String> target, String raw) {
        if (isBlank(raw)) return 0;
        int more = 0;
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) continue;
            if (trimmed.startsWith("+") && trimmed.toLowerCase(Locale.ROOT).endsWith("more")) {
                String digits = trimmed.replaceAll("[^0-9]", "");
                if (!digits.isEmpty()) {
                    try {
                        more += Integer.parseInt(digits);
                        continue;
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            target.add(trimmed);
        }
        return more;
    }

    private static String pvValue(DeviceInfo.PriorityValue pv) {
        return pv != null ? trimOrNull(pv.getValue()) : null;
    }

    private static String trimOrNull(String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
