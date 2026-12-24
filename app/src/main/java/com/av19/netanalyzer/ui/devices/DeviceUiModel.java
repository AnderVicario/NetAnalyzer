package com.av19.netanalyzer.ui.devices;

import java.util.Collections;
import java.util.List;

public final class DeviceUiModel {

    public enum HeaderBadge {
        NONE,
        CURRENT,
        GATEWAY,
        DNS
    }

    public enum RoleType {
        CURRENT,
        GATEWAY,
        DNS
    }

    public enum DeviceIcon {
        PHONE,
        TABLET,
        ROUTER,
        DNS,
        PRINTER,
        CAMERA,
        TV,
        SPEAKER,
        NAS,
        SWITCH,
        COMPUTER,
        GENERIC
    }

    public static final class DetailRow {
        public final String key;
        public final String label;
        public final String value;

        public DetailRow(String key, String label, String value) {
            this.key = key;
            this.label = label;
            this.value = value;
        }
    }

    public static final class DetailSection {
        public final String title;
        public final List<DetailRow> rows;

        public DetailSection(String title, List<DetailRow> rows) {
            this.title = title;
            this.rows = rows != null ? Collections.unmodifiableList(rows) : Collections.emptyList();
        }
    }

    public static final class PortChip {
        public final int port;
        public final String serviceName;

        public PortChip(int port, String serviceName) {
            this.port = port;
            this.serviceName = serviceName;
        }

        public String formatDisplay() {
            if (serviceName != null && !serviceName.isEmpty()) {
                return port + " · " + serviceName;
            }
            return String.valueOf(port);
        }
    }

    public final String ip;
    public final String title;
    public final String subtitle;
    public final HeaderBadge headerBadge;
    public final List<RoleType> expandedRoles;
    public final String deviceTypeChip;
    public final DeviceIcon icon;
    public final List<DetailSection> sections;
    public final List<String> services;
    public final List<PortChip> ports;
    public final List<DetailRow> technicalRows;

    public DeviceUiModel(
            String ip,
            String title,
            String subtitle,
            HeaderBadge headerBadge,
            List<RoleType> expandedRoles,
            String deviceTypeChip,
            DeviceIcon icon,
            List<DetailSection> sections,
            List<String> services,
            List<PortChip> ports,
            List<DetailRow> technicalRows
    ) {
        this.ip = ip;
        this.title = title;
        this.subtitle = subtitle;
        this.headerBadge = headerBadge;
        this.expandedRoles = Collections.unmodifiableList(expandedRoles);
        this.deviceTypeChip = deviceTypeChip;
        this.icon = icon;
        this.sections = Collections.unmodifiableList(sections);
        this.services = Collections.unmodifiableList(services);
        this.ports = Collections.unmodifiableList(ports);
        this.technicalRows = Collections.unmodifiableList(technicalRows);
    }
}
