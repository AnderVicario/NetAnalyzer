package com.av19.netanalyzer.utils;

import androidx.annotation.NonNull;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;

import java.util.List;

public class FingerprintManager {

    private static FingerprintManager instance = null;

    private FingerprintManager() {
    }

    public static FingerprintManager getInstance() {
        if (instance == null) {
            instance = new FingerprintManager();
        }
        return instance;
    }

    @NonNull
    public DeviceInfo getDeviceInfo(NetworkInfo network, String ip, String mac, String vendor, List<Integer> openPorts, Integer ttl) {
        DeviceInfo device = new DeviceInfo(ip, mac, vendor, openPorts);
        device.setTtl(ttl);
        enrichDevice(device, network);
        return device;
    }

    public void enrichDevice(@NonNull DeviceInfo device, @NonNull NetworkInfo network) {
        if (device.getIp() != null) {
            String ip = device.getIp();
            if (ip.equals(network.getIp())) {
                device.setIsCurrent(true);
            }
            if (ip.equals(network.getGateway())) {
                device.setIsGateway(true);
            }
            if (network.getDns() != null && network.getDns().contains(ip)) {
                device.setIsDNS(true);
            }
        }

        boolean silentNoPorts = device.getOpenPorts() == null || device.getOpenPorts().isEmpty();
        if (isLocallyAdministeredMac(device.getMac())) {
            device.addDetail("mac_type", "Private / Randomized (LAA)");
            boolean mobileTtl = device.getTtl() == null || device.getTtl() <= 64;
            if (!Boolean.TRUE.equals(device.getIsGateway())
                    && !Boolean.TRUE.equals(device.getIsDNS())
                    && device.getExtraDetails().get("device_type") == null
                    && mobileTtl
                    && silentNoPorts) {
                device.addDetail("device_type", "Likely Mobile / Private MAC");
            }
        }
        if (!silentNoPorts && "Likely Mobile / Private MAC".equals(device.getExtraDetails().get("device_type"))) {
            device.getExtraDetails().remove("device_type");
        }

        if (device.getOpenPorts() != null && device.getOpenPorts().contains(62078)) {
            if (device.getVendor() == null || device.getVendor().isEmpty()) {
                device.setVendor("Apple", 0);
            }
            if (device.getOs() == null || device.getOs().getPriority() < 0) {
                device.setOs(new DeviceInfo.PriorityValue(0, "iOS / iPadOS"));
            }
            String currentType = device.getExtraDetails().get("device_type");
            if (currentType == null || "Likely Mobile / Private MAC".equals(currentType)) {
                device.addDetail("device_type", "iPhone / iPad (lockdownd)");
            }
        }

        String deviceType = device.getExtraDetails().get("device_type");
        if (isDedicatedApplianceType(deviceType)) {
            if (device.getOs() != null && device.getOs().getPriority() < 0) {
                device.setOs(null);
            }
        } else if (device.getOs() == null || device.getOs().getPriority() < 0) {
            Integer ttl = device.getTtl();
            if (ttl != null && ttl > 0) {
                String guessed = guessOsFromTtl(ttl);
                device.setOs(new DeviceInfo.PriorityValue(-1, guessed));
            }
        }
    }

    static boolean isDedicatedApplianceType(String deviceType) {
        if (deviceType == null || deviceType.trim().isEmpty()) return false;
        String lower = deviceType.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("printer")
                || lower.contains("camera")
                || lower.contains("switch")
                || lower.contains("ups")
                || lower.contains("lighting")
                || lower.contains("speaker")
                || lower.contains("audio");
    }

    public static boolean isLocallyAdministeredMac(String mac) {
        if (mac == null || mac.trim().isEmpty()) return false;
        String cleaned = mac.trim().replaceAll("[:\\-.\\s]", "");
        if (cleaned.length() != 12 || !cleaned.matches("(?i)^[0-9a-f]{12}$")) {
            return false;
        }
        if (cleaned.equalsIgnoreCase("000000000000") || cleaned.equalsIgnoreCase("FFFFFFFFFFFF")) {
            return false;
        }
        int firstByte = Integer.parseInt(cleaned.substring(0, 2), 16);
        return (firstByte & 0x02) != 0 && (firstByte & 0x01) == 0;
    }

    public String guessOsFromTtl(Integer ttl) {
        if (ttl == null || ttl <= 0) return "Desconocido";
        if (ttl <= 64) {
            return "Linux / Android / macOS / iOS";
        } else if (ttl <= 128) {
            return "Windows";
        } else if (ttl <= 255) {
            return "Solaris / AIX / Cisco";
        }
        return "Desconocido";
    }
}
