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
            if (device.getIp().equals(network.getIp())) {
                device.setIsCurrent(true);
            } else if (device.getIp().equals(network.getGateway())) {
                device.setIsGateway(true);
            } else if (!network.getDns().isEmpty() && device.getIp().equals(network.getDns().get(0))) {
                device.setIsDNS(true);
            }
        }

        if (isLocallyAdministeredMac(device.getMac())) {
            device.addDetail("mac_type", "Private / Randomized (LAA)");
            boolean silentNoPorts = device.getOpenPorts() == null || device.getOpenPorts().isEmpty();
            boolean mobileTtl = device.getTtl() == null || device.getTtl() <= 64;
            if (!Boolean.TRUE.equals(device.getIsGateway())
                    && !Boolean.TRUE.equals(device.getIsDNS())
                    && device.getExtraDetails().get("device_type") == null
                    && mobileTtl
                    && silentNoPorts) {
                device.addDetail("device_type", "Likely Mobile / Private MAC");
            }
        }

        if (device.getOpenPorts() != null && device.getOpenPorts().contains(62078)) {
            if (device.getVendor() == null || device.getVendor().isEmpty()) {
                device.setVendor("Apple", 0);
            }
            if (device.getOs() == null || device.getOs().getPriority() < 0) {
                device.setOs(new DeviceInfo.PriorityValue(0, "iOS / iPadOS"));
            }
            if (device.getExtraDetails().get("device_type") == null) {
                device.addDetail("device_type", "iPhone / iPad (lockdownd)");
            }
        }

        if (device.getOs() == null || device.getOs().getPriority() < 0) {
            Integer ttl = device.getTtl();
            if (ttl != null && ttl > 0) {
                String guessed = guessOsFromTtl(ttl);
                device.setOs(new DeviceInfo.PriorityValue(-1, guessed));
            }
        }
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
