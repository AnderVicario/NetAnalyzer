package com.av19.netanalyzer.utils;

import android.annotation.SuppressLint;
import android.content.Context;
import android.util.Log;

import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.DeviceInfo;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class NetUtils {
    private static final Map<String, CacheEntry> cache = new HashMap<>();
    private static final Map<Integer, String> LAN_PORT_FALLBACKS = new HashMap<>();
    private static final Map<Integer, List<String>> LAN_PORT_DESCRIPTION_FALLBACKS = new HashMap<>();

    static {
        LAN_PORT_FALLBACKS.put(1990, "UPNP");
        LAN_PORT_FALLBACKS.put(5357, "WSDAPI");
        LAN_PORT_FALLBACKS.put(8008, "CHROMECAST");
        LAN_PORT_FALLBACKS.put(60006, "UPNP-HEOS");
        LAN_PORT_FALLBACKS.put(62078, "LOCKDOWND");

        LAN_PORT_DESCRIPTION_FALLBACKS.put(1990, Collections.singletonList("UPnP / Samsung Smart TV control"));
        LAN_PORT_DESCRIPTION_FALLBACKS.put(5357, Collections.singletonList("Web Services for Devices API (WSDAPI)"));
        LAN_PORT_DESCRIPTION_FALLBACKS.put(25565, Collections.singletonList("Minecraft Java Edition server"));
        LAN_PORT_DESCRIPTION_FALLBACKS.put(60006, Collections.singletonList("Denon HEOS / UPnP control service"));
        LAN_PORT_DESCRIPTION_FALLBACKS.put(62078, Collections.singletonList("Apple iOS lockdownd (device sync/pairing)"));
    }

    public static int ipToInt(String ip) {
        String[] parts = ip.split("\\.");

        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 format");
        }

        int result = 0;

        for (String part : parts) {
            int octet = Integer.parseInt(part);

            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("Invalid IPv4 octet: " + octet);
            }

            result = (result << 8) | octet;
        }

        return result;
    }

    @SuppressLint("DefaultLocale")
    public static String intToIp(int ip) {
        return String.format("%d.%d.%d.%d",
                (ip >> 24) & 0xff,
                (ip >> 16) & 0xff,
                (ip >> 8) & 0xff,
                ip & 0xff);
    }

    public static int[] loadPortsFromAssets(Context context, String fileName) {
        CacheEntry entry = loadIfNeeded(context, fileName);
        return entry.ports;
    }

    public static String getPortServiceName(Context context, String fileName, int port) {
        CacheEntry entry = loadIfNeeded(context, fileName);
        String name = entry.serviceNames.get(port);
        if (name == null || "UNKNOWN".equalsIgnoreCase(name)) {
            return null;
        }
        return name;
    }

    public static String getPortServiceName(Context context, String fileName, int port, DeviceInfo device) {
        if (port == 7000 && isLikelyAirPlayDevice(device)) {
            return "AIRPLAY";
        }
        String fromAsset = getPortServiceName(context, fileName, port);
        if (fromAsset != null && !(port == 8008 && "HTTP".equalsIgnoreCase(fromAsset))) {
            return fromAsset;
        }
        String lanFallback = LAN_PORT_FALLBACKS.get(port);
        if (lanFallback != null) {
            return lanFallback;
        }
        return fromAsset;
    }

    public static List<String> getPortDescriptions(Context context, String fileName, int port) {
        CacheEntry entry = loadIfNeeded(context, fileName);
        List<String> fromAsset = entry.descriptions.get(port);
        if (fromAsset != null && !fromAsset.isEmpty()) {
            return fromAsset;
        }
        List<String> fallback = LAN_PORT_DESCRIPTION_FALLBACKS.get(port);
        return fallback != null ? fallback : Collections.emptyList();
    }

    public static List<String> parsePortDescriptions(@Nullable String rawComment) {
        if (rawComment == null) {
            return Collections.emptyList();
        }
        String trimmedComment = rawComment.trim();
        if (trimmedComment.isEmpty()) {
            return Collections.emptyList();
        }
        Map<String, String> unique = new LinkedHashMap<>();
        for (String part : trimmedComment.split("\\|")) {
            String item = part.trim();
            if (item.isEmpty()) {
                continue;
            }
            String key = item.toLowerCase(Locale.ROOT);
            unique.putIfAbsent(key, item);
        }
        if (unique.isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(new ArrayList<>(unique.values()));
    }

    static boolean isLikelyAirPlayDevice(DeviceInfo device) {
        if (device == null) return false;
        if (device.getExtraDetails() != null) {
            String mdns = device.getExtraDetails().get("mdns_services");
            if (mdns != null) {
                String lower = mdns.toLowerCase(Locale.ROOT);
                if (lower.contains("airplay") || lower.contains("raop")) {
                    return true;
                }
            }
        }
        if (device.getVendor() != null) {
            String v = device.getVendor().toLowerCase(Locale.ROOT);
            return v.contains("apple") || v.contains("denon") || v.contains("sonos") || v.contains("marantz");
        }
        return false;
    }

    private static synchronized CacheEntry loadIfNeeded(Context context, String fileName) {
        // Si ya está en caché, devolverlo
        if (cache.containsKey(fileName)) {
            return cache.get(fileName);
        }

        List<Integer> ports = new ArrayList<>();
        Map<Integer, String> names = new HashMap<>();
        Map<Integer, List<String>> descriptions = new HashMap<>();
        Pattern pattern = Pattern.compile("^(\\S+)\\s+(\\d+)/tcp(?:\\s+\\S+)?(?:\\s+#\\s*(.*))?$");

        try (InputStream is = context.getAssets().open(fileName);
             BufferedReader br = new BufferedReader(new InputStreamReader(is))) {
            String line;
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                Matcher m = pattern.matcher(trimmed);
                if (m.find()) {
                    String service = m.group(1).toUpperCase();
                    int port = Integer.parseInt(m.group(2));
                    ports.add(port);
                    names.putIfAbsent(port, service);
                    String comment = m.group(3);
                    if (comment != null) {
                        List<String> parsedDescriptions = parsePortDescriptions(comment);
                        if (!parsedDescriptions.isEmpty()) {
                            descriptions.putIfAbsent(port, parsedDescriptions);
                        }
                    }
                }
            }
        } catch (IOException e) {
            Log.e("NetUtils", "Error cargando puertos desde " + fileName, e);
            // Fallback por si falla la carga
            int[] fallbackPorts = {80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 25565};
            Map<Integer, String> fallbackNames = new HashMap<>();
            for (int p : fallbackPorts) fallbackNames.put(p, null);
            CacheEntry fallbackEntry = new CacheEntry(fallbackPorts, fallbackNames, Collections.emptyMap());
            cache.put(fileName, fallbackEntry);
            return fallbackEntry;
        }

        // Añadir puerto 25565 (Minecraft) si no estaba
        if (!ports.contains(25565)) {
            ports.add(25565);
            names.putIfAbsent(25565, "MINECRAFT");
        }

        int[] portsArray = ports.stream().mapToInt(i -> i).toArray();
        CacheEntry entry = new CacheEntry(portsArray, names, descriptions);
        cache.put(fileName, entry);
        return entry;
    }

    public static int compareIps(String ip1, String ip2) {
        if (ip1 == null) return (ip2 == null) ? 0 : -1;
        if (ip2 == null) return 1;

        String[] parts1 = ip1.split("\\.");
        String[] parts2 = ip2.split("\\.");

        // Comparamos octeto por octeto
        for (int i = 0; i < Math.min(parts1.length, parts2.length); i++) {
            try {
                int n1 = Integer.parseInt(parts1[i]);
                int n2 = Integer.parseInt(parts2[i]);
                if (n1 != n2) return Integer.compare(n1, n2);
            } catch (NumberFormatException e) {
                // Si no es un número (ej. IPv6 o mal formato), comparamos como string
                int res = parts1[i].compareTo(parts2[i]);
                if (res != 0) return res;
            }
        }
        return Integer.compare(parts1.length, parts2.length);
    }

    public static int parseIntOrDefault(String value, int defaultValue, int min, int max) {
        if (value == null) return defaultValue;
        try {
            int parsed = Integer.parseInt(value.trim());
            if (parsed < min) return min;
            if (parsed > max) return max;
            return parsed;
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static class CacheEntry {
        final int[] ports;
        final Map<Integer, String> serviceNames;
        final Map<Integer, List<String>> descriptions;

        CacheEntry(int[] ports, Map<Integer, String> serviceNames, Map<Integer, List<String>> descriptions) {
            this.ports = ports;
            this.serviceNames = serviceNames;
            this.descriptions = descriptions;
        }
    }
}