package com.av19.netanalyzer.discovery;

import com.av19.netanalyzer.data.DeviceInfo;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java parser and heuristic classifier for mDNS/DNS-SD records.
 * Free of Android framework dependencies and API 24 compatible (no java.util.Base64).
 */
public final class MDNSParser {

    public static final int QUALITY_NONE = 0;
    public static final int QUALITY_SERVICE_NAME = 1;
    public static final int QUALITY_SRV_HOST = 2;
    public static final int QUALITY_REVERSE_PTR = 3;
    public static final int QUALITY_FRIENDLY_TXT = 4;

    public static final List<String> KNOWN_MOBILE_SERVICES = Collections.unmodifiableList(Arrays.asList(
            "_companion-link._tcp",
            "_apple-mobdev2._tcp",
            "_device-info._tcp",
            "_airplay._tcp",
            "_raop._tcp",
            "_googlecast._tcp",
            "_adb-tls-connect._tcp"
    ));

    private static final int MAX_MDNS_SERVICES_SUMMARY = 8;

    private static final Set<String> OPAQUE_SERVICE_TYPES = new HashSet<>(Arrays.asList(
            "_fc9f5ed42c8a._tcp",
            "_nearby._tcp",
            "_cros_p2p._tcp",
            "_rdlink._tcp",
            "_remotepairing._tcp",
            "_matter._tcp",
            "_matterc._udp",
            "_meshcop._udp"
    ));

    private static final Set<String> PLACEHOLDER_NAMES = new HashSet<>(Arrays.asList(
            "", "localhost", "unknown", "android", "device", "n/a", "none", "null"
    ));

    private static final Set<String> GENERIC_DEVICE_TYPES = new HashSet<>(Arrays.asList(
            "mobile / quick share (mdns)", "apple device (mdns)", "mdns device"
    ));

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$"
    );
    private static final Pattern PURE_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{8,}$");
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern SEPARATED_MAC_PATTERN = Pattern.compile(
            "^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"
    );
    private static final Pattern MAC_PREFIX_AT_PATTERN = Pattern.compile(
            "^([0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})@(.+)$"
    );
    private static final Pattern REVERSE_ARPA_PATTERN = Pattern.compile(
            "(?i)^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.in-addr\\.arpa\\.?$"
    );
    private static final Pattern VERSION_DIGIT_PATTERN = Pattern.compile(".*\\d.*");

    private static final Map<String, String> APPLE_MODELS = new HashMap<>();

    static {
        // iPhone
        APPLE_MODELS.put("iPhone12,1", "iPhone 11");
        APPLE_MODELS.put("iPhone12,3", "iPhone 11 Pro");
        APPLE_MODELS.put("iPhone12,5", "iPhone 11 Pro Max");
        APPLE_MODELS.put("iPhone12,8", "iPhone SE (2nd gen)");
        APPLE_MODELS.put("iPhone13,1", "iPhone 12 mini");
        APPLE_MODELS.put("iPhone13,2", "iPhone 12");
        APPLE_MODELS.put("iPhone13,3", "iPhone 12 Pro");
        APPLE_MODELS.put("iPhone13,4", "iPhone 12 Pro Max");
        APPLE_MODELS.put("iPhone14,2", "iPhone 13 Pro");
        APPLE_MODELS.put("iPhone14,3", "iPhone 13 Pro Max");
        APPLE_MODELS.put("iPhone14,4", "iPhone 13 mini");
        APPLE_MODELS.put("iPhone14,5", "iPhone 13");
        APPLE_MODELS.put("iPhone14,6", "iPhone SE (3rd gen)");
        APPLE_MODELS.put("iPhone14,7", "iPhone 14");
        APPLE_MODELS.put("iPhone14,8", "iPhone 14 Plus");
        APPLE_MODELS.put("iPhone15,2", "iPhone 14 Pro");
        APPLE_MODELS.put("iPhone15,3", "iPhone 14 Pro Max");
        APPLE_MODELS.put("iPhone15,4", "iPhone 15");
        APPLE_MODELS.put("iPhone15,5", "iPhone 15 Plus");
        APPLE_MODELS.put("iPhone16,1", "iPhone 15 Pro");
        APPLE_MODELS.put("iPhone16,2", "iPhone 15 Pro Max");
        APPLE_MODELS.put("iPhone17,1", "iPhone 16 Pro");
        APPLE_MODELS.put("iPhone17,2", "iPhone 16 Pro Max");
        APPLE_MODELS.put("iPhone17,3", "iPhone 16");
        APPLE_MODELS.put("iPhone17,4", "iPhone 16 Plus");
        APPLE_MODELS.put("iPhone17,5", "iPhone 16e");

        // iPad
        APPLE_MODELS.put("iPad11,1", "iPad mini (5th gen)");
        APPLE_MODELS.put("iPad11,2", "iPad mini (5th gen)");
        APPLE_MODELS.put("iPad11,3", "iPad Air (3rd gen)");
        APPLE_MODELS.put("iPad11,4", "iPad Air (3rd gen)");
        APPLE_MODELS.put("iPad11,6", "iPad (8th gen)");
        APPLE_MODELS.put("iPad11,7", "iPad (8th gen)");
        APPLE_MODELS.put("iPad12,1", "iPad (9th gen)");
        APPLE_MODELS.put("iPad12,2", "iPad (9th gen)");
        APPLE_MODELS.put("iPad13,1", "iPad Air (4th gen)");
        APPLE_MODELS.put("iPad13,2", "iPad Air (4th gen)");
        APPLE_MODELS.put("iPad13,4", "iPad Pro 11\"");
        APPLE_MODELS.put("iPad13,5", "iPad Pro 11\"");
        APPLE_MODELS.put("iPad13,8", "iPad Pro 12.9\"");
        APPLE_MODELS.put("iPad13,9", "iPad Pro 12.9\"");
        APPLE_MODELS.put("iPad13,16", "iPad Air (5th gen)");
        APPLE_MODELS.put("iPad13,17", "iPad Air (5th gen)");
        APPLE_MODELS.put("iPad13,18", "iPad (10th gen)");
        APPLE_MODELS.put("iPad13,19", "iPad (10th gen)");
        APPLE_MODELS.put("iPad14,1", "iPad mini (6th gen)");
        APPLE_MODELS.put("iPad14,2", "iPad mini (6th gen)");
        APPLE_MODELS.put("iPad14,3", "iPad Pro 11\"");
        APPLE_MODELS.put("iPad14,4", "iPad Pro 11\"");
        APPLE_MODELS.put("iPad14,5", "iPad Pro 12.9\"");
        APPLE_MODELS.put("iPad14,6", "iPad Pro 12.9\"");
        APPLE_MODELS.put("iPad14,8", "iPad Air 11\" (M2)");
        APPLE_MODELS.put("iPad14,9", "iPad Air 11\" (M2)");
        APPLE_MODELS.put("iPad14,10", "iPad Air 13\" (M2)");
        APPLE_MODELS.put("iPad14,11", "iPad Air 13\" (M2)");
        APPLE_MODELS.put("iPad16,1", "iPad mini (7th gen)");
        APPLE_MODELS.put("iPad16,2", "iPad mini (7th gen)");
        APPLE_MODELS.put("iPad16,3", "iPad Pro 11\" (M4)");
        APPLE_MODELS.put("iPad16,4", "iPad Pro 11\" (M4)");
        APPLE_MODELS.put("iPad16,5", "iPad Pro 13\" (M4)");
        APPLE_MODELS.put("iPad16,6", "iPad Pro 13\" (M4)");

        // Apple TV & HomePod
        APPLE_MODELS.put("AppleTV6,2", "Apple TV 4K (1st gen)");
        APPLE_MODELS.put("AppleTV11,1", "Apple TV 4K (2nd gen)");
        APPLE_MODELS.put("AppleTV14,1", "Apple TV 4K (3rd gen)");
        APPLE_MODELS.put("AudioAccessory1,1", "HomePod");
        APPLE_MODELS.put("AudioAccessory5,1", "HomePod mini");
        APPLE_MODELS.put("AudioAccessory6,1", "HomePod (2nd gen)");
    }

    private static final int[] BASE64_DECODE_TABLE = new int[128];

    static {
        Arrays.fill(BASE64_DECODE_TABLE, -1);
        for (int i = 'A'; i <= 'Z'; i++) BASE64_DECODE_TABLE[i] = i - 'A';
        for (int i = 'a'; i <= 'z'; i++) BASE64_DECODE_TABLE[i] = i - 'a' + 26;
        for (int i = '0'; i <= '9'; i++) BASE64_DECODE_TABLE[i] = i - '0' + 52;
        BASE64_DECODE_TABLE['+'] = 62;
        BASE64_DECODE_TABLE['-'] = 62; // Base64URL
        BASE64_DECODE_TABLE['/'] = 63;
        BASE64_DECODE_TABLE['_'] = 63; // Base64URL
    }

    private MDNSParser() {
    }

    public static class ResolvedServiceData {
        public final String ip;
        public final String serviceType;
        public final String serviceName;
        public final String srvHostName;
        public final int port;
        public final Map<String, byte[]> txtAttributes;

        public ResolvedServiceData(
                String ip,
                String serviceType,
                String serviceName,
                String srvHostName,
                int port,
                Map<String, byte[]> txtAttributes
        ) {
            this.ip = ip;
            this.serviceType = serviceType;
            this.serviceName = serviceName;
            this.srvHostName = srvHostName;
            this.port = port;
            this.txtAttributes = txtAttributes != null ? txtAttributes : Collections.emptyMap();
        }
    }

    public static class ParsedMdnsInfo {
        public String hostname;
        public int hostnameQuality;
        public String model;
        public String vendor;
        public String os;
        public String mac;
        public String deviceType;
        public Integer port;
        public String serviceLabel;
    }

    public static class QuickShareInfo {
        public final String deviceName;
        public final String deviceType;

        public QuickShareInfo(String deviceName, String deviceType) {
            this.deviceName = deviceName;
            this.deviceType = deviceType;
        }
    }

    // ==================== NORMALIZATION & FILTERING ====================

    public static String normalizeServiceType(String rawType) {
        if (!notBlank(rawType)) return "";
        String t = rawType.trim().toLowerCase(Locale.ROOT);
        while (t.startsWith(".")) t = t.substring(1);
        while (t.endsWith(".")) t = t.substring(0, t.length() - 1);
        if (t.endsWith(".local")) {
            t = t.substring(0, t.length() - 6);
        }
        while (t.endsWith(".")) t = t.substring(0, t.length() - 1);
        return t;
    }

    public static String stripLocalSuffix(String host) {
        if (!notBlank(host)) return null;
        String h = host.trim();
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.toLowerCase(Locale.ROOT).endsWith(".local")) {
            h = h.substring(0, h.length() - 6);
        }
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        h = h.trim();
        if (h.isEmpty()) return null;
        if (isIpLiteral(h) || PLACEHOLDER_NAMES.contains(h.toLowerCase(Locale.ROOT))) {
            return null;
        }
        return h;
    }

    public static boolean isOpaqueServiceName(String serviceName, String serviceType) {
        if (!notBlank(serviceName)) return true;
        String trimmed = serviceName.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);

        if (PLACEHOLDER_NAMES.contains(lower) || isIpLiteral(trimmed)) {
            return true;
        }

        String normType = normalizeServiceType(serviceType);
        if (!normType.isEmpty() && OPAQUE_SERVICE_TYPES.contains(normType)) {
            return true;
        }

        if (UUID_PATTERN.matcher(trimmed).matches()
                || PURE_HEX_PATTERN.matcher(trimmed).matches()
                || SEPARATED_MAC_PATTERN.matcher(trimmed).matches()) {
            return true;
        }

        // Single-token Base64URL-like random string detection
        if (!trimmed.contains(" ") && trimmed.length() >= 10) {
            boolean hasUpper = false;
            boolean hasLower = false;
            boolean hasDigit = false;
            int transitions = 0;
            int prevClass = -1; // 0=lower, 1=upper, 2=digit, 3=other
            boolean digitBeforeLetter = false;
            boolean sawDigit = false;

            for (int i = 0; i < trimmed.length(); i++) {
                char c = trimmed.charAt(i);
                int cls;
                if (c >= 'a' && c <= 'z') {
                    cls = 0;
                    hasLower = true;
                    if (sawDigit) digitBeforeLetter = true;
                } else if (c >= 'A' && c <= 'Z') {
                    cls = 1;
                    hasUpper = true;
                    if (sawDigit) digitBeforeLetter = true;
                } else if (c >= '0' && c <= '9') {
                    cls = 2;
                    hasDigit = true;
                    sawDigit = true;
                } else {
                    cls = 3;
                }
                if (prevClass != -1 && prevClass != cls && cls < 3 && prevClass < 3) {
                    transitions++;
                }
                if (cls < 3) {
                    prevClass = cls;
                }
            }

            if (hasUpper && hasLower && hasDigit) {
                if (digitBeforeLetter || transitions >= 3) {
                    return true;
                }
                if (trimmed.endsWith("AA") || trimmed.endsWith("AAA") || trimmed.endsWith("=")) {
                    return true;
                }
            }
        }

        return false;
    }

    private static boolean isIpLiteral(String s) {
        if (s == null) return false;
        if (s.contains(":")) return true; // IPv6 literal
        Matcher m = IPV4_PATTERN.matcher(s);
        if (!m.matches()) return false;
        for (int i = 1; i <= 4; i++) {
            int o = Integer.parseInt(m.group(i));
            if (o < 0 || o > 255) return false;
        }
        return true;
    }

    // ==================== QUICK SHARE DECODER ====================

    public static QuickShareInfo decodeQuickShareTxtN(byte[] rawValue) {
        if (rawValue == null || rawValue.length == 0) return null;
        String b64 = new String(rawValue, StandardCharsets.US_ASCII).trim();
        byte[] decoded = decodeBase64Url(b64);
        if (decoded == null || decoded.length == 0) return null;

        int typeCode = (decoded[0] >> 1) & 0x07;
        String deviceType = null;
        if (typeCode == 1) deviceType = "Phone";
        else if (typeCode == 2) deviceType = "Tablet";
        else if (typeCode == 3) deviceType = "Laptop";

        String deviceName = null;
        if (decoded.length > 18) {
            int nameLen = decoded[17] & 0xFF;
            if (nameLen > 0 && 18 + nameLen <= decoded.length) {
                String candidate = new String(decoded, 18, nameLen, StandardCharsets.UTF_8).trim();
                if (isPrintableUtf8Name(candidate)) {
                    deviceName = candidate;
                }
            }
        }

        if (deviceName == null && deviceType == null) return null;
        return new QuickShareInfo(deviceName, deviceType);
    }

    private static boolean isPrintableUtf8Name(String s) {
        if (!notBlank(s)) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == '\uFFFD') return false;
        }
        return true;
    }

    /**
     * Compact pure-Java Base64/Base64URL decoder compatible with Android API 24+.
     */
    static byte[] decodeBase64Url(String input) {
        if (input == null || input.isEmpty()) return null;
        String cleaned = input.trim();
        while (cleaned.endsWith("=")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        int len = cleaned.length();
        if (len == 0 || (len % 4) == 1) return null;

        ByteArrayOutputStream out = new ByteArrayOutputStream((len * 3) / 4);
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < len; i++) {
            char c = cleaned.charAt(i);
            if (c >= 128) return null;
            int val = BASE64_DECODE_TABLE[c];
            if (val < 0) return null;
            buffer = (buffer << 6) | val;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >> bits) & 0xFF);
            }
        }
        return out.toByteArray();
    }

    // ==================== APPLE MODEL MAPPING ====================

    public static String mapAppleModel(String rawModel) {
        if (!notBlank(rawModel)) return null;
        String trimmed = rawModel.trim();
        String mapped = APPLE_MODELS.get(trimmed);
        if (mapped != null) return mapped;

        if (trimmed.startsWith("MacBookPro")) return formatMacModel(trimmed, "MacBook Pro");
        if (trimmed.startsWith("MacBookAir")) return formatMacModel(trimmed, "MacBook Air");
        if (trimmed.startsWith("iMac")) return formatMacModel(trimmed, "iMac");
        if (trimmed.startsWith("Macmini")) return formatMacModel(trimmed, "Mac mini");
        if (trimmed.startsWith("MacStudio")) return formatMacModel(trimmed, "Mac Studio");
        if (trimmed.startsWith("MacPro")) return formatMacModel(trimmed, "Mac Pro");

        return trimmed;
    }

    private static String formatMacModel(String raw, String prefix) {
        if (raw.equals(prefix.replace(" ", ""))) return prefix;
        return prefix + " (" + raw + ")";
    }

    // ==================== SERVICE PARSING ====================

    public static ParsedMdnsInfo parseService(ResolvedServiceData data) {
        ParsedMdnsInfo info = new ParsedMdnsInfo();
        if (data == null) return info;

        String normType = normalizeServiceType(data.serviceType);
        info.serviceLabel = labelForServiceType(normType);
        if (data.port >= 1 && data.port <= 65535) {
            info.port = data.port;
        }

        // Case-insensitive TXT map keeping raw bytes for binary keys like Quick Share "n"
        Map<String, byte[]> txtRaw = new HashMap<>();
        for (Map.Entry<String, byte[]> e : data.txtAttributes.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                txtRaw.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
            }
        }

        // Clean MAC@Name prefix in serviceName (common in AirPlay/RAOP/Companion Link)
        String cleanedServiceName = data.serviceName;
        if (notBlank(data.serviceName)) {
            Matcher m = MAC_PREFIX_AT_PATTERN.matcher(data.serviceName.trim());
            if (m.matches()) {
                String extractedMac = normalizeMac(m.group(1));
                if (extractedMac != null) {
                    info.mac = extractedMac;
                }
                cleanedServiceName = m.group(2).trim();
            }
        }

        // Check TXT attributes for MAC address if still missing
        if (info.mac == null) {
            for (String key : new String[]{"deviceid", "id", "rpba", "mac"}) {
                String val = txtString(txtRaw, key);
                if (val == null) continue;
                String mac = "mac".equals(key) ? normalizeMac(val) : normalizeSeparatedMac(val);
                if (mac != null) {
                    info.mac = mac;
                    break;
                }
            }
        }

        // Quick Share / Nearby Share (_FC9F5ED42C8A._tcp)
        boolean isQuickShare = "_fc9f5ed42c8a._tcp".equals(normType);
        if (isQuickShare) {
            info.os = "Android";
            info.serviceLabel = "Quick Share";
            QuickShareInfo qs = decodeQuickShareTxtN(txtRaw.get("n"));
            if (qs != null) {
                if (qs.deviceType != null) {
                    info.deviceType = qs.deviceType + " (Quick Share)";
                } else {
                    info.deviceType = "Mobile / Quick Share (mDNS)";
                }
                if (notBlank(qs.deviceName)) {
                    setHostnameCandidate(info, qs.deviceName, QUALITY_REVERSE_PTR);
                }
            } else {
                info.deviceType = "Mobile / Quick Share (mDNS)";
            }
        }

        // 1. Friendly name from TXT (highest priority)
        String fn = firstNonBlankTxt(txtRaw, "fn", "dn", "name");
        if (fn != null && !isOpaqueServiceName(fn, null)) {
            setHostnameCandidate(info, fn, QUALITY_FRIENDLY_TXT);
        }

        // 2. SRV target hostname (.local)
        String srvHost = stripLocalSuffix(data.srvHostName);
        if (srvHost != null && !isOpaqueServiceName(srvHost, null)) {
            setHostnameCandidate(info, srvHost, QUALITY_SRV_HOST);
        }

        // 3. Cleaned serviceName (only if not opaque)
        if (notBlank(cleanedServiceName) && !isOpaqueServiceName(cleanedServiceName, normType)) {
            setHostnameCandidate(info, cleanedServiceName.trim(), QUALITY_SERVICE_NAME);
        }

        // Model extraction from TXT
        String rawModel = firstNonBlankTxt(txtRaw, "rpmd", "model", "am", "md", "modelid", "ty", "usb_mdl", "product");
        if (rawModel != null) {
            rawModel = stripSurroundingParens(rawModel);
            info.model = mapAppleModel(rawModel);
        }

        // Vendor extraction from TXT or inference
        String rawVendor = firstNonBlankTxt(txtRaw, "usb_mfg", "mfg");
        if (rawVendor != null) {
            info.vendor = rawVendor;
        } else if (isAppleModelId(rawModel) || isStrictlyAppleHardwareService(normType)) {
            info.vendor = "Apple";
        } else if ("_sonos._tcp".equals(normType)) {
            info.vendor = "Sonos";
        } else if (rawModel != null && (rawModel.toLowerCase(Locale.ROOT).contains("chromecast")
                || rawModel.toLowerCase(Locale.ROOT).contains("google nest")
                || rawModel.toLowerCase(Locale.ROOT).contains("google home"))) {
            info.vendor = "Google";
        }

        // OS extraction (preserving Quick Share Android unless overridden)
        String txtOs = txtString(txtRaw, "os");
        String osVers = firstNonBlankTxt(txtRaw, "osvers", "osxvers");
        if (isAppleModelId(rawModel)) {
            String appleOs = inferAppleOs(rawModel);
            if (appleOs != null) {
                info.os = notBlank(osVers) ? appleOs + " " + osVers.trim() : appleOs;
            }
        } else if (isAdbService(normType)) {
            info.os = "Android";
        } else if (info.os == null && notBlank(txtOs)) {
            info.os = txtOs;
        } else if (info.os == null && isAppleService(normType) && notBlank(osVers)) {
            info.os = "macOS/iOS " + osVers.trim();
        }

        // Device type classification
        if (info.deviceType == null) {
            info.deviceType = classifyDeviceType(normType, rawModel, info.os);
        }

        return info;
    }

    public static ParsedMdnsInfo parseReversePtrHostname(String rawTarget) {
        ParsedMdnsInfo info = new ParsedMdnsInfo();
        String host = stripLocalSuffix(rawTarget);
        if (host == null) return info;

        info.hostname = host;
        info.hostnameQuality = QUALITY_REVERSE_PTR;

        String lower = host.toLowerCase(Locale.ROOT);
        if (lower.startsWith("iphone")) {
            info.vendor = "Apple";
            info.os = "iOS";
            info.deviceType = "iPhone (mDNS)";
        } else if (lower.startsWith("ipad")) {
            info.vendor = "Apple";
            info.os = "iPadOS";
            info.deviceType = "iPad (mDNS)";
        } else if (lower.startsWith("macbook") || lower.startsWith("imac") || lower.startsWith("mac-mini") || lower.startsWith("macmini")) {
            info.vendor = "Apple";
            info.os = "macOS";
            info.deviceType = "Mac (mDNS)";
        } else if (lower.startsWith("apple-tv") || lower.startsWith("appletv")) {
            info.vendor = "Apple";
            info.os = "tvOS";
            info.deviceType = "Apple TV (mDNS)";
        }

        return info;
    }

    // ==================== APPLY TO DEVICE INFO ====================

    public static void applyParsedInfo(
            DeviceInfo device,
            ParsedMdnsInfo info,
            Map<String, Integer> hostnameQualityMap
    ) {
        if (device == null || info == null) return;

        // Hostname: never downgrade priority > 0; within mDNS priority 0, only upgrade quality
        if (notBlank(info.hostname) && info.hostnameQuality > QUALITY_NONE) {
            DeviceInfo.PriorityValue currentHost = device.getHostname();
            boolean higherPriorityExists = currentHost != null && currentHost.getPriority() > 0;
            if (!higherPriorityExists) {
                String key = device.getIp() != null ? device.getIp() : "";
                int prevQuality = hostnameQualityMap != null ? hostnameQualityMap.getOrDefault(key, QUALITY_NONE) : QUALITY_NONE;
                if (currentHost == null || info.hostnameQuality > prevQuality) {
                    device.setHostname(new DeviceInfo.PriorityValue(0, info.hostname));
                    if (hostnameQualityMap != null) {
                        hostnameQualityMap.put(key, info.hostnameQuality);
                    }
                }
            }
        }

        // Model: set if null or upgrade priority-0 model if more specific (longer)
        if (notBlank(info.model)) {
            DeviceInfo.PriorityValue currentModel = device.getModel();
            if (currentModel == null) {
                device.setModel(new DeviceInfo.PriorityValue(0, info.model));
            } else if (currentModel.getPriority() == 0
                    && !notBlank(currentModel.getValue())) {
                device.setModel(new DeviceInfo.PriorityValue(0, info.model));
            } else if (currentModel.getPriority() == 0
                    && info.model.length() > currentModel.getValue().length()) {
                device.setModel(new DeviceInfo.PriorityValue(0, info.model));
            }
        }

        // Vendor (priority 0: mDNS inference must not overwrite objective SSDP/SNMP/WSD data)
        if (isBlank(device.getVendor()) && notBlank(info.vendor)) {
            device.setVendor(info.vendor, 0);
        }

        // OS: set if null or upgrade priority-0 OS when new value adds version digits
        if (notBlank(info.os)) {
            DeviceInfo.PriorityValue currentOs = device.getOs();
            if (currentOs == null) {
                device.setOs(new DeviceInfo.PriorityValue(0, info.os));
            } else if (currentOs.getPriority() < 0) {
                device.setOs(new DeviceInfo.PriorityValue(0, info.os));
            } else if (currentOs.getPriority() == 0
                    && !VERSION_DIGIT_PATTERN.matcher(currentOs.getValue() != null ? currentOs.getValue() : "").matches()
                    && VERSION_DIGIT_PATTERN.matcher(info.os).matches()) {
                device.setOs(new DeviceInfo.PriorityValue(0, info.os));
            }
        }

        // MAC (priority 2: mDNS service prefix/TXT overrides lower-priority SSDP guesses)
        if (notBlank(info.mac) && (isBlank(device.getMac()) || device.getMacPriority() < 2)) {
            device.setMac(info.mac, 2);
        }

        // Port (unique sorted)
        if (info.port != null && info.port >= 1 && info.port <= 65535) {
            List<Integer> ports = device.getOpenPorts();
            if (ports == null) ports = new ArrayList<>();
            if (!ports.contains(info.port)) {
                ports.add(info.port);
                Collections.sort(ports);
                device.setOpenPorts(ports);
            }
        }

        // device_type (set if absent or upgrade generic label)
        if (notBlank(info.deviceType)) {
            String existingType = device.getExtraDetails().get("device_type");
            if (isBlank(existingType)
                    || (GENERIC_DEVICE_TYPES.contains(existingType.toLowerCase(Locale.ROOT))
                    && !GENERIC_DEVICE_TYPES.contains(info.deviceType.toLowerCase(Locale.ROOT)))) {
                device.addDetail("device_type", info.deviceType);
            }
        }

        // mdns_services summary (unique, capped at MAX_MDNS_SERVICES_SUMMARY)
        if (notBlank(info.serviceLabel)) {
            appendServiceLabel(device, info.serviceLabel);
        }
    }

    private static void appendServiceLabel(DeviceInfo device, String label) {
        String existing = device.getExtraDetails().get("mdns_services");
        Set<String> items = new LinkedHashSet<>();
        if (notBlank(existing)) {
            for (String part : existing.split(",")) {
                String p = part.trim();
                if (!p.isEmpty() && !p.startsWith("+")) {
                    items.add(p);
                }
            }
        }
        items.add(label.trim());
        List<String> list = new ArrayList<>(items);
        if (list.size() <= MAX_MDNS_SERVICES_SUMMARY) {
            device.addDetail("mdns_services", String.join(", ", list));
        } else {
            int more = list.size() - MAX_MDNS_SERVICES_SUMMARY;
            device.addDetail("mdns_services",
                    String.join(", ", list.subList(0, MAX_MDNS_SERVICES_SUMMARY)) + ", +" + more + " more");
        }
    }

    // ==================== REVERSE IPv4 HELPERS ====================

    public static String buildReverseIpv4Name(String ipv4) {
        if (!notBlank(ipv4)) return null;
        Matcher m = IPV4_PATTERN.matcher(ipv4.trim());
        if (!m.matches()) return null;
        int o1 = Integer.parseInt(m.group(1));
        int o2 = Integer.parseInt(m.group(2));
        int o3 = Integer.parseInt(m.group(3));
        int o4 = Integer.parseInt(m.group(4));
        if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255) return null;
        return o4 + "." + o3 + "." + o2 + "." + o1 + ".in-addr.arpa";
    }

    public static String extractIpv4FromReverseName(String arpaName) {
        if (!notBlank(arpaName)) return null;
        Matcher m = REVERSE_ARPA_PATTERN.matcher(arpaName.trim());
        if (!m.matches()) return null;
        int d = Integer.parseInt(m.group(1));
        int c = Integer.parseInt(m.group(2));
        int b = Integer.parseInt(m.group(3));
        int a = Integer.parseInt(m.group(4));
        if (a > 255 || b > 255 || c > 255 || d > 255) return null;
        return a + "." + b + "." + c + "." + d;
    }

    // ==================== INTERNAL HELPERS ====================

    private static void setHostnameCandidate(ParsedMdnsInfo info, String name, int quality) {
        if (notBlank(name) && quality > info.hostnameQuality) {
            info.hostname = name.trim();
            info.hostnameQuality = quality;
        }
    }

    private static boolean isAppleModelId(String model) {
        if (!notBlank(model)) return false;
        String m = model.trim();
        return m.startsWith("iPhone")
                || m.startsWith("iPad")
                || m.startsWith("MacBook")
                || m.startsWith("iMac")
                || m.startsWith("Macmini")
                || m.startsWith("MacStudio")
                || m.startsWith("MacPro")
                || m.startsWith("AppleTV")
                || m.startsWith("AudioAccessory")
                || m.startsWith("Watch");
    }

    private static boolean isStrictlyAppleHardwareService(String normType) {
        return "_companion-link._tcp".equals(normType)
                || "_apple-mobdev2._tcp".equals(normType)
                || "_rdlink._tcp".equals(normType);
    }

    private static boolean isAppleService(String normType) {
        return isStrictlyAppleHardwareService(normType)
                || "_airplay._tcp".equals(normType)
                || "_raop._tcp".equals(normType);
    }

    private static boolean isAdbService(String normType) {
        return "_adb-tls-connect._tcp".equals(normType)
                || "_adb-tls-pairing._tcp".equals(normType);
    }

    private static String inferAppleOs(String rawModel) {
        if (!notBlank(rawModel)) return null;
        if (rawModel.startsWith("iPhone")) return "iOS";
        if (rawModel.startsWith("iPad")) return "iPadOS";
        if (rawModel.startsWith("Mac") || rawModel.startsWith("iMac")) return "macOS";
        if (rawModel.startsWith("AppleTV")) return "tvOS";
        if (rawModel.startsWith("Watch")) return "watchOS";
        return null;
    }

    private static String classifyDeviceType(String normType, String rawModel, String os) {
        if (rawModel != null) {
            if (rawModel.startsWith("iPhone")) return "iPhone (mDNS)";
            if (rawModel.startsWith("iPad")) return "iPad (mDNS)";
            if (rawModel.startsWith("Mac") || rawModel.startsWith("iMac")) return "Mac (mDNS)";
            if (rawModel.startsWith("AppleTV")) return "Apple TV (mDNS)";
            if (rawModel.startsWith("AudioAccessory")) return "HomePod (mDNS)";
        }
        if (isAdbService(normType)) return "Android Device (ADB)";
        if ("_googlecast._tcp".equals(normType)) return "Smart TV / Cast (mDNS)";
        if ("_ipp._tcp".equals(normType) || "_ipps._tcp".equals(normType)
                || "_printer._tcp".equals(normType) || "_pdl-datastream._tcp".equals(normType)) {
            return "Printer (mDNS)";
        }
        if ("_raop._tcp".equals(normType) || "_spotify-connect._tcp".equals(normType) || "_sonos._tcp".equals(normType)) {
            return "Speaker / Audio (mDNS)";
        }
        if (isAppleService(normType)) return "Apple Device (mDNS)";
        return null;
    }

    private static String labelForServiceType(String normType) {
        if (normType.isEmpty()) return null;
        switch (normType) {
            case "_fc9f5ed42c8a._tcp":
                return "Quick Share";
            case "_companion-link._tcp":
                return "Apple Companion";
            case "_apple-mobdev2._tcp":
                return "Apple Mobile";
            case "_device-info._tcp":
                return "Device Info";
            case "_airplay._tcp":
                return "AirPlay";
            case "_raop._tcp":
                return "RAOP";
            case "_googlecast._tcp":
                return "Google Cast";
            case "_adb-tls-connect._tcp":
                return "ADB Wireless";
            case "_ipp._tcp":
            case "_ipps._tcp":
                return "IPP";
            case "_http._tcp":
                return "HTTP";
            case "_https._tcp":
                return "HTTPS";
            case "_ssh._tcp":
                return "SSH";
            case "_smb._tcp":
                return "SMB";
            default:
                String cleaned = normType.replaceFirst("^_", "").replaceFirst("\\._(tcp|udp)$", "");
                return cleaned.isEmpty() ? null : cleaned;
        }
    }

    private static String txtString(Map<String, byte[]> txtRaw, String key) {
        byte[] bytes = txtRaw.get(key.toLowerCase(Locale.ROOT));
        if (bytes == null || bytes.length == 0) return null;
        String val = new String(bytes, StandardCharsets.UTF_8).trim();
        return val.isEmpty() ? null : val;
    }

    private static String firstNonBlankTxt(Map<String, byte[]> txtRaw, String... keys) {
        for (String key : keys) {
            String val = txtString(txtRaw, key);
            if (val != null) return val;
        }
        return null;
    }

    private static String stripSurroundingParens(String s) {
        String t = s.trim();
        if (t.length() >= 2 && t.startsWith("(") && t.endsWith(")")) {
            return t.substring(1, t.length() - 1).trim();
        }
        return t;
    }

    private static String normalizeSeparatedMac(String raw) {
        if (!notBlank(raw)) return null;
        String trimmed = raw.trim();
        if (!SEPARATED_MAC_PATTERN.matcher(trimmed).matches()) return null;
        return normalizeMac(trimmed);
    }

    private static String normalizeMac(String raw) {
        if (!notBlank(raw)) return null;
        String cleaned = raw.trim().replaceAll("[:\\-.\\s]", "");
        if (!cleaned.matches("(?i)^[0-9a-f]{12}$")) return null;
        if (cleaned.equalsIgnoreCase("000000000000") || cleaned.equalsIgnoreCase("FFFFFFFFFFFF")) return null;
        String upper = cleaned.toUpperCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 12; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(upper, i, i + 2);
        }
        return sb.toString();
    }

    private static boolean notBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}
