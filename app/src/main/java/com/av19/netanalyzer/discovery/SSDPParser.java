package com.av19.netanalyzer.discovery;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.StringReader;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

/**
 * Pure-Java, deterministic parser for UPnP/SSDP responses and device description XMLs.
 * Free of Android dependencies so it can be unit tested directly on the JVM.
 */
public final class SSDPParser {

    private static final int MAX_MODEL_DESC_LENGTH = 60;
    private static final int MAX_BRAND_LENGTH = 25;

    private static final Set<String> PLACEHOLDERS = new HashSet<>(Arrays.asList(
            "", "unknown", "n/a", "na", "none", "null", "tbd", "default",
            "unspecified", "0", "00000000", "-", "---"
    ));

    private static final Set<String> NON_OS_PREFIXES = new HashSet<>(Arrays.asList(
            "unspecified", "unknown", "posix", "none", "n/a", "na", "os",
            "generic", "embedded", "custom", "http", "dlna", "miniupnpd", "upnp"
    ));

    private static final Set<String> GENERIC_DOMAINS = new HashSet<>(Arrays.asList(
            "upnp", "dlna", "xmlsoap", "w3", "schemas", "dial-multiscreen-org",
            "example", "localhost", "ietf", "oasis-open", "iana"
    ));

    private static final Set<String> GENERIC_MODEL_DESCRIPTIONS = new HashSet<>(Arrays.asList(
            "upnp device", "media renderer", "media server", "digital media renderer",
            "digital media server", "internet gateway device", "network device",
            "basic device", "upnp/1.0 device", "upnp av device"
    ));

    private static final Map<String, String> KNOWN_BRANDS = new LinkedHashMap<>();

    static {
        KNOWN_BRANDS.put("denon", "Denon");
        KNOWN_BRANDS.put("canon", "Canon");
        KNOWN_BRANDS.put("sony", "Sony");
        KNOWN_BRANDS.put("samsung", "Samsung");
        KNOWN_BRANDS.put("synology", "Synology");
        KNOWN_BRANDS.put("sonos", "Sonos");
        KNOWN_BRANDS.put("microsoft", "Microsoft");
        KNOWN_BRANDS.put("philips", "Philips");
        KNOWN_BRANDS.put("meethue", "Philips");
        KNOWN_BRANDS.put("lge", "LG");
        KNOWN_BRANDS.put("lg", "LG");
        KNOWN_BRANDS.put("tp-link", "TP-Link");
        KNOWN_BRANDS.put("tplink", "TP-Link");
        KNOWN_BRANDS.put("asus", "ASUS");
        KNOWN_BRANDS.put("netgear", "Netgear");
        KNOWN_BRANDS.put("linksys", "Linksys");
        KNOWN_BRANDS.put("brother", "Brother");
        KNOWN_BRANDS.put("epson", "Epson");
        KNOWN_BRANDS.put("hp", "HP");
        KNOWN_BRANDS.put("hewlett-packard", "HP");
        KNOWN_BRANDS.put("roku", "Roku");
        KNOWN_BRANDS.put("yamaha", "Yamaha");
        KNOWN_BRANDS.put("marantz", "Marantz");
        KNOWN_BRANDS.put("onkyo", "Onkyo");
        KNOWN_BRANDS.put("broadcom", "Broadcom");
        KNOWN_BRANDS.put("hikvision", "Hikvision");
        KNOWN_BRANDS.put("ubiquiti", "Ubiquiti");
        KNOWN_BRANDS.put("ubnt", "Ubiquiti");
        KNOWN_BRANDS.put("ui", "Ubiquiti");
        KNOWN_BRANDS.put("mikrotik", "MikroTik");
        KNOWN_BRANDS.put("qnap", "QNAP");
        KNOWN_BRANDS.put("google", "Google");
        KNOWN_BRANDS.put("apple", "Apple");
        KNOWN_BRANDS.put("xiaomi", "Xiaomi");
        KNOWN_BRANDS.put("bose", "Bose");
        KNOWN_BRANDS.put("pioneer", "Pioneer");
        KNOWN_BRANDS.put("panasonic", "Panasonic");
        KNOWN_BRANDS.put("avm", "AVM");
        KNOWN_BRANDS.put("fritz", "AVM");
    }

    private static final Pattern UPNP_VERSION_SPLIT = Pattern.compile("(?i)\\bUPnP/\\d");
    private static final Pattern KNOWN_OS_PATTERN = Pattern.compile(
            "(?i)(Microsoft-Windows-NT|Microsoft-Windows|Windows\\s+NT|Windows|Mac\\s+OS\\s+X|macOS|Darwin|Linux|Android|iOS|FreeBSD|OpenBSD|NetBSD|FreeRTOS|VxWorks|ThreadX|QNX|RTOS|Ubuntu|Debian|OpenWrt|DD-WRT|RouterOS|Tizen|webOS|Roku)(?:/([0-9][0-9A-Za-z._-]*)|\\s+([0-9][0-9A-Za-z._-]*))?"
    );
    private static final Pattern BARE_AMPERSAND_PATTERN = Pattern.compile(
            "&(?!(?:amp|lt|gt|quot|apos|#\\d+|#x[0-9a-fA-F]+);)"
    );
    private static final Pattern ILLEGAL_XML_CHARS = Pattern.compile("[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F]");

    private static final Pattern SERVICE_URN_PATTERN = Pattern.compile(
            "(?i)^urn:([^:]+):service:([^:]+)(?::([^:\\s]+))?"
    );
    private static final Pattern WAKEUP_MAC_PATTERN = Pattern.compile(
            "(?i)\\bMAC\\s*=\\s*((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})\\b"
    );
    private static final Pattern EXPLICIT_MAC_KV_PATTERN = Pattern.compile(
            "(?i)\\b(?:wl_?mac|lan_?mac|eth_?mac|wifi_?mac|mac(?:addr|address)?)\\s*[:=]\\s*((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})\\b"
    );
    private static final Pattern SEPARATED_MAC_PATTERN = Pattern.compile(
            "(?i)^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"
    );
    private static final Pattern MAC_TAG_NAME_PATTERN = Pattern.compile(
            "(?i).*(?:^|_|wlan|lan|eth|wifi|bt|device|network)mac(?:addr|address)?$"
    );
    private static final Pattern UUID_V1_PATTERN = Pattern.compile(
            "(?i)([0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-([0-9a-f]{12}))"
    );
    private static final Pattern UUID_EXTRACT_PATTERN = Pattern.compile(
            "(?i)(uuid:[^:\\s]+)"
    );
    private static final Pattern URL_PATTERN = Pattern.compile(
            "(?i)\\b(?:https?|rtsp)://[^\\s<>\"'\\)]+"
    );
    private static final Pattern VENDOR_NS_PATTERN = Pattern.compile(
            "(?i)(?:urn:)?schemas-([a-z0-9-]+)-(?:com|org|net|de|eu|jp|co)"
    );
    private static final Pattern CORP_SUFFIX_PATTERN = Pattern.compile(
            "(?i)[,\\s]+(?:co\\.?\\s*,?\\s*ltd\\.?|corporation|corp\\.?|incorporated|inc\\.?|limited|ltd\\.?|electronics|gmbh|b\\.?v\\.?|llc|a\\.?g\\.?|s\\.?a\\.?|plc)\\s*$"
    );
    private static final Pattern FALLBACK_PORT_TAG_PATTERN = Pattern.compile(
            "(?is)<(?:[A-Za-z0-9_.-]+:)?([A-Za-z0-9_-]*Port)>\\s*(\\d{1,5})\\s*</(?:[A-Za-z0-9_.-]+:)?\\1>"
    );
    private static final Pattern FALLBACK_SERVICE_TYPE_PATTERN = Pattern.compile(
            "(?is)<(?:[A-Za-z0-9_.-]+:)?serviceType>\\s*([^<]+?)\\s*</(?:[A-Za-z0-9_.-]+:)?serviceType>"
    );
    private static final Pattern FALLBACK_MAC_TAG_PATTERN = Pattern.compile(
            "(?is)<(?:[A-Za-z0-9_.-]+:)?([A-Za-z0-9_-]*mac[A-Za-z0-9_-]*)>\\s*([^<]+?)\\s*</(?:[A-Za-z0-9_.-]+:)?\\1>"
    );

    private SSDPParser() {
    }

    public static class ParsedService {
        public final String name;
        public final String version;
        public final Integer port;
        public final String description;

        public ParsedService(String name, String version, Integer port, String description) {
            this.name = name;
            this.version = version;
            this.port = port;
            this.description = description;
        }
    }

    public static class XmlDocumentEntry {
        public final String locationUrl;
        public final String xmlContent;

        public XmlDocumentEntry(String locationUrl, String xmlContent) {
            this.locationUrl = locationUrl;
            this.xmlContent = xmlContent;
        }
    }

    public static class RawSsdpData {
        public final String deviceIp;
        public final Set<String> servers = new LinkedHashSet<>();
        public final Set<String> locations = new LinkedHashSet<>();
        public final Set<String> usns = new LinkedHashSet<>();
        public final Set<String> sts = new LinkedHashSet<>();
        public final Set<String> wakeups = new LinkedHashSet<>();
        public final Set<String> userAgents = new LinkedHashSet<>();
        public final Set<String> applicationUrls = new LinkedHashSet<>();
        public final List<XmlDocumentEntry> xmlDocuments = new ArrayList<>();

        public RawSsdpData(String deviceIp) {
            this.deviceIp = deviceIp;
        }
    }

    public static class ParsedDevice {
        public String friendlyName;
        public String alternateName;
        public String manufacturer;
        public String model;
        public String serialNumber;
        public String udn;
        public String mac;
        public int macPriority;
        public String os;
        public String deviceType;
        public String presentationUrl;
        public final List<ParsedService> services = new ArrayList<>();
        public final Set<Integer> ports = new TreeSet<>();
        public final Map<Integer, String> portDescriptions = new LinkedHashMap<>();
        public boolean xmlParsed;

        public boolean isCoreComplete() {
            return notBlank(friendlyName)
                    && notBlank(manufacturer)
                    && notBlank(model)
                    && notBlank(os);
        }
    }

    private static class SingleXmlResult {
        String friendlyName;
        String alternateName;
        String manufacturer;
        String manufacturerUrl;
        String modelName;
        String modelNumber;
        String modelDescription;
        String modelUrl;
        String serialNumber;
        String udn;
        String mac;
        int macPriority;
        String deviceType;
        String presentationUrl;
        String urlBase;
        final List<String> namespaces = new ArrayList<>();
        final List<ParsedService> services = new ArrayList<>();
        final Set<Integer> ports = new TreeSet<>();
        final Map<Integer, String> portDescriptions = new LinkedHashMap<>();
        boolean parsedOk;
    }

    // ==================== HEADER & LOCATION HELPERS ====================

    public static String extractHeader(String response, String headerName) {
        if (response == null || headerName == null || headerName.isEmpty()) {
            return null;
        }
        String regex = "(?im)^" + Pattern.quote(headerName) + ":\\s*(.*?)\\s*$";
        Matcher matcher = Pattern.compile(regex).matcher(response);
        if (matcher.find()) {
            String value = matcher.group(1).trim();
            return value.isEmpty() ? null : value;
        }
        return null;
    }

    public static List<String> prioritizeLocations(
            Collection<String> locations,
            Map<String, Set<String>> locationToSts,
            int maxCount
    ) {
        if (locations == null || locations.isEmpty() || maxCount <= 0) {
            return Collections.emptyList();
        }
        List<String> unique = new ArrayList<>(new LinkedHashSet<>());
        Set<String> seen = new LinkedHashSet<>();
        for (String loc : locations) {
            if (loc != null && !loc.trim().isEmpty()) {
                seen.add(loc.trim());
            }
        }
        unique.addAll(seen);

        unique.sort(Comparator.comparingInt((String url) -> scoreLocation(url, locationToSts)).reversed());

        if (unique.size() > maxCount) {
            return new ArrayList<>(unique.subList(0, maxCount));
        }
        return unique;
    }

    private static int scoreLocation(String url, Map<String, Set<String>> locationToSts) {
        int score = 0;
        String lowerUrl = url.toLowerCase(Locale.ROOT);
        if (lowerUrl.contains("description") || lowerUrl.contains("desc") || lowerUrl.contains("root")) {
            score += 3;
        }
        if (locationToSts != null) {
            Set<String> sts = locationToSts.get(url);
            if (sts != null) {
                for (String st : sts) {
                    if (st == null) continue;
                    String lowerSt = st.toLowerCase(Locale.ROOT);
                    if (lowerSt.equals("upnp:rootdevice")) score += 10;
                    else if (lowerSt.contains("mediarenderer")) score += 7;
                    else if (lowerSt.contains("mediaserver")) score += 6;
                    else if (lowerSt.contains("internetgatewaydevice")) score += 6;
                    else if (lowerSt.contains("aiosdevice")) score += 6;
                    else if (lowerSt.contains(":device:basic:")) score += 4;
                    else if (lowerSt.contains("dial")) score += 2;
                }
            }
        }
        return score;
    }

    // ==================== OS EXTRACTION ====================

    public static String extractOs(Collection<String> servers, Collection<String> userAgents) {
        List<String> candidates = new ArrayList<>();
        if (servers != null) candidates.addAll(servers);
        if (userAgents != null) candidates.addAll(userAgents);

        String bestOs = null;
        int bestScore = -1;

        for (String raw : candidates) {
            if (raw == null || raw.trim().isEmpty()) continue;
            OsCandidate candidate = parseOsCandidate(raw.trim());
            if (candidate != null && candidate.score > bestScore) {
                bestScore = candidate.score;
                bestOs = candidate.value;
            }
        }
        return bestOs;
    }

    private static class OsCandidate {
        final String value;
        final int score;

        OsCandidate(String value, int score) {
            this.value = value;
            this.score = score;
        }
    }

    private static OsCandidate parseOsCandidate(String header) {
        String prefix = header;
        Matcher splitMatcher = UPNP_VERSION_SPLIT.matcher(header);
        if (splitMatcher.find()) {
            prefix = header.substring(0, splitMatcher.start());
        }
        prefix = prefix.replaceAll("[,;\\s]+$", "").trim();

        // 1. Check for known OS patterns in the prefix first
        OsCandidate knownInPrefix = matchKnownOs(prefix, 2);
        if (knownInPrefix != null) {
            return knownInPrefix;
        }

        // 2. Check for known OS patterns anywhere in the header (e.g., after UPnP/ or comma)
        OsCandidate knownAnywhere = matchKnownOs(header, 0);
        if (knownAnywhere != null) {
            return knownAnywhere;
        }

        // 3. Accept a valid non-generic prefix (e.g., custom OS/1.2) with lower score
        if (!prefix.isEmpty() && !isNonOsPrefix(prefix)) {
            String normalized = normalizeOsSlash(prefix);
            if (normalized != null && !normalized.isEmpty()) {
                boolean hasVersion = normalized.matches(".*\\d.*");
                return new OsCandidate(normalized, hasVersion ? 20 : 10);
            }
        }

        return null;
    }

    private static OsCandidate matchKnownOs(String text, int bonus) {
        if (text == null || text.isEmpty()) return null;
        Matcher m = KNOWN_OS_PATTERN.matcher(text);
        if (!m.find()) return null;

        String rawName = m.group(1).trim();
        String version = m.group(2) != null ? m.group(2) : m.group(3);
        String name = normalizeKnownOsName(rawName);
        if (version != null && !version.isEmpty()) {
            version = version.replaceAll("[,;]+$", "");
            return new OsCandidate(name + " " + version, 100 + bonus);
        }
        return new OsCandidate(name, 50 + bonus);
    }

    private static String normalizeKnownOsName(String raw) {
        String lower = raw.toLowerCase(Locale.ROOT).replaceAll("\\s+", " ").trim();
        if (lower.equals("microsoft-windows-nt") || lower.equals("microsoft-windows") || lower.equals("windows nt")) {
            return "Windows";
        }
        if (lower.equals("windows")) return "Windows";
        if (lower.equals("linux")) return "Linux";
        if (lower.equals("darwin")) return "Darwin";
        if (lower.equals("mac os x")) return "Mac OS X";
        if (lower.equals("macos")) return "macOS";
        if (lower.equals("android")) return "Android";
        if (lower.equals("ios")) return "iOS";
        if (lower.equals("freebsd")) return "FreeBSD";
        if (lower.equals("openbsd")) return "OpenBSD";
        if (lower.equals("netbsd")) return "NetBSD";
        if (lower.equals("freertos")) return "FreeRTOS";
        if (lower.equals("vxworks")) return "VxWorks";
        if (lower.equals("threadx")) return "ThreadX";
        if (lower.equals("qnx")) return "QNX";
        if (lower.equals("rtos")) return "RTOS";
        if (lower.equals("ubuntu")) return "Ubuntu";
        if (lower.equals("debian")) return "Debian";
        if (lower.equals("openwrt")) return "OpenWrt";
        if (lower.equals("dd-wrt")) return "DD-WRT";
        if (lower.equals("routeros")) return "RouterOS";
        if (lower.equals("tizen")) return "Tizen";
        if (lower.equals("webos")) return "webOS";
        if (lower.equals("roku")) return "Roku";
        return raw;
    }

    private static boolean isNonOsPrefix(String prefix) {
        String token = prefix.split("[/\\s,;]+")[0].toLowerCase(Locale.ROOT).trim();
        if (token.isEmpty()) return true;
        return NON_OS_PREFIXES.contains(token);
    }

    private static String normalizeOsSlash(String value) {
        String trimmed = value.replaceAll("[,;\\s]+$", "").trim();
        int slashIdx = trimmed.indexOf('/');
        if (slashIdx > 0 && slashIdx < trimmed.length() - 1) {
            String left = trimmed.substring(0, slashIdx).trim();
            String right = trimmed.substring(slashIdx + 1).trim();
            return (left + " " + right).replaceAll("\\s+", " ").trim();
        }
        return trimmed.replaceAll("\\s+", " ").trim();
    }

    // ==================== MAIN PARSE ENTRY POINT ====================

    public static ParsedDevice parse(RawSsdpData raw) {
        ParsedDevice result = new ParsedDevice();
        if (raw == null) {
            return result;
        }

        // 1. OS from SERVER / X-USER-AGENT
        result.os = extractOs(raw.servers, raw.userAgents);

        // 2. Ports from LOCATION and Application-URL headers
        for (String loc : raw.locations) {
            Integer port = extractPortFromUrl(loc);
            if (port != null) {
                result.ports.add(port);
            }
        }
        for (String appUrl : raw.applicationUrls) {
            Integer port = extractPortFromUrl(appUrl);
            if (port != null) {
                result.ports.add(port);
                result.portDescriptions.putIfAbsent(port, "DIAL");
            }
        }

        // 3. MAC candidate #1: WAKEUP header (highest SSDP priority = 1)
        String wakeupMac = extractMacFromWakeups(raw.wakeups);
        if (wakeupMac != null) {
            result.mac = wakeupMac;
            result.macPriority = 1;
        }

        String xmlMac = null;
        int xmlMacPriority = 0;
        String serialMac = null;
        List<String> deviceTypeCandidates = new ArrayList<>();
        Map<String, Integer> serviceIndexByKey = new LinkedHashMap<>();

        // 4. Parse and merge each XML document
        for (XmlDocumentEntry entry : raw.xmlDocuments) {
            if (entry == null) continue;
            if (notBlank(entry.locationUrl)) {
                Integer docPort = extractPortFromUrl(entry.locationUrl);
                if (docPort != null) {
                    result.ports.add(docPort);
                }
            }
            if (!notBlank(entry.xmlContent)) continue;
            SingleXmlResult xr = parseSingleXml(entry.xmlContent, entry.locationUrl, raw.deviceIp);
            if (!xr.parsedOk) continue;

            result.xmlParsed = true;

            // Resolve manufacturer for this document (with URL / namespace fallback)
            String docManufacturer = cleanPlaceholder(xr.manufacturer);
            if (docManufacturer == null) {
                docManufacturer = inferBrandFromUrl(xr.manufacturerUrl);
            }
            if (docManufacturer == null) {
                docManufacturer = inferBrandFromUrl(xr.modelUrl);
            }
            if (docManufacturer == null) {
                docManufacturer = inferBrandFromNamespaces(xr.namespaces);
            }

            // Build model for this document
            String docModel = buildModel(docManufacturer, xr.modelName, xr.modelNumber, xr.modelDescription);

            // Merge core fields
            String fn = cleanPlaceholder(xr.friendlyName);
            if (fn != null && result.friendlyName == null) {
                result.friendlyName = fn;
            }
            String alt = cleanPlaceholder(xr.alternateName);
            if (alt != null && result.alternateName == null) {
                result.alternateName = alt;
            }
            if (docManufacturer != null && result.manufacturer == null) {
                result.manufacturer = docManufacturer;
            }
            if (docModel != null) {
                if (result.model == null || docModel.length() > result.model.length()) {
                    result.model = docModel;
                }
            }
            String serial = cleanPlaceholder(xr.serialNumber);
            if (serial != null && result.serialNumber == null) {
                result.serialNumber = serial;
            }
            if (serialMac == null && serial != null && SEPARATED_MAC_PATTERN.matcher(serial).matches()) {
                serialMac = normalizeMac(serial);
            }
            if (xr.mac != null && (xmlMac == null || xr.macPriority > xmlMacPriority)) {
                xmlMac = xr.mac;
                xmlMacPriority = xr.macPriority;
            }
            String udn = normalizeUdn(xr.udn);
            if (udn != null && result.udn == null) {
                result.udn = udn;
            }
            if (notBlank(xr.presentationUrl) && result.presentationUrl == null) {
                result.presentationUrl = xr.presentationUrl.trim();
            }
            if (notBlank(xr.deviceType)) {
                deviceTypeCandidates.add(xr.deviceType.trim());
            }

            // Merge ports & descriptions
            result.ports.addAll(xr.ports);
            for (Map.Entry<Integer, String> pe : xr.portDescriptions.entrySet()) {
                result.portDescriptions.putIfAbsent(pe.getKey(), pe.getValue());
            }

            // Merge services (deduplicated by name + version, enriching null-port entries)
            for (ParsedService svc : xr.services) {
                addServiceIfUnique(result.services, serviceIndexByKey, svc);
            }
        }

        // If friendlyName is still missing, use alternateName if available
        if (result.friendlyName == null && result.alternateName != null) {
            result.friendlyName = result.alternateName;
        }

        // 5. Fallback UDN from USN headers
        if (result.udn == null) {
            for (String usn : raw.usns) {
                String extracted = extractUdnFromUsn(usn);
                if (extracted != null) {
                    result.udn = extracted;
                    break;
                }
            }
        }

        // 6. Fallback services & device types from ST and USN headers
        for (String st : raw.sts) {
            if (st == null) continue;
            ParsedService svc = parseServiceFromUrn(st, null);
            if (svc != null) {
                addServiceIfUnique(result.services, serviceIndexByKey, svc);
            }
            deviceTypeCandidates.add(st.trim());
        }
        for (String usn : raw.usns) {
            if (usn == null) continue;
            int sep = usn.indexOf("::");
            if (sep >= 0 && sep + 2 < usn.length()) {
                String tail = usn.substring(sep + 2).trim();
                ParsedService svc = parseServiceFromUrn(tail, null);
                if (svc != null) {
                    addServiceIfUnique(result.services, serviceIndexByKey, svc);
                }
                deviceTypeCandidates.add(tail);
            }
        }

        // 7. MAC priority resolution: WAKEUP (1) > root XML tag (1) > extension/serial/UUID (0)
        if (xmlMac != null && (result.mac == null || xmlMacPriority > result.macPriority)) {
            result.mac = xmlMac;
            result.macPriority = xmlMacPriority;
        }
        if (result.mac == null && serialMac != null) {
            result.mac = serialMac;
            result.macPriority = 0;
        }
        if (result.mac == null) {
            String uuidMac = extractMacFromUuid(result.udn);
            if (uuidMac == null) {
                for (String usn : raw.usns) {
                    uuidMac = extractMacFromUuid(usn);
                    if (uuidMac != null) break;
                }
            }
            if (uuidMac != null) {
                result.mac = uuidMac;
                result.macPriority = 0;
            }
        }

        // 8. Device type classification (prefer specific over generic)
        result.deviceType = classifyDeviceType(deviceTypeCandidates);

        return result;
    }

    // ==================== SINGLE XML PARSING ====================

    private static SingleXmlResult parseSingleXml(String rawXml, String locationUrl, String deviceIp) {
        SingleXmlResult xr = new SingleXmlResult();
        String cleaned = sanitizeXmlForParsing(rawXml);
        if (cleaned.isEmpty()) {
            return xr;
        }

        String locationHost = extractHostFromUrl(locationUrl);

        Document doc = tryParseDom(cleaned);
        if (doc == null) {
            String fixedAmp = BARE_AMPERSAND_PATTERN.matcher(cleaned).replaceAll("&amp;");
            if (!fixedAmp.equals(cleaned)) {
                doc = tryParseDom(fixedAmp);
            }
        }

        if (doc != null) {
            xr.parsedOk = true;
            extractFromDom(doc, locationUrl, locationHost, deviceIp, xr);
        } else {
            parseMalformedXmlFallback(cleaned, locationUrl, locationHost, deviceIp, xr);
        }

        return xr;
    }

    private static String sanitizeXmlForParsing(String rawXml) {
        if (rawXml == null) return "";
        String s = rawXml;
        if (s.startsWith("\uFEFF")) {
            s = s.substring(1);
        }
        int firstLt = s.indexOf('<');
        if (firstLt > 0) {
            s = s.substring(firstLt);
        } else if (firstLt < 0) {
            return "";
        }
        s = ILLEGAL_XML_CHARS.matcher(s).replaceAll("");
        return s.trim();
    }

    private static Document tryParseDom(String xml) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setExpandEntityReferences(false);
            trySetXIncludeDisabled(factory);
            trySetFeature(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
            trySetFeature(factory, "http://xml.org/sax/features/external-general-entities", false);
            trySetFeature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
            trySetFeature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(new org.xml.sax.helpers.DefaultHandler());
            return builder.parse(new InputSource(new StringReader(xml)));
        } catch (Exception e) {
            return null;
        }
    }

    private static void trySetXIncludeDisabled(DocumentBuilderFactory factory) {
        try {
            factory.setXIncludeAware(false);
        } catch (Exception ignored) {
            // Some Android XML parsers reject optional XInclude configuration
        }
    }

    private static void trySetFeature(DocumentBuilderFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (Exception ignored) {
            // Some Android XML parsers reject optional Xerces features
        }
    }

    private static void extractFromDom(
            Document doc,
            String locationUrl,
            String locationHost,
            String deviceIp,
            SingleXmlResult xr
    ) {
        Element root = doc.getDocumentElement();
        if (root == null) return;

        collectNamespaces(root, xr.namespaces);

        // Read direct child URLBase if present
        Element urlBaseElem = findDirectChild(root, "URLBase");
        if (urlBaseElem != null) {
            String ub = trimmedText(urlBaseElem);
            if (notBlank(ub)) {
                xr.urlBase = ub;
                addLocalUrlPort(ub, deviceIp, locationHost, xr.ports);
            }
        }

        // Locate root <device> element (either direct child of <root>, or <root> itself if it's <device>)
        Element rootDevice = "device".equalsIgnoreCase(localNameOf(root))
                ? root
                : findDirectChild(root, "device");

        if (rootDevice != null) {
            collectNamespaces(rootDevice, xr.namespaces);
            extractDirectDeviceMetadata(rootDevice, xr);

            if (notBlank(xr.presentationUrl)) {
                addLocalUrlPort(xr.presentationUrl, deviceIp, locationHost, xr.ports);
            }

            // Prefer URLBase only if it specifies an explicit port, or locationUrl has none
            String effectiveBase = (notBlank(xr.urlBase) && (hasExplicitPort(xr.urlBase) || !hasExplicitPort(locationUrl)))
                    ? xr.urlBase
                    : locationUrl;
            collectServicesRecursive(rootDevice, effectiveBase, deviceIp, locationHost, xr);
        }

        // Traverse whole XML tree for *Port tags, MAC tags, and embedded device-local URLs
        traverseTreeForExtensions(root, deviceIp, locationHost, xr);
    }

    private static void extractDirectDeviceMetadata(Element deviceElem, SingleXmlResult xr) {
        NodeList children = deviceElem.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) node;
            String name = localNameOf(el);
            if (name == null) continue;
            String lower = name.toLowerCase(Locale.ROOT);

            // Skip nested containers
            if (lower.equals("devicelist") || lower.equals("servicelist") || lower.equals("iconlist")) {
                continue;
            }

            String text = trimmedText(el);
            if (!notBlank(text)) continue;

            switch (lower) {
                case "devicetype":
                    if (xr.deviceType == null) xr.deviceType = text;
                    break;
                case "friendlyname":
                    if (xr.friendlyName == null) xr.friendlyName = text;
                    break;
                case "roomname":
                case "displayname":
                case "x_friendlyname":
                case "devicename":
                    if (xr.alternateName == null) xr.alternateName = text;
                    break;
                case "manufacturer":
                    if (xr.manufacturer == null) xr.manufacturer = text;
                    break;
                case "manufacturerurl":
                    if (xr.manufacturerUrl == null) xr.manufacturerUrl = text;
                    break;
                case "modeldescription":
                    if (xr.modelDescription == null) xr.modelDescription = text;
                    break;
                case "modelname":
                    if (xr.modelName == null) xr.modelName = text;
                    break;
                case "modelnumber":
                    if (xr.modelNumber == null) xr.modelNumber = text;
                    break;
                case "modelurl":
                    if (xr.modelUrl == null) xr.modelUrl = text;
                    break;
                case "serialnumber":
                    if (xr.serialNumber == null) xr.serialNumber = text;
                    break;
                case "udn":
                    if (xr.udn == null) xr.udn = text;
                    break;
                case "presentationurl":
                    if (xr.presentationUrl == null) xr.presentationUrl = text;
                    break;
                default:
                    if (xr.mac == null && isMacTagName(name)) {
                        String mac = normalizeMac(text);
                        if (mac != null) {
                            xr.mac = mac;
                            xr.macPriority = 1;
                        }
                    }
                    break;
            }
        }
    }

    private static void collectServicesRecursive(
            Element deviceElem,
            String baseUrl,
            String deviceIp,
            String locationHost,
            SingleXmlResult xr
    ) {
        NodeList children = deviceElem.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() != Node.ELEMENT_NODE) continue;
            Element el = (Element) node;
            String lower = lowerLocalNameOf(el);

            if ("servicelist".equals(lower)) {
                NodeList serviceNodes = el.getChildNodes();
                for (int j = 0; j < serviceNodes.getLength(); j++) {
                    Node sNode = serviceNodes.item(j);
                    if (sNode.getNodeType() != Node.ELEMENT_NODE) continue;
                    Element sEl = (Element) sNode;
                    if (!"service".equals(lowerLocalNameOf(sEl))) continue;

                    String serviceType = directChildText(sEl, "serviceType");
                    String controlUrl = directChildText(sEl, "controlURL");
                    String scpdUrl = directChildText(sEl, "SCPDURL");
                    String eventSubUrl = directChildText(sEl, "eventSubURL");

                    Integer svcPort = extractServiceUrlPort(controlUrl, baseUrl, deviceIp, locationHost, xr.ports);
                    if (svcPort == null) {
                        svcPort = extractServiceUrlPort(eventSubUrl, baseUrl, deviceIp, locationHost, xr.ports);
                    }
                    if (svcPort == null) {
                        svcPort = extractServiceUrlPort(scpdUrl, baseUrl, deviceIp, locationHost, xr.ports);
                    }

                    ParsedService parsed = parseServiceFromUrn(serviceType, svcPort);
                    if (parsed != null) {
                        xr.services.add(parsed);
                    }
                }
            } else if ("devicelist".equals(lower)) {
                NodeList subDevices = el.getChildNodes();
                for (int j = 0; j < subDevices.getLength(); j++) {
                    Node dNode = subDevices.item(j);
                    if (dNode.getNodeType() != Node.ELEMENT_NODE) continue;
                    Element dEl = (Element) dNode;
                    if ("device".equals(lowerLocalNameOf(dEl))) {
                        collectServicesRecursive(dEl, baseUrl, deviceIp, locationHost, xr);
                    }
                }
            }
        }
    }

    private static Integer extractServiceUrlPort(
            String rawUrl,
            String baseUrl,
            String deviceIp,
            String locationHost,
            Set<Integer> ports
    ) {
        if (!notBlank(rawUrl)) return null;
        String trimmed = rawUrl.trim();
        if (trimmed.contains("://")) {
            Integer port = extractPortIfLocalUrl(trimmed, deviceIp, locationHost);
            if (port != null) {
                ports.add(port);
            }
            return port;
        }
        // Relative URL: resolve against baseUrl if present
        if (notBlank(baseUrl)) {
            Integer port = extractPortIfLocalUrl(baseUrl, deviceIp, locationHost);
            if (port != null) {
                ports.add(port);
            }
            return port;
        }
        return null;
    }

    private static void traverseTreeForExtensions(
            Element elem,
            String deviceIp,
            String locationHost,
            SingleXmlResult xr
    ) {
        String localName = localNameOf(elem);
        String lower = localName != null ? localName.toLowerCase(Locale.ROOT) : "";

        // Never extract URL ports from external marketing tags
        boolean isExternalUrlTag = lower.equals("manufacturerurl")
                || lower.equals("modelurl")
                || lower.equals("devicetype")
                || lower.equals("servicetype")
                || lower.equals("serviceid");

        boolean hasChildElement = hasElementChild(elem);
        if (!hasChildElement) {
            String text = trimmedText(elem);
            if (notBlank(text)) {
                // 1. Port tags (*Port or port)
                if (localName != null && (lower.endsWith("port") || lower.equals("port"))) {
                    Integer port = parseValidPort(text);
                    if (port != null) {
                        String desc = derivePortDescription(elem, localName);
                        xr.ports.add(port);
                        xr.portDescriptions.putIfAbsent(port, desc);
                        xr.services.add(new ParsedService(desc, null, port, localName));
                    }
                }

                // 2. MAC tags
                if (xr.mac == null && localName != null && isMacTagName(localName)) {
                    String mac = normalizeMac(text);
                    if (mac != null) {
                        xr.mac = mac;
                        xr.macPriority = 0;
                    }
                }

                // 3. Explicit mac= / wl_mac= inside vendor strings (e.g. Samsung ProductCap)
                if (xr.mac == null && text.toLowerCase(Locale.ROOT).contains("mac")) {
                    Matcher m = EXPLICIT_MAC_KV_PATTERN.matcher(text);
                    if (m.find()) {
                        xr.mac = normalizeMac(m.group(1));
                        xr.macPriority = 0;
                    }
                }

                // 4. Embedded device-local URLs inside vendor extension tags
                if (!isExternalUrlTag && (text.contains("://"))) {
                    Matcher um = URL_PATTERN.matcher(text);
                    while (um.find()) {
                        addLocalUrlPort(um.group(), deviceIp, locationHost, xr.ports);
                    }
                }
            }
        }

        // Recurse children
        NodeList children = elem.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                traverseTreeForExtensions((Element) child, deviceIp, locationHost, xr);
            }
        }
    }

    private static String derivePortDescription(Element elem, String localName) {
        String raw = localName;
        if (raw.equalsIgnoreCase("port")) {
            Node parent = elem.getParentNode();
            if (parent instanceof Element) {
                String parentName = localNameOf((Element) parent);
                if (notBlank(parentName)) {
                    raw = parentName;
                }
            }
        }
        String cleaned = raw.replaceAll("(?i)^X_+", "");
        cleaned = cleaned.replaceAll("(?i)_?Port$", "");
        cleaned = cleaned.replace('_', ' ').trim();
        return cleaned.isEmpty() ? raw : cleaned;
    }

    private static void parseMalformedXmlFallback(
            String xml,
            String locationUrl,
            String locationHost,
            String deviceIp,
            SingleXmlResult xr
    ) {
        xr.friendlyName = extractFirstTagRegex(xml, "friendlyName");
        xr.alternateName = extractFirstTagRegex(xml, "roomName");
        if (xr.alternateName == null) xr.alternateName = extractFirstTagRegex(xml, "displayName");
        xr.manufacturer = extractFirstTagRegex(xml, "manufacturer");
        xr.manufacturerUrl = extractFirstTagRegex(xml, "manufacturerURL");
        xr.modelName = extractFirstTagRegex(xml, "modelName");
        xr.modelNumber = extractFirstTagRegex(xml, "modelNumber");
        xr.modelDescription = extractFirstTagRegex(xml, "modelDescription");
        xr.modelUrl = extractFirstTagRegex(xml, "modelURL");
        xr.serialNumber = extractFirstTagRegex(xml, "serialNumber");
        xr.udn = extractFirstTagRegex(xml, "UDN");
        xr.deviceType = extractFirstTagRegex(xml, "deviceType");
        xr.presentationUrl = extractFirstTagRegex(xml, "presentationURL");
        xr.urlBase = extractFirstTagRegex(xml, "URLBase");

        if (notBlank(xr.urlBase)) addLocalUrlPort(xr.urlBase, deviceIp, locationHost, xr.ports);
        if (notBlank(xr.presentationUrl)) addLocalUrlPort(xr.presentationUrl, deviceIp, locationHost, xr.ports);
        if (notBlank(locationUrl)) addLocalUrlPort(locationUrl, deviceIp, locationHost, xr.ports);

        Matcher pm = FALLBACK_PORT_TAG_PATTERN.matcher(xml);
        while (pm.find()) {
            String tagName = pm.group(1);
            Integer port = parseValidPort(pm.group(2));
            if (port != null) {
                String desc = tagName.replaceAll("(?i)^X_+", "").replaceAll("(?i)_?Port$", "").replace('_', ' ').trim();
                if (desc.isEmpty()) desc = tagName;
                xr.ports.add(port);
                xr.portDescriptions.putIfAbsent(port, desc);
                xr.services.add(new ParsedService(desc, null, port, tagName));
            }
        }

        Matcher sm = FALLBACK_SERVICE_TYPE_PATTERN.matcher(xml);
        while (sm.find()) {
            ParsedService svc = parseServiceFromUrn(sm.group(1).trim(), null);
            if (svc != null) xr.services.add(svc);
        }

        Matcher mm = FALLBACK_MAC_TAG_PATTERN.matcher(xml);
        while (mm.find()) {
            String tagName = mm.group(1);
            if (isMacTagName(tagName)) {
                String mac = normalizeMac(mm.group(2).trim());
                if (mac != null) {
                    xr.mac = mac;
                    break;
                }
            }
        }

        xr.parsedOk = xr.friendlyName != null
                || xr.manufacturer != null
                || xr.modelName != null
                || xr.modelNumber != null
                || xr.serialNumber != null
                || xr.udn != null
                || xr.deviceType != null
                || !xr.services.isEmpty()
                || !xr.ports.isEmpty();
    }

    private static String extractFirstTagRegex(String xml, String tagName) {
        Pattern p = Pattern.compile(
                "(?is)<(?:[A-Za-z0-9_.-]+:)?" + Pattern.quote(tagName) + "(?:\\s[^>]*)?>\\s*([^<]+?)\\s*</(?:[A-Za-z0-9_.-]+:)?" + Pattern.quote(tagName) + ">"
        );
        Matcher m = p.matcher(xml);
        if (m.find()) {
            String val = unescapeBasicEntities(m.group(1).trim());
            return val.isEmpty() ? null : val;
        }
        return null;
    }

    private static String unescapeBasicEntities(String s) {
        return s.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'");
    }

    // ==================== FIELD SYNTHESIS ====================

    private static String cleanPlaceholder(String value) {
        if (value == null) return null;
        String trimmed = value.replaceAll("\\s+", " ").trim();
        if (PLACEHOLDERS.contains(trimmed.toLowerCase(Locale.ROOT))) {
            return null;
        }
        return trimmed;
    }

    private static String buildModel(String manufacturer, String rawModelName, String rawModelNumber, String rawModelDesc) {
        String modelName = cleanPlaceholder(rawModelName);
        String modelNumber = cleanPlaceholder(rawModelNumber);
        String modelDesc = cleanPlaceholder(rawModelDesc);

        String combined = null;
        if (modelName != null && modelNumber != null) {
            if (isTrivialModelNumber(modelNumber) || containsNormalized(modelName, modelNumber)) {
                combined = modelName;
            } else if (containsNormalized(modelNumber, modelName)) {
                combined = modelNumber;
            } else {
                combined = modelName + " " + modelNumber;
            }
        } else if (modelName != null) {
            combined = modelName;
        } else if (modelNumber != null && !isTrivialModelNumber(modelNumber)) {
            combined = modelNumber;
        } else if (modelDesc != null
                && modelDesc.length() <= MAX_MODEL_DESC_LENGTH
                && !GENERIC_MODEL_DESCRIPTIONS.contains(modelDesc.toLowerCase(Locale.ROOT))) {
            combined = modelDesc;
        }

        if (combined == null) return null;

        if (manufacturer != null) {
            String shortBrand = shortenBrand(manufacturer);
            if (notBlank(shortBrand)
                    && shortBrand.length() <= MAX_BRAND_LENGTH
                    && !containsNormalized(combined, shortBrand)) {
                combined = shortBrand + " " + combined;
            }
        }
        return combined.replaceAll("\\s+", " ").trim();
    }

    private static boolean isTrivialModelNumber(String modelNumber) {
        String lower = modelNumber.toLowerCase(Locale.ROOT).trim();
        return lower.equals("1") || lower.equals("1.0") || lower.equals("0.0") || lower.equals("v1") || lower.equals("v1.0");
    }

    private static String shortenBrand(String manufacturer) {
        String s = manufacturer.trim();
        String prev;
        do {
            prev = s;
            s = CORP_SUFFIX_PATTERN.matcher(s).replaceAll("").trim();
        } while (!s.equals(prev));
        return s.replaceAll("[,\\s]+$", "").trim();
    }

    private static boolean containsNormalized(String haystack, String needle) {
        String h = haystack.toLowerCase(Locale.ROOT).replaceAll("[\\s\\-_]+", "");
        String n = needle.toLowerCase(Locale.ROOT).replaceAll("[\\s\\-_]+", "");
        return !n.isEmpty() && h.contains(n);
    }

    private static String inferBrandFromUrl(String url) {
        if (!notBlank(url)) return null;
        try {
            URI uri = URI.create(url.trim());
            String host = uri.getHost();
            if (!notBlank(host)) return null;
            host = host.toLowerCase(Locale.ROOT);
            if (host.startsWith("www.")) host = host.substring(4);
            String[] parts = host.split("\\.");
            if (parts.length < 2) return null;
            String sld = parts[parts.length - 2];
            if (sld.equals("co") || sld.equals("com") || sld.equals("org") || sld.equals("net")) {
                if (parts.length >= 3) {
                    sld = parts[parts.length - 3];
                }
            }
            if (GENERIC_DOMAINS.contains(sld)) return null;
            String known = KNOWN_BRANDS.get(sld);
            if (known != null) return known;
            if (sld.length() >= 3 && sld.matches("[a-z0-9-]+")) {
                return Character.toUpperCase(sld.charAt(0)) + sld.substring(1);
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    private static String inferBrandFromNamespaces(List<String> namespaces) {
        for (String ns : namespaces) {
            if (!notBlank(ns)) continue;
            Matcher m = VENDOR_NS_PATTERN.matcher(ns);
            if (m.find()) {
                String token = m.group(1).toLowerCase(Locale.ROOT);
                if (GENERIC_DOMAINS.contains(token) || token.equals("upnp") || token.equals("dlna")) {
                    continue;
                }
                String known = KNOWN_BRANDS.get(token);
                if (known != null) return known;
                if (token.length() >= 3) {
                    return Character.toUpperCase(token.charAt(0)) + token.substring(1);
                }
            }
        }
        return null;
    }

    private static void collectNamespaces(Element elem, List<String> namespaces) {
        NamedNodeMap attrs = elem.getAttributes();
        if (attrs == null) return;
        for (int i = 0; i < attrs.getLength(); i++) {
            Node attr = attrs.item(i);
            String name = attr.getNodeName();
            if (name != null && (name.equals("xmlns") || name.startsWith("xmlns:"))) {
                String value = attr.getNodeValue();
                if (notBlank(value)) {
                    namespaces.add(value.trim());
                }
            }
        }
    }

    // ==================== MAC & UDN HELPERS ====================

    private static String extractMacFromWakeups(Collection<String> wakeups) {
        if (wakeups == null) return null;
        for (String w : wakeups) {
            if (!notBlank(w)) continue;
            Matcher m = WAKEUP_MAC_PATTERN.matcher(w);
            if (m.find()) {
                String mac = normalizeMac(m.group(1));
                if (mac != null) return mac;
            }
        }
        return null;
    }

    private static boolean isMacTagName(String localName) {
        String lower = localName.toLowerCase(Locale.ROOT);
        if (lower.contains("macro") || lower.contains("machine")) {
            return false;
        }
        return MAC_TAG_NAME_PATTERN.matcher(localName).matches();
    }

    public static String normalizeMac(String raw) {
        if (!notBlank(raw)) return null;
        String cleaned = raw.trim().replaceAll("[:\\-.\\s]", "");
        if (!cleaned.matches("(?i)^[0-9a-f]{12}$")) {
            return null;
        }
        if (cleaned.equalsIgnoreCase("000000000000") || cleaned.equalsIgnoreCase("FFFFFFFFFFFF")) {
            return null;
        }
        StringBuilder sb = new StringBuilder(17);
        String upper = cleaned.toUpperCase(Locale.ROOT);
        for (int i = 0; i < 12; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(upper, i, i + 2);
        }
        return sb.toString();
    }

    public static String extractMacFromUuid(String input) {
        if (!notBlank(input)) return null;
        Matcher m = UUID_V1_PATTERN.matcher(input);
        if (!m.find()) return null;
        String nodeHex = m.group(2);
        if (nodeHex.equalsIgnoreCase("000000000000") || nodeHex.equalsIgnoreCase("ffffffffffff")) {
            return null;
        }
        int firstByte = Integer.parseInt(nodeHex.substring(0, 2), 16);
        if ((firstByte & 0x01) != 0) {
            // Multicast bit set => synthetic/random node, not a real IEEE MAC
            return null;
        }
        return normalizeMac(nodeHex);
    }

    private static String normalizeUdn(String rawUdn) {
        String c = cleanPlaceholder(rawUdn);
        if (c == null) return null;
        int sep = c.indexOf("::");
        if (sep > 0) c = c.substring(0, sep).trim();
        return c;
    }

    private static String extractUdnFromUsn(String usn) {
        if (!notBlank(usn)) return null;
        Matcher m = UUID_EXTRACT_PATTERN.matcher(usn);
        if (m.find()) {
            return m.group(1);
        }
        int sep = usn.indexOf("::");
        return sep > 0 ? usn.substring(0, sep).trim() : null;
    }

    // ==================== URL & PORT HELPERS ====================

    private static boolean hasExplicitPort(String url) {
        if (!notBlank(url)) return false;
        try {
            return URI.create(url.trim()).getPort() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    public static Integer extractPortFromUrl(String url) {
        if (!notBlank(url)) return null;
        try {
            URI uri = URI.create(url.trim());
            int port = uri.getPort();
            if (port >= 1 && port <= 65535) {
                return port;
            }
            String scheme = uri.getScheme();
            if (scheme == null) return null;
            switch (scheme.toLowerCase(Locale.ROOT)) {
                case "http":
                    return 80;
                case "https":
                    return 443;
                case "rtsp":
                    return 554;
                default:
                    return null;
            }
        } catch (Exception e) {
            return null;
        }
    }

    private static String extractHostFromUrl(String url) {
        if (!notBlank(url)) return null;
        try {
            return URI.create(url.trim()).getHost();
        } catch (Exception e) {
            return null;
        }
    }

    private static void addLocalUrlPort(String url, String deviceIp, String locationHost, Set<Integer> ports) {
        Integer port = extractPortIfLocalUrl(url, deviceIp, locationHost);
        if (port != null) {
            ports.add(port);
        }
    }

    private static Integer extractPortIfLocalUrl(String url, String deviceIp, String locationHost) {
        String host = extractHostFromUrl(url);
        if (!notBlank(host)) return null;
        boolean matchesDevice = (notBlank(deviceIp) && host.equalsIgnoreCase(deviceIp))
                || (notBlank(locationHost) && host.equalsIgnoreCase(locationHost));
        if (!matchesDevice) {
            return null;
        }
        return extractPortFromUrl(url);
    }

    private static Integer parseValidPort(String text) {
        try {
            int p = Integer.parseInt(text.trim());
            return (p >= 1 && p <= 65535) ? p : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // ==================== SERVICE & DEVICE TYPE HELPERS ====================

    private static ParsedService parseServiceFromUrn(String urn, Integer port) {
        if (!notBlank(urn)) return null;
        Matcher m = SERVICE_URN_PATTERN.matcher(urn.trim());
        if (!m.find()) return null;

        String rawName = m.group(2);
        String version = m.group(3);
        String name = "dial".equalsIgnoreCase(rawName) ? "DIAL" : rawName;
        return new ParsedService(name, notBlank(version) ? version : null, port, null);
    }

    private static void addServiceIfUnique(List<ParsedService> list, Map<String, Integer> indexByKey, ParsedService svc) {
        String ver = svc.version != null ? svc.version.toLowerCase(Locale.ROOT) : "";
        String key = svc.name.toLowerCase(Locale.ROOT) + "|" + ver;
        Integer existingIdx = indexByKey.get(key);
        if (existingIdx == null) {
            indexByKey.put(key, list.size());
            list.add(svc);
        } else {
            ParsedService existing = list.get(existingIdx);
            if (existing.port == null && svc.port != null) {
                list.set(existingIdx, svc);
            }
        }
    }

    private static String classifyDeviceType(List<String> candidates) {
        String best = null;
        int bestPriority = -1;

        for (String c : candidates) {
            if (!notBlank(c)) continue;
            String lower = c.toLowerCase(Locale.ROOT);
            String label = null;
            int priority = 0;

            if (lower.contains("internetgatewaydevice") || lower.contains("wanconnectiondevice") || lower.contains("wandevice")) {
                label = "Router / Gateway (UPnP)";
                priority = 10;
            } else if (lower.contains("printer")) {
                label = "Printer (UPnP)";
                priority = 9;
            } else if (lower.contains("digitalsecuritycamera") || lower.contains("ipcamera")) {
                label = "IP Camera (UPnP)";
                priority = 9;
            } else if (lower.contains("zoneplayer") || lower.contains("aiosdevice") || lower.contains("speaker")) {
                label = "Audio / Speaker (UPnP)";
                priority = 8;
            } else if (lower.contains("mediarenderer")) {
                label = "Media Renderer (UPnP)";
                priority = 7;
            } else if (lower.contains("mediaserver") || lower.contains("contentdirectory")) {
                label = "Media Server (UPnP)";
                priority = 6;
            } else if (lower.contains("lighting") || lower.contains("dimmablelight") || lower.contains("huelight")) {
                label = "Smart Lighting (UPnP)";
                priority = 6;
            } else if (lower.contains("dial-multiscreen-org")) {
                label = "Smart TV / Media Device (DIAL)";
                priority = 5;
            }

            if (label != null && priority > bestPriority) {
                bestPriority = priority;
                best = label;
            }
        }
        return best;
    }

    public static String formatServicesSummary(List<ParsedService> services, int maxItems) {
        if (services == null || services.isEmpty() || maxItems <= 0) {
            return null;
        }
        List<String> formatted = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (ParsedService svc : services) {
            if (svc == null || !notBlank(svc.name)) continue;
            StringBuilder sb = new StringBuilder(svc.name);
            if (notBlank(svc.version)) {
                sb.append(" v").append(svc.version);
            }
            if (svc.port != null && svc.port > 0) {
                sb.append(" (:").append(svc.port).append(")");
            }
            String token = sb.toString();
            if (seen.add(token)) {
                formatted.add(token);
            }
        }
        if (formatted.isEmpty()) return null;

        if (formatted.size() <= maxItems) {
            return String.join(", ", formatted);
        }
        int remaining = formatted.size() - maxItems;
        return String.join(", ", formatted.subList(0, maxItems)) + ", +" + remaining + " more";
    }

    // ==================== DOM UTILITIES ====================

    private static Element findDirectChild(Element parent, String localName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE) {
                Element el = (Element) node;
                if (localName.equalsIgnoreCase(localNameOf(el))) {
                    return el;
                }
            }
        }
        return null;
    }

    private static String directChildText(Element parent, String localName) {
        Element child = findDirectChild(parent, localName);
        return child != null ? trimmedText(child) : null;
    }

    private static boolean hasElementChild(Element elem) {
        NodeList children = elem.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            if (children.item(i).getNodeType() == Node.ELEMENT_NODE) {
                return true;
            }
        }
        return false;
    }

    private static String localNameOf(Element el) {
        String local = el.getLocalName();
        if (local != null && !local.isEmpty()) return local;
        String nodeName = el.getNodeName();
        if (nodeName == null) return null;
        int colon = nodeName.indexOf(':');
        return colon >= 0 ? nodeName.substring(colon + 1) : nodeName;
    }

    private static String lowerLocalNameOf(Element el) {
        String ln = localNameOf(el);
        return ln != null ? ln.toLowerCase(Locale.ROOT) : "";
    }

    private static String trimmedText(Element el) {
        String text = el.getTextContent();
        return text != null ? text.trim() : null;
    }

    private static boolean notBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }
}
