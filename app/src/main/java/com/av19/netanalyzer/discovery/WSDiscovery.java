package com.av19.netanalyzer.discovery;

import android.content.Context;
import android.util.Log;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.utils.CancellationToken;
import com.av19.netanalyzer.utils.NetUtils;
import com.av19.netanalyzer.utils.PreferencesManager;
import com.av19.netanalyzer.utils.ProgressCallback;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.IOException;
import java.io.StringReader;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

public class WSDiscovery implements DiscoveryMethod {

    private static final String TAG = "WSDiscovery";
    private static final String WS_DISCOVERY_MULTICAST_ADDR = "239.255.255.250";
    private static final int WS_DISCOVERY_PORT = 3702;
    private static final int DEFAULT_TIMEOUT_TOTAL_MS = 5000;
    private static final int DEFAULT_SOCKET_TIMEOUT_MS = 1000;
    private static final int DEFAULT_PROBE_DELAY_MS = 50;

    static final String NS_WSD_2005 = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
    static final String NS_WSD_2009 = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01";
    static final String ONVIF_TYPES_ELEMENT =
            "<d:Types xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">dn:NetworkVideoTransmitter</d:Types>";

    private static final String NS_WSA_2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    private static final String NS_WSA_2005 = "http://www.w3.org/2005/08/addressing";
    private static final String TO_WSD_2005 = "urn:schemas-xmlsoap-org:ws:2005:04:discovery";
    private static final String TO_WSD_2009 = "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01";

    private static final Pattern TWELVE_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{12}$");

    private final Context context;
    private final int timeoutTotalMs;
    private final int socketTimeoutMs;
    private final int probeDelayMs;
    private final boolean includeOnvif;

    public WSDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.timeoutTotalMs = DEFAULT_TIMEOUT_TOTAL_MS;
        this.socketTimeoutMs = DEFAULT_SOCKET_TIMEOUT_MS;
        this.probeDelayMs = DEFAULT_PROBE_DELAY_MS;
        this.includeOnvif = true;
    }

    public WSDiscovery() {
        this(DEFAULT_TIMEOUT_TOTAL_MS, DEFAULT_SOCKET_TIMEOUT_MS, DEFAULT_PROBE_DELAY_MS, true);
    }

    public WSDiscovery(int timeoutTotalMs, int socketTimeoutMs) {
        this(timeoutTotalMs, socketTimeoutMs, DEFAULT_PROBE_DELAY_MS, true);
    }

    public WSDiscovery(int timeoutTotalMs, int socketTimeoutMs, int probeDelayMs, boolean includeOnvif) {
        this.context = null;
        this.timeoutTotalMs = timeoutTotalMs;
        this.socketTimeoutMs = socketTimeoutMs;
        this.probeDelayMs = probeDelayMs;
        this.includeOnvif = includeOnvif;
    }

    @Override
    public String getName() {
        return "WS-Discovery";
    }

    @Override
    public List<DeviceInfo> discover(NetworkInfo network, CancellationToken token, ProgressCallback callback) {
        if (token != null && token.isCancelled()) {
            return new ArrayList<>();
        }

        int effectiveTimeoutTotal = timeoutTotalMs;
        int effectiveSocketTimeout = socketTimeoutMs;
        int effectiveProbeDelay = probeDelayMs;
        boolean effectiveIncludeOnvif = includeOnvif;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            int defaultTotal = context.getResources().getInteger(R.integer.wsd_timeout_total_default);
            int minTotal = context.getResources().getInteger(R.integer.wsd_timeout_total_min);
            int maxTotal = context.getResources().getInteger(R.integer.wsd_timeout_total_max);
            effectiveTimeoutTotal = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("wsd", "timeout_total", String.valueOf(defaultTotal)),
                    defaultTotal, minTotal, maxTotal);

            int defaultSocket = context.getResources().getInteger(R.integer.wsd_socket_timeout_default);
            int minSocket = context.getResources().getInteger(R.integer.wsd_socket_timeout_min);
            int maxSocket = context.getResources().getInteger(R.integer.wsd_socket_timeout_max);
            effectiveSocketTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("wsd", "socket_timeout", String.valueOf(defaultSocket)),
                    defaultSocket, minSocket, maxSocket);

            int defaultDelay = context.getResources().getInteger(R.integer.wsd_probe_delay_default);
            int minDelay = context.getResources().getInteger(R.integer.wsd_probe_delay_min);
            int maxDelay = context.getResources().getInteger(R.integer.wsd_probe_delay_max);
            effectiveProbeDelay = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("wsd", "probe_delay", String.valueOf(defaultDelay)),
                    defaultDelay, minDelay, maxDelay);

            effectiveIncludeOnvif = Boolean.parseBoolean(
                    pm.getMethodParam("wsd", "include_onvif", "true"));
        }

        Log.d(TAG, "Starting WS-Discovery...");
        Map<String, DeviceInfo> deviceMap = new ConcurrentHashMap<>();
        MulticastSocket socket = null;
        Runnable closeSocketListener = null;

        try {
            socket = new MulticastSocket();
            socket.setReuseAddress(true);
            socket.setSoTimeout(effectiveSocketTimeout);
            final MulticastSocket activeSocket = socket;
            closeSocketListener = activeSocket::close;
            if (token != null) {
                token.registerListener(closeSocketListener);
            }

            InetAddress group = InetAddress.getByName(WS_DISCOVERY_MULTICAST_ADDR);

            List<String> probes = buildProbes(effectiveIncludeOnvif);

            for (int i = 0; i < probes.size(); i++) {
                if (token != null && token.isCancelled()) break;

                byte[] sendData = probes.get(i).getBytes(StandardCharsets.UTF_8);
                DatagramPacket sendPacket = new DatagramPacket(sendData, sendData.length, group, WS_DISCOVERY_PORT);
                socket.send(sendPacket);
                Log.d(TAG, "WS-Discovery Probe #" + (i + 1) + " sent");

                if (effectiveProbeDelay > 0 && i < probes.size() - 1) {
                    try {
                        Thread.sleep(effectiveProbeDelay);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }

            byte[] buffer = new byte[8192];
            DatagramPacket receivePacket = new DatagramPacket(buffer, buffer.length);

            long startTime = System.currentTimeMillis();
            int lastProgress = -1;

            while ((token == null || !token.isCancelled())
                    && (System.currentTimeMillis() - startTime) < effectiveTimeoutTotal) {
                int elapsedPercent = (int) ((System.currentTimeMillis() - startTime) * 100 / effectiveTimeoutTotal);
                int currentProgress = Math.min(99, Math.max(0, elapsedPercent));
                if (currentProgress != lastProgress && callback != null) {
                    callback.onProgress(currentProgress, null);
                    lastProgress = currentProgress;
                }

                try {
                    socket.receive(receivePacket);
                    String sourceIp = receivePacket.getAddress().getHostAddress();
                    if (sourceIp == null) continue;

                    String response = new String(receivePacket.getData(), 0, receivePacket.getLength(), StandardCharsets.UTF_8);
                    ProbeMatchResult match = parseProbeMatchXml(response);
                    if (match == null) continue;

                    DeviceInfo device = deviceMap.get(sourceIp);
                    boolean isNew = false;
                    if (device == null) {
                        device = new DeviceInfo(sourceIp, null, null, new ArrayList<>());
                        deviceMap.put(sourceIp, device);
                        isNew = true;
                    }

                    applyProbeMatchToDevice(device, match);

                    if (isNew && callback != null) {
                        callback.onDeviceFound(device);
                    }
                } catch (SocketTimeoutException e) {
                    // Timeout esperado; continuar escuchando hasta timeoutTotalMs
                } catch (IOException e) {
                    if (token == null || !token.isCancelled()) {
                        Log.e(TAG, "Error receiving WS-Discovery response", e);
                    }
                }
            }

            if (callback != null && (token == null || !token.isCancelled()) && lastProgress != 100) {
                callback.onProgress(100, null);
            }

            Log.i(TAG, "WS-Discovery finished. Devices found: " + deviceMap.size());
        } catch (Exception e) {
            if (token == null || !token.isCancelled()) {
                Log.e(TAG, "WS-Discovery error", e);
            }
        } finally {
            if (token != null && closeSocketListener != null) {
                token.unregisterListener(closeSocketListener);
            }
            if (socket != null && !socket.isClosed()) {
                socket.close();
            }
        }

        return new ArrayList<>(deviceMap.values());
    }

    static List<String> buildProbes(boolean includeOnvif) {
        List<String> probes = new ArrayList<>();
        probes.add(buildProbeXml(NS_WSD_2005, null));
        if (includeOnvif) {
            probes.add(buildProbeXml(NS_WSD_2005, ONVIF_TYPES_ELEMENT));
        }
        probes.add(buildProbeXml(NS_WSD_2009, null));
        return probes;
    }

    static String buildProbeXml(String discoveryNamespace, String typesElement) {
        boolean isWsd2009 = NS_WSD_2009.equals(discoveryNamespace);
        String wsaNamespace = isWsd2009 ? NS_WSA_2005 : NS_WSA_2004;
        String toAddress = isWsd2009 ? TO_WSD_2009 : TO_WSD_2005;
        String action = discoveryNamespace + "/Probe";
        String messageId = "urn:uuid:" + UUID.randomUUID();
        String bodyContent = (typesElement == null || typesElement.trim().isEmpty())
                ? "<d:Probe/>"
                : "<d:Probe>" + typesElement + "</d:Probe>";

        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope"
                + " xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                + " xmlns:wsa=\"" + wsaNamespace + "\""
                + " xmlns:d=\"" + discoveryNamespace + "\">"
                + "<soap:Header>"
                + "<wsa:Action>" + action + "</wsa:Action>"
                + "<wsa:MessageID>" + messageId + "</wsa:MessageID>"
                + "<wsa:To>" + toAddress + "</wsa:To>"
                + "</soap:Header>"
                + "<soap:Body>"
                + bodyContent
                + "</soap:Body>"
                + "</soap:Envelope>";
    }

    static ProbeMatchResult parseProbeMatchXml(String xml) {
        if (xml == null || xml.trim().isEmpty()) {
            return null;
        }

        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            disableExternalEntities(factory);

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(null);
            Document doc = builder.parse(new InputSource(new StringReader(xml)));

            NodeList probeMatches = doc.getElementsByTagNameNS("*", "ProbeMatch");
            if (probeMatches == null || probeMatches.getLength() == 0) {
                return null;
            }

            Node probeMatchNode = probeMatches.item(0);
            if (!(probeMatchNode instanceof Element)) {
                return null;
            }

            Element probeMatch = (Element) probeMatchNode;
            String types = getChildElementText(probeMatch, "Types");
            String scopes = getChildElementText(probeMatch, "Scopes");
            String xAddrs = getChildElementText(probeMatch, "XAddrs");
            String endpointAddress = getEndpointReferenceAddress(probeMatch);

            return new ProbeMatchResult(types, scopes, xAddrs, endpointAddress);
        } catch (Exception e) {
            return null;
        }
    }

    static void applyProbeMatchToDevice(DeviceInfo device, ProbeMatchResult match) {
        if (device == null || match == null) {
            return;
        }

        if (isNotEmpty(match.types)) {
            device.addDetail("WSD_TYPES", match.types);
        }
        if (isNotEmpty(match.scopes)) {
            device.addDetail("WSD_SCOPES", decodeScopesString(match.scopes));
        }
        if (isNotEmpty(match.xAddrs)) {
            device.addDetail("WSD_XADDRS", match.xAddrs);
        }
        if (isNotEmpty(match.endpointAddress)) {
            device.addDetail("WSD_ENDPOINT", match.endpointAddress);
        }

        // Extract ports from space-separated XAddrs URLs
        if (isNotEmpty(match.xAddrs)) {
            List<Integer> openPorts = device.getOpenPorts();
            if (openPorts == null) {
                openPorts = new ArrayList<>();
            }
            String[] addrs = match.xAddrs.trim().split("\\s+");
            for (String addr : addrs) {
                int port = extractPortFromUrl(addr);
                if (port >= 1 && port <= 65535 && !openPorts.contains(port)) {
                    openPorts.add(port);
                }
            }
            device.setOpenPorts(openPorts);
        }

        // Parse metadata from space-separated Scopes URIs
        if (isNotEmpty(match.scopes)) {
            String[] scopes = match.scopes.trim().split("\\s+");
            for (String scope : scopes) {
                applyScopeToDevice(device, scope);
            }
        }

        // Infer OS / device_type from Types
        if (isNotEmpty(match.types)) {
            String types = match.types;
            String[] tokens = types.trim().split("\\s+");
            for (String t : tokens) {
                if ((t.equals("pub:Computer") || t.endsWith(":Computer")) && device.getOs() == null) {
                    device.setOs(new DeviceInfo.PriorityValue(0, "Windows"));
                }
            }
            if (types.contains("NetworkVideoTransmitter")) {
                device.addDetail("device_type", "IP Camera (ONVIF)");
            } else if (types.contains("PrintDeviceType") || types.contains("PrintServiceType")) {
                device.addDetail("device_type", "Printer (WSD)");
            }
        }
    }

    private static void disableExternalEntities(DocumentBuilderFactory factory) {
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (Exception ignored) {
        }
        try {
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        } catch (Exception ignored) {
        }
        try {
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        } catch (Exception ignored) {
        }
        try {
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        } catch (Exception ignored) {
        }
        try {
            factory.setXIncludeAware(false);
        } catch (Exception ignored) {
        }
        try {
            factory.setExpandEntityReferences(false);
        } catch (Exception ignored) {
        }
    }

    private static String getChildElementText(Element parent, String localName) {
        NodeList nodes = parent.getElementsByTagNameNS("*", localName);
        if (nodes != null && nodes.getLength() > 0) {
            String text = nodes.item(0).getTextContent();
            if (text != null) {
                String trimmed = text.trim().replaceAll("\\s+", " ");
                return trimmed.isEmpty() ? null : trimmed;
            }
        }
        return null;
    }

    private static String getEndpointReferenceAddress(Element probeMatch) {
        NodeList eprs = probeMatch.getElementsByTagNameNS("*", "EndpointReference");
        if (eprs != null && eprs.getLength() > 0 && eprs.item(0) instanceof Element) {
            return getChildElementText((Element) eprs.item(0), "Address");
        }
        return null;
    }

    private static int extractPortFromUrl(String url) {
        try {
            URI uri = URI.create(url);
            int port = uri.getPort();
            if (port > 0) {
                return port;
            }
            String scheme = uri.getScheme();
            if ("http".equalsIgnoreCase(scheme)) {
                return 80;
            }
            if ("https".equalsIgnoreCase(scheme)) {
                return 443;
            }
        } catch (Exception ignored) {
        }
        return -1;
    }

    private static void applyScopeToDevice(DeviceInfo device, String scope) {
        if (!isNotEmpty(scope)) {
            return;
        }
        String lower = scope.toLowerCase(Locale.ROOT);

        String nameVal = extractScopeValue(scope, lower, "/name/");
        if (isNotEmpty(nameVal) && device.getHostname() == null) {
            device.setHostname(new DeviceInfo.PriorityValue(0, nameVal));
            return;
        }

        String hardwareVal = extractScopeValue(scope, lower, "/hardware/");
        if (!isNotEmpty(hardwareVal)) {
            hardwareVal = extractScopeValue(scope, lower, "/model/");
        }
        if (isNotEmpty(hardwareVal) && device.getModel() == null) {
            device.setModel(new DeviceInfo.PriorityValue(0, hardwareVal));
            return;
        }

        String manufacturerVal = extractScopeValue(scope, lower, "/manufacturer/");
        if (isNotEmpty(manufacturerVal) && (!isNotEmpty(device.getVendor()) || device.getVendorPriority() < 1)) {
            device.setVendor(manufacturerVal, 1);
            return;
        }

        String macVal = extractScopeValue(scope, lower, "/mac/");
        if (isNotEmpty(macVal) && (!isNotEmpty(device.getMac()) || device.getMacPriority() < 2)) {
            String normalizedMac = normalizeMac(macVal);
            if (normalizedMac != null) {
                device.setMac(normalizedMac, 2);
            }
        }
    }

    private static String extractScopeValue(String original, String lower, String marker) {
        int idx = lower.indexOf(marker);
        if (idx < 0) {
            return null;
        }
        String raw = original.substring(idx + marker.length()).trim();
        if (raw.isEmpty()) {
            return null;
        }
        return safeUrlDecode(raw);
    }

    static String decodeScopesString(String rawScopes) {
        if (!isNotEmpty(rawScopes)) {
            return rawScopes;
        }
        String[] tokens = rawScopes.trim().split("\\s+");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tokens.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(safeUrlDecode(tokens[i]));
        }
        return sb.toString();
    }

    private static String safeUrlDecode(String value) {
        try {
            return URLDecoder.decode(value, "UTF-8").trim();
        } catch (Exception e) {
            return value;
        }
    }

    private static String normalizeMac(String raw) {
        if (raw == null) {
            return null;
        }
        String cleaned = raw.replaceAll("[:\\-.\\s]", "");
        if (!TWELVE_HEX_PATTERN.matcher(cleaned).matches()) {
            return null;
        }
        String upper = cleaned.toUpperCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 12; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(upper, i, i + 2);
        }
        return sb.toString();
    }

    private static boolean isNotEmpty(String s) {
        return s != null && !s.isEmpty();
    }

    static class ProbeMatchResult {
        final String types;
        final String scopes;
        final String xAddrs;
        final String endpointAddress;

        ProbeMatchResult(String types, String scopes, String xAddrs, String endpointAddress) {
            this.types = types;
            this.scopes = scopes;
            this.xAddrs = xAddrs;
            this.endpointAddress = endpointAddress;
        }
    }
}
