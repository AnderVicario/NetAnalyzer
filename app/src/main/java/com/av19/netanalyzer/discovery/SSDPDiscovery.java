package com.av19.netanalyzer.discovery;

import android.content.Context;
import android.net.wifi.WifiManager;
import android.util.Log;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.utils.CancellationToken;
import com.av19.netanalyzer.utils.NetUtils;
import com.av19.netanalyzer.utils.OpenRouterApiClient;
import com.av19.netanalyzer.utils.PreferencesManager;
import com.av19.netanalyzer.utils.ProgressCallback;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import okhttp3.Call;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

public class SSDPDiscovery implements DiscoveryMethod {

    private static final String TAG = "SSDPDiscovery";
    private static final String SSDP_ADDR = "239.255.255.250";
    private static final int SSDP_PORT = 1900;
    private static final int LISTEN_PROGRESS_MAX = 20;
    private static final int MAX_LOCATIONS_PER_DEVICE = 5;
    private static final int MAX_XML_BYTES = 512 * 1024;
    private static final int MAX_SERVICES_SUMMARY_ITEMS = 8;

    private static final int DEFAULT_TIMEOUT_TOTAL_MS = 5000;
    private static final int DEFAULT_SOCKET_TIMEOUT_MS = 1500;
    private static final int DEFAULT_HTTP_TIMEOUT_MS = 3000;
    private static final int DEFAULT_SEARCH_DELAY_MS = 50;

    private final Context context;
    private final int timeoutTotalMs;
    private final int socketTimeoutMs;
    private final int httpTimeoutMs;
    private final int searchDelayMs;

    public SSDPDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.timeoutTotalMs = DEFAULT_TIMEOUT_TOTAL_MS;
        this.socketTimeoutMs = DEFAULT_SOCKET_TIMEOUT_MS;
        this.httpTimeoutMs = DEFAULT_HTTP_TIMEOUT_MS;
        this.searchDelayMs = DEFAULT_SEARCH_DELAY_MS;
    }

    public SSDPDiscovery(int timeoutTotalMs, int socketTimeoutMs, int httpTimeoutMs, int searchDelayMs) {
        this.context = null;
        this.timeoutTotalMs = timeoutTotalMs;
        this.socketTimeoutMs = socketTimeoutMs;
        this.httpTimeoutMs = httpTimeoutMs;
        this.searchDelayMs = searchDelayMs;
    }

    @Override
    public String getName() {
        return "SSDP";
    }

    @Override
    public List<DeviceInfo> discover(NetworkInfo network, CancellationToken token, ProgressCallback callback) {
        if (token != null && token.isCancelled()) {
            return new ArrayList<>();
        }

        int timeoutTotal = timeoutTotalMs;
        int soTimeout = socketTimeoutMs;
        int httpTimeout = httpTimeoutMs;
        int searchDelay = searchDelayMs;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            int defaultTotal = context.getResources().getInteger(R.integer.ssdp_timeout_total_default);
            int minTotal = context.getResources().getInteger(R.integer.ssdp_timeout_total_min);
            int maxTotal = context.getResources().getInteger(R.integer.ssdp_timeout_total_max);
            timeoutTotal = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("ssdp", "timeout_total", String.valueOf(defaultTotal)),
                    defaultTotal, minTotal, maxTotal);

            int defaultSocket = context.getResources().getInteger(R.integer.ssdp_socket_timeout_default);
            int minSocket = context.getResources().getInteger(R.integer.ssdp_socket_timeout_min);
            int maxSocket = context.getResources().getInteger(R.integer.ssdp_socket_timeout_max);
            soTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("ssdp", "socket_timeout", String.valueOf(defaultSocket)),
                    defaultSocket, minSocket, maxSocket);

            int defaultHttp = context.getResources().getInteger(R.integer.ssdp_http_timeout_default);
            int minHttp = context.getResources().getInteger(R.integer.ssdp_http_timeout_min);
            int maxHttp = context.getResources().getInteger(R.integer.ssdp_http_timeout_max);
            httpTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("ssdp", "http_timeout", String.valueOf(defaultHttp)),
                    defaultHttp, minHttp, maxHttp);

            int defaultDelay = context.getResources().getInteger(R.integer.ssdp_search_delay_default);
            int minDelay = context.getResources().getInteger(R.integer.ssdp_search_delay_min);
            int maxDelay = context.getResources().getInteger(R.integer.ssdp_search_delay_max);
            searchDelay = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("ssdp", "search_delay", String.valueOf(defaultDelay)),
                    defaultDelay, minDelay, maxDelay);
        }

        Log.d(TAG, "Starting SSDP discovery...");

        Map<String, DeviceInfo> deviceMap = new ConcurrentHashMap<>();
        Map<String, SSDPParser.RawSsdpData> rawDataMap = new ConcurrentHashMap<>();
        Map<String, Map<String, Set<String>>> locationToStsMap = new ConcurrentHashMap<>();
        Map<String, Map<String, Set<String>>> locationToUsnsMap = new ConcurrentHashMap<>();
        Map<String, Map<String, Set<String>>> locationToServersMap = new ConcurrentHashMap<>();

        MulticastSocket socket = null;
        Runnable closeSocketListener = null;
        WifiManager.MulticastLock multicastLock = acquireMulticastLock();
        try {
            socket = new MulticastSocket();
            socket.setSoTimeout(soTimeout);
            socket.setReuseAddress(true);
            final MulticastSocket activeSocket = socket;
            closeSocketListener = activeSocket::close;
            if (token != null) {
                token.registerListener(closeSocketListener);
            }

            // ==================== MÚLTIPLES M-SEARCH ====================
            String[] searchTypes = {
                    "ssdp:all",
                    "upnp:rootdevice",
                    "urn:schemas-upnp-org:device:Basic:1",
                    "urn:schemas-upnp-org:service:ContentDirectory:1",
                    "urn:dial-multiscreen-org:service:dial:1",
                    "urn:schemas-upnp-org:device:MediaRenderer:1",
                    "urn:schemas-upnp-org:device:MediaServer:1",
                    "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
            };

            InetAddress group = InetAddress.getByName(SSDP_ADDR);
            for (String st : searchTypes) {
                if (token != null && token.isCancelled()) break;

                String search = "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: " + SSDP_ADDR + ":" + SSDP_PORT + "\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 3\r\n" +
                        "ST: " + st + "\r\n" +
                        "\r\n";

                byte[] sendData = search.getBytes(StandardCharsets.UTF_8);
                DatagramPacket sendPacket = new DatagramPacket(sendData, sendData.length, group, SSDP_PORT);
                socket.send(sendPacket);
                Log.d(TAG, "M-SEARCH sent for ST: " + st);

                if (searchDelay > 0) {
                    try {
                        Thread.sleep(searchDelay);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }

            // ==================== FASE 1: ESCUCHA SSDP ====================
            byte[] buffer = new byte[8192];
            DatagramPacket receivePacket = new DatagramPacket(buffer, buffer.length);

            long startTime = System.currentTimeMillis();
            int lastProgress = -1;
            int responseCount = 0;

            while ((token == null || !token.isCancelled()) && (System.currentTimeMillis() - startTime) < timeoutTotal) {
                int elapsedPercent = (int) ((System.currentTimeMillis() - startTime) * 100 / timeoutTotal);
                int currentProgress = elapsedPercent * LISTEN_PROGRESS_MAX / 100;
                if (currentProgress != lastProgress && callback != null) {
                    callback.onProgress(currentProgress, null);
                    lastProgress = currentProgress;
                }

                try {
                    socket.receive(receivePacket);
                    String response = new String(receivePacket.getData(), 0, receivePacket.getLength(), StandardCharsets.UTF_8);
                    String sourceIp = receivePacket.getAddress().getHostAddress();

                    String server = SSDPParser.extractHeader(response, "SERVER");
                    String location = SSDPParser.extractHeader(response, "LOCATION");
                    String usn = SSDPParser.extractHeader(response, "USN");
                    String st = SSDPParser.extractHeader(response, "ST");
                    String wakeup = SSDPParser.extractHeader(response, "WAKEUP");
                    String userAgent = SSDPParser.extractHeader(response, "X-USER-AGENT");
                    if (userAgent == null) {
                        userAgent = SSDPParser.extractHeader(response, "USER-AGENT");
                    }

                    DeviceInfo device = deviceMap.get(sourceIp);
                    boolean isNew = false;
                    if (device == null) {
                        device = new DeviceInfo(sourceIp, null, null, new ArrayList<>());
                        deviceMap.put(sourceIp, device);
                        rawDataMap.put(sourceIp, new SSDPParser.RawSsdpData(sourceIp));
                        locationToStsMap.put(sourceIp, new ConcurrentHashMap<>());
                        locationToUsnsMap.put(sourceIp, new ConcurrentHashMap<>());
                        locationToServersMap.put(sourceIp, new ConcurrentHashMap<>());
                        isNew = true;
                    }

                    SSDPParser.RawSsdpData raw = rawDataMap.get(sourceIp);
                    if (server != null) raw.servers.add(server);
                    if (location != null) raw.locations.add(location);
                    if (usn != null) raw.usns.add(usn);
                    if (st != null) raw.sts.add(st);
                    if (wakeup != null) raw.wakeups.add(wakeup);
                    if (userAgent != null) raw.userAgents.add(userAgent);

                    if (location != null && st != null) {
                        locationToStsMap.get(sourceIp)
                                .computeIfAbsent(location, k -> ConcurrentHashMap.newKeySet())
                                .add(st);
                    }
                    if (location != null && usn != null) {
                        locationToUsnsMap.get(sourceIp)
                                .computeIfAbsent(location, k -> ConcurrentHashMap.newKeySet())
                                .add(usn);
                    }
                    if (location != null && server != null) {
                        locationToServersMap.get(sourceIp)
                                .computeIfAbsent(location, k -> ConcurrentHashMap.newKeySet())
                                .add(server);
                    }

                    if (server != null) device.addDetail("SERVER", server);
                    if (location != null) device.addDetail("LOCATION", location);
                    if (usn != null) device.addDetail("USN", usn);
                    if (st != null) device.addDetail("ST", st);

                    if (location != null) {
                        Integer locPort = SSDPParser.extractPortFromUrl(location);
                        if (locPort != null) {
                            addPortUniqueSorted(device, locPort);
                        }
                    }

                    if (device.getOs() == null && (server != null || userAgent != null)) {
                        String phase1Os = SSDPParser.extractOs(
                                server != null ? Collections.singleton(server) : Collections.emptyList(),
                                userAgent != null ? Collections.singleton(userAgent) : Collections.emptyList()
                        );
                        if (phase1Os != null) {
                            device.setOs(new DeviceInfo.PriorityValue(0, phase1Os));
                        }
                    }

                    if (isNew && callback != null) {
                        callback.onDeviceFound(snapshotDevice(device));
                        responseCount++;
                    }

                } catch (SocketTimeoutException e) {
                    // timeout esperado, continuar
                } catch (IOException e) {
                    if (token == null || !token.isCancelled()) {
                        Log.e(TAG, "Error receiving SSDP response", e);
                    }
                }
            }

            if (callback != null && (token == null || !token.isCancelled()) && lastProgress != LISTEN_PROGRESS_MAX) {
                callback.onProgress(LISTEN_PROGRESS_MAX, null);
                lastProgress = LISTEN_PROGRESS_MAX;
            }

            Log.i(TAG, "SSDP discovery finished. Raw devices found: " + responseCount);

            // ==================== FASE 2: ENRIQUECIMIENTO DETERMINISTA (+ FALLBACK IA OPCIONAL) ====================
            if (!deviceMap.isEmpty() && (token == null || !token.isCancelled())) {
                OkHttpClient httpClient = new OkHttpClient.Builder()
                        .connectTimeout(httpTimeout, TimeUnit.MILLISECONDS)
                        .readTimeout(httpTimeout, TimeUnit.MILLISECONDS)
                        .build();

                boolean openRouterAvailable = context != null && OpenRouterApiClient.hasToken();
                List<Map.Entry<String, DeviceInfo>> deviceList = new ArrayList<>(deviceMap.entrySet());
                int totalDevices = deviceList.size();
                int enrichedCount = 0;

                for (Map.Entry<String, DeviceInfo> entry : deviceList) {
                    if (token != null && token.isCancelled()) break;

                    String ip = entry.getKey();
                    DeviceInfo device = entry.getValue();
                    SSDPParser.RawSsdpData raw = rawDataMap.get(ip);
                    Map<String, Set<String>> locToSts = locationToStsMap.get(ip);

                    List<String> prioritizedLocations = SSDPParser.prioritizeLocations(
                            raw.locations, locToSts, MAX_LOCATIONS_PER_DEVICE);

                    for (String loc : prioritizedLocations) {
                        if (token != null && token.isCancelled()) break;
                        HttpXmlResponse fetched = fetchXmlWithHeaders(loc, httpClient, token);
                        if (fetched != null) {
                            if (fetched.serverHeader != null) raw.servers.add(fetched.serverHeader);
                            if (fetched.applicationUrl != null) raw.applicationUrls.add(fetched.applicationUrl);
                            if (fetched.body != null && !fetched.body.isEmpty()) {
                                raw.xmlDocuments.add(new SSDPParser.XmlDocumentEntry(loc, fetched.body));
                            }
                        } else if (token == null || !token.isCancelled()) {
                            Log.w(TAG, "Could not fetch XML from " + loc + " for IP " + ip);
                        }
                    }

                    if (token != null && token.isCancelled()) break;

                    // Motor principal: parser determinista offline
                    SSDPParser.ParsedDevice parsed = SSDPParser.parse(raw);
                    applyParsedDevice(device, parsed);

                    // Alinear LOCATION, ST, USN y SERVER con la ubicación prioritaria
                    if (!prioritizedLocations.isEmpty()) {
                        String primaryLoc = prioritizedLocations.get(0);
                        device.addDetail("LOCATION", primaryLoc);

                        Set<String> locSts = locToSts != null ? locToSts.get(primaryLoc) : null;
                        String chosenSt = pickPrimarySt(locSts);
                        if (chosenSt != null) device.addDetail("ST", chosenSt);

                        Map<String, Set<String>> usnMap = locationToUsnsMap.get(ip);
                        Set<String> locUsns = usnMap != null ? usnMap.get(primaryLoc) : null;
                        String chosenUsn = pickPrimaryUsn(locUsns, parsed.udn);
                        if (chosenUsn != null) device.addDetail("USN", chosenUsn);

                        Map<String, Set<String>> srvMap = locationToServersMap.get(ip);
                        Set<String> locServers = srvMap != null ? srvMap.get(primaryLoc) : null;
                        if (locServers != null && !locServers.isEmpty()) {
                            device.addDetail("SERVER", locServers.iterator().next());
                        }
                    }

                    Log.i(TAG, "Parsed device " + ip + " locally: hostname="
                            + (device.getHostname() != null ? device.getHostname().getValue() : null)
                            + ", vendor=" + device.getVendor()
                            + ", os=" + (device.getOs() != null ? device.getOs().getValue() : null)
                            + ", model=" + (device.getModel() != null ? device.getModel().getValue() : null)
                            + ", mac=" + device.getMac()
                            + ", ports=" + device.getOpenPorts());

                    // Fallback opcional de 2º nivel: OpenRouter solo si faltan campos clave
                    if (openRouterAvailable && !parsed.isCoreComplete() && (token == null || !token.isCancelled())) {
                        enrichMissingFieldsWithOpenRouter(device, raw, token);
                    }

                    if (callback != null && (token == null || !token.isCancelled())) {
                        callback.onDeviceFound(snapshotDevice(device));
                    }

                    enrichedCount++;
                    if (callback != null && (token == null || !token.isCancelled())) {
                        int enrichmentProgress = LISTEN_PROGRESS_MAX +
                                (enrichedCount * (100 - LISTEN_PROGRESS_MAX) / totalDevices);
                        if (enrichmentProgress != lastProgress) {
                            callback.onProgress(enrichmentProgress, null);
                            lastProgress = enrichmentProgress;
                        }
                    }
                }
            }

            if (callback != null && (token == null || !token.isCancelled()) && lastProgress != 100) {
                callback.onProgress(100, null);
            }

        } catch (Exception e) {
            if (token == null || !token.isCancelled()) {
                Log.e(TAG, "SSDP discovery error", e);
            }
        } finally {
            if (token != null && closeSocketListener != null) {
                token.unregisterListener(closeSocketListener);
            }
            if (socket != null && !socket.isClosed()) {
                socket.close();
            }
            releaseMulticastLock(multicastLock);
        }

        return new ArrayList<>(deviceMap.values());
    }

    static void applyParsedDevice(DeviceInfo device, SSDPParser.ParsedDevice parsed) {
        if (device == null || parsed == null) return;

        if (!isBlank(parsed.mac) && (isBlank(device.getMac()) || parsed.macPriority > device.getMacPriority())) {
            device.setMac(parsed.mac, parsed.macPriority);
        }

        if (!isBlank(parsed.manufacturer)
                && (isBlank(device.getVendor()) || device.getVendorPriority() < 1)) {
            device.setVendor(parsed.manufacturer, 1);
        }

        if (!isBlank(parsed.os)) {
            if (device.getOs() == null || device.getOs().getPriority() <= 1) {
                device.setOs(new DeviceInfo.PriorityValue(1, parsed.os));
            }
        }

        if (!isBlank(parsed.model)) {
            if (device.getModel() == null || device.getModel().getPriority() <= 1) {
                device.setModel(new DeviceInfo.PriorityValue(1, parsed.model));
            }
        }

        String bestName = !isBlank(parsed.friendlyName) ? parsed.friendlyName : parsed.alternateName;
        if (!isBlank(bestName)) {
            if (device.getHostname() == null || device.getHostname().getPriority() <= 1) {
                device.setHostname(new DeviceInfo.PriorityValue(1, bestName));
            }
        }

        if (!parsed.ports.isEmpty()) {
            List<Integer> merged = new ArrayList<>();
            if (device.getOpenPorts() != null) {
                for (Integer p : device.getOpenPorts()) {
                    if (p != null && p > 0 && !merged.contains(p)) {
                        merged.add(p);
                    }
                }
            }
            for (Integer p : parsed.ports) {
                if (p != null && p > 0 && !merged.contains(p)) {
                    merged.add(p);
                }
            }
            Collections.sort(merged);
            device.setOpenPorts(merged);
        }

        if (!isBlank(parsed.udn)) {
            device.addDetail("udn", parsed.udn);
        }
        if (!isBlank(parsed.serialNumber)) {
            device.addDetail("serial_number", parsed.serialNumber);
        }
        if (!isBlank(parsed.deviceType)) {
            device.addDetail("device_type", parsed.deviceType);
        }
        String servicesSummary = SSDPParser.formatServicesSummary(parsed.services, MAX_SERVICES_SUMMARY_ITEMS);
        if (!isBlank(servicesSummary)) {
            device.addDetail("ssdp_services", servicesSummary);
        }
        if (!isBlank(parsed.presentationUrl)) {
            device.addDetail("presentation_url", parsed.presentationUrl);
        }
    }

    private void enrichMissingFieldsWithOpenRouter(
            DeviceInfo device,
            SSDPParser.RawSsdpData raw,
            CancellationToken token
    ) {
        String combinedInfo = buildRawCombinedInfo(raw);
        if (combinedInfo.isEmpty()) return;

        try {
            JSONObject parsed = OpenRouterApiClient.parseDeviceInfoSync(combinedInfo, token);
            if (parsed == null) return;

            JSONObject devObj = parsed.optJSONObject("device");
            if (devObj != null) {
                if (isBlank(device.getMac())) {
                    String mac = optNonEmpty(devObj, "mac");
                    if (mac != null) device.setMac(mac);
                }
                if (isBlank(device.getVendor())) {
                    String manufacturer = optNonEmpty(devObj, "manufacturer");
                    if (manufacturer != null) device.setVendor(manufacturer, 1);
                }
                if (device.getOs() == null || isBlank(device.getOs().getValue())) {
                    String os = optNonEmpty(devObj, "os");
                    if (os != null) device.setOs(new DeviceInfo.PriorityValue(1, os));
                }
                if (device.getModel() == null || isBlank(device.getModel().getValue())) {
                    String model = optNonEmpty(devObj, "model");
                    if (model != null) device.setModel(new DeviceInfo.PriorityValue(1, model));
                }
                if (device.getHostname() == null || isBlank(device.getHostname().getValue())) {
                    String hostname = optNonEmpty(devObj, "friendly_name");
                    if (hostname != null) device.setHostname(new DeviceInfo.PriorityValue(1, hostname));
                }
                if (!device.getExtraDetails().containsKey("udn")) {
                    String udn = optNonEmpty(devObj, "udn");
                    if (udn != null) device.addDetail("udn", udn);
                }
                if (!device.getExtraDetails().containsKey("serial_number")) {
                    String serialNumber = optNonEmpty(devObj, "serial_number");
                    if (serialNumber != null) device.addDetail("serial_number", serialNumber);
                }
            }

            JSONArray services = parsed.optJSONArray("services");
            if (services != null && services.length() > 0) {
                Set<Integer> portSet = new LinkedHashSet<>();
                if (device.getOpenPorts() != null) portSet.addAll(device.getOpenPorts());
                for (int i = 0; i < services.length(); i++) {
                    JSONObject svc = services.getJSONObject(i);
                    int port = svc.optInt("port", 0);
                    if (port >= 1 && port <= 65535) {
                        portSet.add(port);
                    }
                }
                List<Integer> sortedPorts = new ArrayList<>(portSet);
                Collections.sort(sortedPorts);
                device.setOpenPorts(sortedPorts);
            }

            Log.i(TAG, "Supplemented device " + raw.deviceIp + " via OpenRouter fallback: vendor="
                    + device.getVendor() + ", os=" + (device.getOs() != null ? device.getOs().getValue() : null)
                    + ", model=" + (device.getModel() != null ? device.getModel().getValue() : null)
                    + ", ports=" + device.getOpenPorts());
        } catch (JSONException e) {
            Log.e(TAG, "Error parsing OpenRouter response for " + raw.deviceIp, e);
        }
    }

    private String buildRawCombinedInfo(SSDPParser.RawSsdpData raw) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== SSDP RESPONSES FOR IP ").append(raw.deviceIp).append(" ===\n");
        appendHeaderSection(sb, "SERVER headers", raw.servers);
        appendHeaderSection(sb, "LOCATION headers", raw.locations);
        appendHeaderSection(sb, "USN headers", raw.usns);
        appendHeaderSection(sb, "ST headers", raw.sts);
        appendHeaderSection(sb, "WAKEUP headers", raw.wakeups);
        appendHeaderSection(sb, "USER-AGENT headers", raw.userAgents);
        appendHeaderSection(sb, "Application-URL headers", raw.applicationUrls);

        for (SSDPParser.XmlDocumentEntry doc : raw.xmlDocuments) {
            sb.append("\n=== DEVICE DESCRIPTION XML (").append(doc.locationUrl).append(") ===\n");
            sb.append(doc.xmlContent).append("\n");
        }
        return sb.toString();
    }

    private void appendHeaderSection(StringBuilder sb, String title, Set<String> values) {
        if (values != null && !values.isEmpty()) {
            sb.append(title).append(":\n");
            for (String v : values) {
                sb.append("  ").append(v).append("\n");
            }
        }
    }

    private String optNonEmpty(JSONObject obj, String key) {
        if (obj.isNull(key)) return null;
        String val = obj.optString(key, null);
        return isBlank(val) ? null : val.trim();
    }

    private void addPortUniqueSorted(DeviceInfo device, int port) {
        if (port < 1 || port > 65535) return;
        List<Integer> ports = device.getOpenPorts();
        if (ports == null) {
            ports = new ArrayList<>();
        }
        if (!ports.contains(port)) {
            ports.add(port);
            Collections.sort(ports);
            device.setOpenPorts(ports);
        }
    }

    private WifiManager.MulticastLock acquireMulticastLock() {
        if (context == null) return null;
        try {
            WifiManager wifiManager = (WifiManager) context.getSystemService(Context.WIFI_SERVICE);
            if (wifiManager == null) return null;
            WifiManager.MulticastLock lock = wifiManager.createMulticastLock("NetAnalyzer:SSDP");
            lock.setReferenceCounted(false);
            lock.acquire();
            return lock;
        } catch (Exception ignored) {
            return null;
        }
    }

    private void releaseMulticastLock(WifiManager.MulticastLock lock) {
        if (lock == null) return;
        try {
            if (lock.isHeld()) {
                lock.release();
            }
        } catch (Exception ignored) {
        }
    }

    private static DeviceInfo snapshotDevice(DeviceInfo src) {
        List<Integer> portsCopy = src.getOpenPorts() != null
                ? new ArrayList<>(src.getOpenPorts())
                : new ArrayList<>();
        DeviceInfo copy = new DeviceInfo(src.getIp(), src.getMac(), src.getVendor(), portsCopy);
        copy.setMac(src.getMac(), src.getMacPriority());
        copy.setVendor(src.getVendor(), src.getVendorPriority());
        copy.setIsCurrent(src.getIsCurrent());
        copy.setIsGateway(src.getIsGateway());
        copy.setIsDNS(src.getIsDNS());
        copy.setTtl(src.getTtl());
        if (src.getOs() != null) {
            copy.setOs(new DeviceInfo.PriorityValue(src.getOs().getPriority(), src.getOs().getValue()));
        }
        if (src.getModel() != null) {
            copy.setModel(new DeviceInfo.PriorityValue(src.getModel().getPriority(), src.getModel().getValue()));
        }
        if (src.getHostname() != null) {
            copy.setHostname(new DeviceInfo.PriorityValue(src.getHostname().getPriority(), src.getHostname().getValue()));
        }
        if (src.getExtraDetails() != null) {
            for (Map.Entry<String, String> e : src.getExtraDetails().entrySet()) {
                copy.addDetail(e.getKey(), e.getValue());
            }
        }
        return copy;
    }

    private static String pickPrimarySt(Set<String> sts) {
        if (sts == null || sts.isEmpty()) return null;
        String fallback = null;
        for (String st : sts) {
            if (isBlank(st)) continue;
            if ("upnp:rootdevice".equalsIgnoreCase(st)) return st;
            if (fallback == null) fallback = st;
        }
        return fallback;
    }

    private static String pickPrimaryUsn(Set<String> usns, String udn) {
        if (usns == null || usns.isEmpty()) return null;
        String matchingUdn = null;
        String fallback = null;
        for (String usn : usns) {
            if (isBlank(usn)) continue;
            if (fallback == null) fallback = usn;
            if (!isBlank(udn) && usn.toLowerCase(java.util.Locale.ROOT).startsWith(udn.toLowerCase(java.util.Locale.ROOT))) {
                if (usn.toLowerCase(java.util.Locale.ROOT).contains("upnp:rootdevice")) {
                    return usn;
                }
                if (matchingUdn == null) matchingUdn = usn;
            }
        }
        return matchingUdn != null ? matchingUdn : fallback;
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    private static class HttpXmlResponse {
        final String body;
        final String serverHeader;
        final String applicationUrl;

        HttpXmlResponse(String body, String serverHeader, String applicationUrl) {
            this.body = body;
            this.serverHeader = serverHeader;
            this.applicationUrl = applicationUrl;
        }
    }

    private HttpXmlResponse fetchXmlWithHeaders(String location, OkHttpClient client, CancellationToken token) {
        if (token != null && token.isCancelled()) {
            return null;
        }
        Request request = new Request.Builder()
                .url(location)
                .get()
                .build();
        Call call = client.newCall(request);
        Runnable cancelListener = call::cancel;
        if (token != null) {
            token.registerListener(cancelListener);
        }
        try (Response response = call.execute()) {
            if (response.isSuccessful() && response.body() != null) {
                String body = readBodyLimited(response.body(), MAX_XML_BYTES);
                String serverHeader = response.header("Server");
                String applicationUrl = response.header("Application-URL");
                return new HttpXmlResponse(body, serverHeader, applicationUrl);
            } else {
                Log.w(TAG, "Failed to fetch XML from " + location + " - HTTP " + response.code());
            }
        } catch (IOException e) {
            if (token == null || !token.isCancelled()) {
                Log.e(TAG, "Error fetching XML from " + location, e);
            }
        } catch (IllegalArgumentException e) {
            Log.w(TAG, "Invalid XML LOCATION URL: " + location);
        } finally {
            if (token != null) {
                token.unregisterListener(cancelListener);
            }
        }
        return null;
    }

    private String readBodyLimited(ResponseBody body, int maxBytes) throws IOException {
        try (InputStream is = body.byteStream();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int total = 0;
            int read;
            while ((read = is.read(buf)) != -1) {
                int toWrite = Math.min(read, maxBytes - total);
                if (toWrite > 0) {
                    out.write(buf, 0, toWrite);
                    total += toWrite;
                }
                if (total >= maxBytes) {
                    break;
                }
            }
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }
}
