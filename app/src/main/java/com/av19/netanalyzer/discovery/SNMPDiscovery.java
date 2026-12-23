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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SNMPDiscovery implements DiscoveryMethod {

    private static final String TAG = "SNMPDiscovery";

    static final int SNMP_PORT = 161;
    static final int SNMP_VERSION_1 = 0;
    static final int SNMP_VERSION_2C = 1;

    private static final String DEFAULT_COMMUNITY = "public";
    private static final int DEFAULT_TIMEOUT_MS = 800;
    private static final int DEFAULT_THREADS = 30;
    private static final boolean DEFAULT_TRY_V1 = false;

    private static final int MAX_SYS_DESCR_LENGTH = 256;
    private static final int MAX_OID_ARCS = 128;
    private static final int MAX_LENGTH_BYTES = 4;
    private static final int RECV_BUFFER_SIZE = 4096;

    // MIB-2 system group OIDs
    static final String OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0";
    static final String OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0";
    static final String OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0";
    static final String OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0";
    static final String OID_SYS_NAME = "1.3.6.1.2.1.1.5.0";
    static final String OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0";

    static final String[] SYSTEM_OIDS = {
            OID_SYS_DESCR,
            OID_SYS_OBJECT_ID,
            OID_SYS_UPTIME,
            OID_SYS_CONTACT,
            OID_SYS_NAME,
            OID_SYS_LOCATION
    };

    // ASN.1 BER tags
    static final int TAG_INTEGER = 0x02;
    static final int TAG_OCTET_STRING = 0x04;
    static final int TAG_NULL = 0x05;
    static final int TAG_OID = 0x06;
    static final int TAG_SEQUENCE = 0x30;
    static final int TAG_IP_ADDRESS = 0x40;
    static final int TAG_COUNTER32 = 0x41;
    static final int TAG_GAUGE32 = 0x42;
    static final int TAG_TIMETICKS = 0x43;
    static final int TAG_OPAQUE = 0x44;
    static final int TAG_COUNTER64 = 0x46;
    static final int TAG_NO_SUCH_OBJECT = 0x80;
    static final int TAG_NO_SUCH_INSTANCE = 0x81;
    static final int TAG_END_OF_MIB_VIEW = 0x82;
    static final int TAG_GET_REQUEST_PDU = 0xA0;
    static final int TAG_GET_RESPONSE_PDU = 0xA2;

    private static final String ENTERPRISE_OID_PREFIX = "1.3.6.1.4.1.";

    // Intentionally excludes generic daemon enterprise IDs (e.g. 8072 Net-SNMP, 2021 UCD-SNMP)
    private static final Map<Integer, String> ENTERPRISE_VENDORS;

    static {
        Map<Integer, String> map = new HashMap<>();
        map.put(9, "Cisco");
        map.put(11, "HP");
        map.put(43, "3Com");
        map.put(63, "Apple");
        map.put(171, "D-Link");
        map.put(236, "Samsung");
        map.put(253, "Xerox");
        map.put(311, "Microsoft");
        map.put(318, "APC");
        map.put(367, "Ricoh");
        map.put(641, "Lexmark");
        map.put(674, "Dell");
        map.put(890, "Zyxel");
        map.put(1248, "Epson");
        map.put(1347, "Kyocera");
        map.put(1602, "Canon");
        map.put(1991, "Brocade");
        map.put(2011, "Huawei");
        map.put(2435, "Brother");
        map.put(2620, "Check Point");
        map.put(2636, "Juniper");
        map.put(4413, "Broadcom");
        map.put(4526, "Netgear");
        map.put(6574, "Synology");
        map.put(6876, "VMware");
        map.put(10002, "Ubiquiti");
        map.put(11863, "TP-Link");
        map.put(12356, "Fortinet");
        map.put(14823, "Aruba");
        map.put(14988, "MikroTik");
        map.put(24681, "QNAP");
        map.put(25053, "Ruckus");
        map.put(25506, "H3C");
        map.put(30065, "Arista");
        map.put(39165, "Hikvision");
        map.put(41112, "Ubiquiti");
        ENTERPRISE_VENDORS = Collections.unmodifiableMap(map);
    }

    private static final AtomicInteger REQUEST_ID_GENERATOR =
            new AtomicInteger((int) (System.nanoTime() & 0x3FFFFFFF));

    private static final Pattern CISCO_MODEL_PATTERN =
            Pattern.compile("\\b(Catalyst\\s+[A-Z0-9-]+|ISR\\s?[0-9]+|ASR\\s?[0-9]+|CSR\\s?[0-9]+|WS-C[0-9A-Z-]+|C[0-9]{3,4}[A-Z0-9-]*)\\b",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern MIKROTIK_MODEL_PATTERN =
            Pattern.compile("\\bRouterOS\\s+([A-Z0-9-]+)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern HP_MODEL_PATTERN =
            Pattern.compile("\\b((?:HP\\s+)?(?:LaserJet|OfficeJet|DeskJet|ProCurve)\\s+[A-Za-z0-9-]+(?:\\s+[A-Za-z0-9-]+)?)\\b",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern SYNOLOGY_MODEL_PATTERN =
            Pattern.compile("\\b((?:DS|RS|DX|RX|FS|SA)[0-9]{3,4}[a-zA-Z+]{0,3})(?![a-zA-Z0-9+])");
    private static final Pattern QNAP_MODEL_PATTERN =
            Pattern.compile("\\b(TS-[0-9A-Za-z-]+)\\b", Pattern.CASE_INSENSITIVE);

    private final Context context;
    private final String communitiesConfig;
    private final int timeoutMs;
    private final int threadCount;
    private final boolean trySnmpV1;

    public SNMPDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.communitiesConfig = DEFAULT_COMMUNITY;
        this.timeoutMs = DEFAULT_TIMEOUT_MS;
        this.threadCount = DEFAULT_THREADS;
        this.trySnmpV1 = DEFAULT_TRY_V1;
    }

    public SNMPDiscovery() {
        this(DEFAULT_COMMUNITY, DEFAULT_TIMEOUT_MS, DEFAULT_THREADS, DEFAULT_TRY_V1);
    }

    public SNMPDiscovery(String communities, int timeoutMs, int threadCount, boolean trySnmpV1) {
        this.context = null;
        this.communitiesConfig = communities;
        this.timeoutMs = timeoutMs;
        this.threadCount = threadCount;
        this.trySnmpV1 = trySnmpV1;
    }

    @Override
    public String getName() {
        return "SNMP";
    }

    @Override
    public List<DeviceInfo> discover(NetworkInfo network, CancellationToken token, ProgressCallback callback) {
        if (token != null && token.isCancelled()) {
            return new ArrayList<>();
        }

        if (network == null || network.getNetworkAddress() == null || network.getNetmask() == null) {
            if (callback != null) {
                callback.onProgress(100, null);
            }
            return new ArrayList<>();
        }

        String effectiveCommunitiesRaw = communitiesConfig;
        int effectiveTimeoutMs = timeoutMs;
        int effectiveThreads = threadCount;
        boolean effectiveTryV1 = trySnmpV1;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            effectiveCommunitiesRaw = pm.getMethodParam("snmp", "community", DEFAULT_COMMUNITY);

            int defaultTimeout = context.getResources().getInteger(R.integer.snmp_timeout_default);
            int minTimeout = context.getResources().getInteger(R.integer.snmp_timeout_min);
            int maxTimeout = context.getResources().getInteger(R.integer.snmp_timeout_max);
            effectiveTimeoutMs = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("snmp", "timeout", String.valueOf(defaultTimeout)),
                    defaultTimeout, minTimeout, maxTimeout);

            int defaultThreads = context.getResources().getInteger(R.integer.snmp_threads_default);
            int minThreads = context.getResources().getInteger(R.integer.snmp_threads_min);
            int maxThreads = context.getResources().getInteger(R.integer.snmp_threads_max);
            effectiveThreads = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("snmp", "threads", String.valueOf(defaultThreads)),
                    defaultThreads, minThreads, maxThreads);

            effectiveTryV1 = Boolean.parseBoolean(
                    pm.getMethodParam("snmp", "try_v1", String.valueOf(DEFAULT_TRY_V1)));
        }

        List<String> communities = parseCommunities(effectiveCommunitiesRaw);

        int networkInt = NetUtils.ipToInt(network.getNetworkAddress());
        int mask = NetUtils.ipToInt(network.getNetmask());
        long first = Integer.toUnsignedLong(networkInt) + 1L;
        long last = Integer.toUnsignedLong(networkInt | ~mask) - 1L;
        long totalHostsLong = last - first + 1L;

        if (totalHostsLong <= 0) {
            if (callback != null) {
                callback.onProgress(100, null);
            }
            return new ArrayList<>();
        }

        int poolSize = Math.max(1, Math.min(effectiveThreads, (int) Math.min(totalHostsLong, Integer.MAX_VALUE)));
        Log.d(TAG, "Starting SNMP discovery on " + totalHostsLong + " hosts (threads=" + poolSize
                + ", timeout=" + effectiveTimeoutMs + "ms, communities=" + communities.size()
                + ", tryV1=" + effectiveTryV1 + ")");

        Map<String, DeviceInfo> deviceMap = new ConcurrentHashMap<>();
        AtomicInteger scanned = new AtomicInteger(0);
        AtomicInteger lastProgress = new AtomicInteger(-1);
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);

        final int finalTimeoutMs = effectiveTimeoutMs;
        final boolean finalTryV1 = effectiveTryV1;

        try {
            for (long host = first; host <= last; host++) {
                if (token != null && token.isCancelled()) {
                    break;
                }
                final String ip = NetUtils.intToIp((int) host);
                executor.execute(() -> {
                    if (token != null && token.isCancelled()) {
                        return;
                    }
                    try {
                        SnmpResponse response = queryHost(
                                ip, SNMP_PORT, communities, finalTimeoutMs, finalTryV1, token);
                        if (response != null && response.errorStatus == 0) {
                            DeviceInfo device = buildDeviceInfo(ip, response);
                            deviceMap.put(ip, device);
                            if (callback != null) {
                                callback.onDeviceFound(device);
                            }
                        }
                    } catch (Exception e) {
                        Log.w(TAG, "SNMP query error for " + ip + ": " + e.getMessage());
                    } finally {
                        if (callback != null && (token == null || !token.isCancelled())) {
                            long done = scanned.incrementAndGet();
                            int pct = (int) Math.min(99L, (done * 100L) / totalHostsLong);
                            while (true) {
                                int prev = lastProgress.get();
                                if (pct <= prev) {
                                    break;
                                }
                                if (lastProgress.compareAndSet(prev, pct)) {
                                    callback.onProgress(pct, ip);
                                    break;
                                }
                            }
                        }
                    }
                });
            }

            executor.shutdown();
            while (!executor.awaitTermination(200, TimeUnit.MILLISECONDS)) {
                if (token != null && token.isCancelled()) {
                    executor.shutdownNow();
                    break;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            Log.w(TAG, "SNMP discovery interrupted");
        } finally {
            executor.shutdownNow();
        }

        if (callback != null && (token == null || !token.isCancelled()) && lastProgress.get() != 100) {
            callback.onProgress(100, null);
        }

        Log.i(TAG, "SNMP discovery finished. Devices found: " + deviceMap.size());
        return new ArrayList<>(deviceMap.values());
    }

    static List<String> parseCommunities(String raw) {
        Set<String> result = new LinkedHashSet<>();
        if (raw != null) {
            String[] parts = raw.split(",");
            for (String part : parts) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    result.add(trimmed);
                }
            }
        }
        if (result.isEmpty()) {
            result.add(DEFAULT_COMMUNITY);
        }
        return new ArrayList<>(result);
    }

    static SnmpResponse queryHost(
            String ip,
            int port,
            List<String> communities,
            int timeoutMs,
            boolean trySnmpV1,
            CancellationToken token
    ) {
        if (ip == null || ip.trim().isEmpty() || communities == null || communities.isEmpty()) {
            return null;
        }
        if (token != null && token.isCancelled()) {
            return null;
        }

        int safeTimeout = Math.max(50, timeoutMs);
        InetAddress address;
        try {
            address = InetAddress.getByName(ip);
        } catch (IOException e) {
            return null;
        }

        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(safeTimeout);

            for (String community : communities) {
                if (token != null && token.isCancelled()) {
                    return null;
                }

                SnmpResponse v2c = sendAndReceive(
                        socket, address, port, SNMP_VERSION_2C, community, SYSTEM_OIDS, safeTimeout, token);
                if (v2c != null && v2c.errorStatus == 0) {
                    return v2c;
                }

                if (trySnmpV1 && (token == null || !token.isCancelled())) {
                    SnmpResponse v1 = sendAndReceive(
                            socket, address, port, SNMP_VERSION_1, community, SYSTEM_OIDS, safeTimeout, token);
                    if (v1 != null) {
                        if (v1.errorStatus == 0) {
                            return v1;
                        }
                        // Minimal SNMPv1 agents may return noSuchName on multi-varbind requests
                        SnmpResponse v1Minimal = sendAndReceive(
                                socket, address, port, SNMP_VERSION_1, community,
                                new String[]{OID_SYS_DESCR}, safeTimeout, token);
                        if (v1Minimal != null && v1Minimal.errorStatus == 0) {
                            return v1Minimal;
                        }
                    }
                }
            }
        } catch (IOException ignored) {
            return null;
        }

        return null;
    }

    private static SnmpResponse sendAndReceive(
            DatagramSocket socket,
            InetAddress address,
            int port,
            int version,
            String community,
            String[] oids,
            int timeoutMs,
            CancellationToken token
    ) {
        if (token != null && token.isCancelled()) {
            return null;
        }

        int requestId = nextRequestId();
        byte[] requestBytes = buildGetRequest(version, community, requestId, oids);
        DatagramPacket sendPacket = new DatagramPacket(requestBytes, requestBytes.length, address, port);
        try {
            socket.send(sendPacket);
        } catch (IOException e) {
            return null;
        }

        byte[] buffer = new byte[RECV_BUFFER_SIZE];
        long deadline = System.currentTimeMillis() + timeoutMs;

        while (token == null || !token.isCancelled()) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) {
                break;
            }
            try {
                socket.setSoTimeout((int) Math.max(1L, remaining));
                DatagramPacket receivePacket = new DatagramPacket(buffer, buffer.length);
                socket.receive(receivePacket);

                if (!address.equals(receivePacket.getAddress())) {
                    continue;
                }

                SnmpResponse parsed = parseGetResponse(
                        receivePacket.getData(), receivePacket.getLength(), requestId);
                if (parsed != null) {
                    return parsed;
                }
            } catch (SocketTimeoutException e) {
                break;
            } catch (IOException e) {
                break;
            }
        }

        return null;
    }

    private static int nextRequestId() {
        return REQUEST_ID_GENERATOR.incrementAndGet() & 0x7FFFFFFF;
    }

    static byte[] buildGetRequest(int version, String community, int requestId, String[] oids) {
        if (version != SNMP_VERSION_1 && version != SNMP_VERSION_2C) {
            throw new IllegalArgumentException("Unsupported SNMP version: " + version);
        }
        String safeCommunity = (community == null) ? DEFAULT_COMMUNITY : community;
        String[] safeOids = (oids == null) ? new String[0] : oids;

        byte[] varBindListContent = encodeVarBindList(safeOids);
        byte[] varBindListTlv = encodeTlv(TAG_SEQUENCE, varBindListContent);

        ByteArrayOutputStream pduContent = new ByteArrayOutputStream();
        writeTlv(pduContent, TAG_INTEGER, encodeInteger(requestId));
        writeTlv(pduContent, TAG_INTEGER, encodeInteger(0)); // error-status
        writeTlv(pduContent, TAG_INTEGER, encodeInteger(0)); // error-index
        pduContent.write(varBindListTlv, 0, varBindListTlv.length);

        ByteArrayOutputStream msgContent = new ByteArrayOutputStream();
        writeTlv(msgContent, TAG_INTEGER, encodeInteger(version));
        writeTlv(msgContent, TAG_OCTET_STRING, safeCommunity.getBytes(StandardCharsets.UTF_8));
        writeTlv(msgContent, TAG_GET_REQUEST_PDU, pduContent.toByteArray());

        return encodeTlv(TAG_SEQUENCE, msgContent.toByteArray());
    }

    static SnmpResponse parseGetResponse(byte[] data, int length, Integer expectedRequestId) {
        if (data == null || length <= 0 || length > data.length) {
            return null;
        }

        try {
            BerCursor cursor = new BerCursor(data, 0, length);
            int seqTag = cursor.readTag();
            if (seqTag != TAG_SEQUENCE) {
                return null;
            }
            int seqLen = cursor.readLength();
            int seqEnd = cursor.checkedEnd(seqLen);
            BerCursor msg = new BerCursor(data, cursor.pos, seqEnd);

            int version = (int) msg.readIntegerChecked();
            if (version != SNMP_VERSION_1 && version != SNMP_VERSION_2C) {
                return null;
            }

            byte[] communityBytes = msg.readOctetString();
            String community = new String(communityBytes, StandardCharsets.UTF_8);

            int pduTag = msg.readTag();
            if (pduTag != TAG_GET_RESPONSE_PDU) {
                return null;
            }
            int pduLen = msg.readLength();
            int pduEnd = msg.checkedEnd(pduLen);
            BerCursor pdu = new BerCursor(data, msg.pos, pduEnd);

            int requestId = (int) pdu.readIntegerChecked();
            if (expectedRequestId != null && requestId != expectedRequestId) {
                return null;
            }

            int errorStatus = (int) pdu.readIntegerChecked();
            int errorIndex = (int) pdu.readIntegerChecked();

            int vbListTag = pdu.readTag();
            if (vbListTag != TAG_SEQUENCE) {
                return null;
            }
            int vbListLen = pdu.readLength();
            int vbListEnd = pdu.checkedEnd(vbListLen);
            BerCursor vbList = new BerCursor(data, pdu.pos, vbListEnd);

            String sysDescr = null;
            String sysObjectId = null;
            Long sysUpTimeTicks = null;
            String sysContact = null;
            String sysName = null;
            String sysLocation = null;

            while (vbList.hasRemaining()) {
                int vbTag = vbList.readTag();
                if (vbTag != TAG_SEQUENCE) {
                    return null;
                }
                int vbLen = vbList.readLength();
                int vbEnd = vbList.checkedEnd(vbLen);
                BerCursor vb = new BerCursor(data, vbList.pos, vbEnd);
                vbList.pos = vbEnd;

                String oid = vb.readOid();
                int valueTag = vb.readTag();
                int valueLen = vb.readLength();
                int valueEnd = vb.checkedEnd(valueLen);

                if (valueTag == TAG_NULL
                        || valueTag == TAG_NO_SUCH_OBJECT
                        || valueTag == TAG_NO_SUCH_INSTANCE
                        || valueTag == TAG_END_OF_MIB_VIEW) {
                    vb.pos = valueEnd;
                    continue;
                }

                if (OID_SYS_DESCR.equals(oid) && valueTag == TAG_OCTET_STRING) {
                    sysDescr = new String(data, vb.pos, valueLen, StandardCharsets.UTF_8);
                } else if (OID_SYS_OBJECT_ID.equals(oid) && valueTag == TAG_OID) {
                    sysObjectId = decodeOidValue(data, vb.pos, valueLen);
                } else if (OID_SYS_UPTIME.equals(oid)
                        && (valueTag == TAG_TIMETICKS || valueTag == TAG_INTEGER || valueTag == TAG_COUNTER32 || valueTag == TAG_GAUGE32)) {
                    if (valueLen >= 1 && valueLen <= 8) {
                        sysUpTimeTicks = decodeUnsignedLong(data, vb.pos, valueLen);
                    }
                } else if (OID_SYS_CONTACT.equals(oid) && valueTag == TAG_OCTET_STRING) {
                    sysContact = new String(data, vb.pos, valueLen, StandardCharsets.UTF_8);
                } else if (OID_SYS_NAME.equals(oid) && valueTag == TAG_OCTET_STRING) {
                    sysName = new String(data, vb.pos, valueLen, StandardCharsets.UTF_8);
                } else if (OID_SYS_LOCATION.equals(oid) && valueTag == TAG_OCTET_STRING) {
                    sysLocation = new String(data, vb.pos, valueLen, StandardCharsets.UTF_8);
                }
                vb.pos = valueEnd;
            }

            return new SnmpResponse(
                    version,
                    community,
                    requestId,
                    errorStatus,
                    errorIndex,
                    sysDescr,
                    sysObjectId,
                    sysUpTimeTicks,
                    sysContact,
                    sysName,
                    sysLocation
            );
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static DeviceInfo buildDeviceInfo(String ip, SnmpResponse response) {
        DeviceInfo device = new DeviceInfo(ip, null, null, new ArrayList<>());
        if (response == null) {
            return device;
        }

        String versionStr = (response.version == SNMP_VERSION_1) ? "v1" : "v2c";
        device.addDetail("SNMP_VERSION", versionStr);

        String community = sanitizeText(response.community);
        if (isNotEmpty(community)) {
            device.addDetail("SNMP_COMMUNITY", community);
        }

        String sysDescr = sanitizeText(response.sysDescr);
        if (!isGenericValue(sysDescr)) {
            String capped = sysDescr.length() > MAX_SYS_DESCR_LENGTH
                    ? sysDescr.substring(0, MAX_SYS_DESCR_LENGTH)
                    : sysDescr;
            device.addDetail("SNMP_SYS_DESCR", capped);
        }

        String sysObjectId = sanitizeText(response.sysObjectId);
        if (!isGenericValue(sysObjectId)) {
            device.addDetail("SNMP_SYS_OID", sysObjectId);
        }

        String sysName = normalizeHostname(response.sysName);
        if (!isGenericValue(sysName)) {
            device.setHostname(new DeviceInfo.PriorityValue(1, sysName));
            device.addDetail("SNMP_SYS_NAME", sysName);
        }

        if (response.sysUpTimeTicks != null && response.sysUpTimeTicks >= 0) {
            device.addDetail("SNMP_UPTIME", formatUptime(response.sysUpTimeTicks));
        }

        String sysContact = sanitizeText(response.sysContact);
        if (!isGenericValue(sysContact)) {
            device.addDetail("SNMP_CONTACT", sysContact);
        }

        String sysLocation = sanitizeText(response.sysLocation);
        if (!isGenericValue(sysLocation)) {
            device.addDetail("SNMP_LOCATION", sysLocation);
        }

        String vendor = resolveVendorFromOid(sysObjectId);
        if (!isNotEmpty(vendor)) {
            vendor = inferVendorFromDescr(sysDescr);
        }
        if (isNotEmpty(vendor)) {
            device.setVendor(vendor, 1);
        }

        String os = inferOsFromDescr(sysDescr);
        if (isNotEmpty(os)) {
            device.setOs(new DeviceInfo.PriorityValue(1, os));
        }

        String model = inferModelFromDescr(sysDescr);
        if (isNotEmpty(model)) {
            device.setModel(new DeviceInfo.PriorityValue(0, model));
        }

        String deviceType = inferDeviceType(sysDescr);
        if (isNotEmpty(deviceType)) {
            device.addDetail("device_type", deviceType);
        }

        return device;
    }

    static String resolveVendorFromOid(String sysObjectId) {
        if (!isNotEmpty(sysObjectId)) {
            return null;
        }
        String normalized = sysObjectId.trim();
        if (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        if (!normalized.startsWith(ENTERPRISE_OID_PREFIX)) {
            return null;
        }
        String rest = normalized.substring(ENTERPRISE_OID_PREFIX.length());
        int dotIdx = rest.indexOf('.');
        String enterpriseStr = (dotIdx >= 0) ? rest.substring(0, dotIdx) : rest;
        try {
            int enterpriseId = Integer.parseInt(enterpriseStr);
            return ENTERPRISE_VENDORS.get(enterpriseId);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    static String inferVendorFromDescr(String sysDescr) {
        if (!isNotEmpty(sysDescr)) {
            return null;
        }
        String lower = sysDescr.toLowerCase(Locale.ROOT);
        if (lower.contains("cisco")) return "Cisco";
        if (lower.contains("synology")) return "Synology";
        if (lower.contains("qnap")) return "QNAP";
        if (lower.contains("mikrotik") || lower.contains("routeros")) return "MikroTik";
        if (lower.contains("ubiquiti") || lower.contains("unifi") || lower.contains("edgeos")) return "Ubiquiti";
        if (lower.contains("juniper") || lower.contains("junos")) return "Juniper";
        if (lower.contains("fortinet") || lower.contains("fortigate") || lower.contains("fortios")) return "Fortinet";
        if (lower.contains("aruba")) return "Aruba";
        if (lower.contains("arista")) return "Arista";
        if (lower.contains("huawei")) return "Huawei";
        if (lower.contains("tp-link")) return "TP-Link";
        if (lower.contains("netgear")) return "Netgear";
        if (lower.contains("d-link")) return "D-Link";
        if (lower.contains("zyxel")) return "Zyxel";
        if (lower.contains("procurve") || lower.contains("hewlett-packard") || lower.contains("hewlett packard")
                || containsWord(lower, "hp")) return "HP";
        if (lower.contains("dell")) return "Dell";
        if (lower.contains("epson")) return "Epson";
        if (lower.contains("brother")) return "Brother";
        if (lower.contains("canon")) return "Canon";
        if (lower.contains("ricoh")) return "Ricoh";
        if (lower.contains("xerox")) return "Xerox";
        if (lower.contains("kyocera")) return "Kyocera";
        if (lower.contains("lexmark")) return "Lexmark";
        if (lower.contains("apc")) return "APC";
        if (lower.contains("hikvision")) return "Hikvision";
        if (lower.contains("vmware")) return "VMware";
        if (lower.contains("microsoft") || lower.contains("windows")) return "Microsoft";
        if (lower.contains("apple") || lower.contains("macos") || lower.contains("darwin")) return "Apple";
        return null;
    }

    static String inferOsFromDescr(String sysDescr) {
        if (!isNotEmpty(sysDescr)) {
            return null;
        }
        String lower = sysDescr.toLowerCase(Locale.ROOT);
        if (lower.contains("cisco nx-os") || lower.contains("nx-os")) return "Cisco NX-OS";
        if (lower.contains("ios-xe") || lower.contains("ios xe")) return "Cisco IOS XE";
        if (lower.contains("cisco ios")) return "Cisco IOS";
        if (lower.contains("routeros")) return "RouterOS";
        if (lower.contains("junos")) return "Junos";
        if (lower.contains("fortios") || lower.contains("fortigate")) return "FortiOS";
        if (lower.contains("vmware esxi") || lower.contains("esxi")) return "VMware ESXi";
        if (lower.contains("freebsd")) return "FreeBSD";
        if (lower.contains("openbsd")) return "OpenBSD";
        if (lower.contains("netbsd")) return "NetBSD";
        if (lower.contains("windows")) return "Windows";
        if (lower.contains("macos") || lower.contains("mac os x") || lower.contains("darwin")) return "macOS";
        if (lower.contains("ubuntu")) return "Ubuntu Linux";
        if (lower.contains("debian")) return "Debian Linux";
        if (lower.contains("linux")) return "Linux";
        return null;
    }

    static String inferModelFromDescr(String sysDescr) {
        if (!isNotEmpty(sysDescr)) {
            return null;
        }
        Matcher m;

        m = CISCO_MODEL_PATTERN.matcher(sysDescr);
        if (m.find() && sysDescr.toLowerCase(Locale.ROOT).contains("cisco")) {
            return m.group(1).trim();
        }

        m = MIKROTIK_MODEL_PATTERN.matcher(sysDescr);
        if (m.find()) {
            return m.group(1).trim();
        }

        m = HP_MODEL_PATTERN.matcher(sysDescr);
        if (m.find()) {
            return m.group(1).trim();
        }

        if (sysDescr.toLowerCase(Locale.ROOT).contains("synology")) {
            m = SYNOLOGY_MODEL_PATTERN.matcher(sysDescr);
            if (m.find()) {
                return m.group(1).trim();
            }
        }

        if (sysDescr.toLowerCase(Locale.ROOT).contains("qnap")) {
            m = QNAP_MODEL_PATTERN.matcher(sysDescr);
            if (m.find()) {
                return m.group(1).trim();
            }
        }

        return null;
    }

    static String inferDeviceType(String sysDescr) {
        if (!isNotEmpty(sysDescr)) {
            return null;
        }
        String lower = sysDescr.toLowerCase(Locale.ROOT);
        if (lower.contains("laserjet") || lower.contains("officejet") || lower.contains("deskjet")
                || lower.contains("jetdirect") || lower.contains("printer") || lower.contains("mfp")
                || lower.contains("xerox") || lower.contains("lexmark") || lower.contains("kyocera")
                || lower.contains("ricoh") || lower.contains("epson") || lower.contains("brother")
                || lower.contains("canon")) {
            return "Printer (SNMP)";
        }
        if (lower.contains("ups") || lower.contains("smart-ups") || lower.contains("apc web/snmp")) {
            return "UPS (SNMP)";
        }
        if (lower.contains("synology") || lower.contains("qnap") || lower.contains("truenas")
                || lower.contains("freenas") || containsWord(lower, "nas")) {
            return "NAS (SNMP)";
        }
        if (lower.contains("fortigate") || lower.contains("firewall") || lower.contains("pfsense")
                || lower.contains("opnsense")) {
            return "Firewall (SNMP)";
        }
        if (lower.contains("access point") || lower.contains("unifi ap") || lower.contains("uap")
                || lower.contains("aironet")) {
            return "Access Point (SNMP)";
        }
        if (lower.contains("switch") || lower.contains("catalyst") || lower.contains("procurve")
                || lower.contains("c2960") || lower.contains("ws-c")) {
            return "Network Switch (SNMP)";
        }
        if (lower.contains("router") || lower.contains("routeros") || lower.contains("isr")
                || lower.contains("asr") || lower.contains("edgerouter") || lower.contains("mikrotik")) {
            return "Router (SNMP)";
        }
        return null;
    }

    static String formatUptime(long hundredths) {
        if (hundredths < 0) {
            return "0s";
        }
        long totalSeconds = hundredths / 100L;
        long days = totalSeconds / 86400L;
        long hours = (totalSeconds % 86400L) / 3600L;
        long minutes = (totalSeconds % 3600L) / 60L;
        long seconds = totalSeconds % 60L;

        StringBuilder sb = new StringBuilder();
        if (days > 0) {
            sb.append(days).append("d ");
        }
        if (hours > 0 || days > 0) {
            sb.append(hours).append("h ");
        }
        if (minutes > 0 || hours > 0 || days > 0) {
            sb.append(minutes).append("m ");
        }
        sb.append(seconds).append("s");
        return sb.toString();
    }

    private static String normalizeHostname(String raw) {
        String sanitized = sanitizeText(raw);
        if (sanitized == null) {
            return null;
        }
        while (sanitized.endsWith(".")) {
            sanitized = sanitized.substring(0, sanitized.length() - 1).trim();
        }
        return sanitized.isEmpty() ? null : sanitized;
    }

    private static String sanitizeText(String raw) {
        if (raw == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                sb.append(' ');
            } else if (!Character.isISOControl(c)) {
                sb.append(c);
            }
        }
        String collapsed = sb.toString().trim().replaceAll("\\s+", " ");
        return collapsed.isEmpty() ? null : collapsed;
    }

    private static boolean isGenericValue(String value) {
        if (!isNotEmpty(value)) {
            return true;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.equals("unknown")
                || lower.equals("desconocido")
                || lower.equals("localhost")
                || lower.equals("none")
                || lower.equals("n/a")
                || lower.equals("not configured")
                || lower.equals("not set")
                || lower.equals("unset")
                || lower.equals("null");
    }

    private static boolean isNotEmpty(String s) {
        return s != null && !s.isEmpty();
    }

    private static boolean containsWord(String text, String word) {
        int len = word.length();
        int idx = 0;
        while ((idx = text.indexOf(word, idx)) >= 0) {
            boolean leftOk = (idx == 0) || !Character.isLetterOrDigit(text.charAt(idx - 1));
            int after = idx + len;
            boolean rightOk = (after >= text.length()) || !Character.isLetterOrDigit(text.charAt(after));
            if (leftOk && rightOk) {
                return true;
            }
            idx = after;
        }
        return false;
    }

    // ==================== ASN.1 BER Encoding ====================

    private static byte[] encodeVarBindList(String[] oids) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String oid : oids) {
            ByteArrayOutputStream vbContent = new ByteArrayOutputStream();
            writeTlv(vbContent, TAG_OID, encodeOid(oid));
            writeTlv(vbContent, TAG_NULL, new byte[0]);
            writeTlv(out, TAG_SEQUENCE, vbContent.toByteArray());
        }
        return out.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        if (oid == null || oid.trim().isEmpty()) {
            throw new IllegalArgumentException("OID must not be empty");
        }
        String normalized = oid.trim();
        if (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        String[] parts = normalized.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("OID must have at least 2 arcs: " + oid);
        }
        long first = Long.parseLong(parts[0]);
        long second = Long.parseLong(parts[1]);
        if (first < 0 || first > 2 || second < 0 || (first < 2 && second >= 40)) {
            throw new IllegalArgumentException("Invalid leading OID arcs: " + oid);
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBase128(out, first * 40L + second);
        for (int i = 2; i < parts.length; i++) {
            long arc = Long.parseLong(parts[i]);
            if (arc < 0) {
                throw new IllegalArgumentException("Negative OID arc: " + oid);
            }
            writeBase128(out, arc);
        }
        return out.toByteArray();
    }

    private static void writeBase128(ByteArrayOutputStream out, long value) {
        byte[] tmp = new byte[10];
        int idx = 0;
        tmp[idx++] = (byte) (value & 0x7F);
        long remaining = value >>> 7;
        while (remaining != 0) {
            tmp[idx++] = (byte) ((remaining & 0x7F) | 0x80);
            remaining >>>= 7;
        }
        for (int i = idx - 1; i >= 0; i--) {
            out.write(tmp[i]);
        }
    }

    static byte[] encodeInteger(long value) {
        if (value == 0L) {
            return new byte[]{0x00};
        }
        byte[] tmp = new byte[8];
        int pos = 8;
        long v = value;
        if (v > 0) {
            while (v > 0) {
                tmp[--pos] = (byte) (v & 0xFF);
                v >>>= 8;
            }
            if ((tmp[pos] & 0x80) != 0) {
                byte[] padded = new byte[8 - pos + 1];
                padded[0] = 0x00;
                System.arraycopy(tmp, pos, padded, 1, 8 - pos);
                return padded;
            }
        } else {
            while (v < -128 || v > 127) {
                tmp[--pos] = (byte) (v & 0xFF);
                v >>= 8;
            }
            tmp[--pos] = (byte) (v & 0xFF);
        }
        byte[] result = new byte[8 - pos];
        System.arraycopy(tmp, pos, result, 0, result.length);
        return result;
    }

    private static byte[] encodeTlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 6);
        writeTlv(out, tag, content);
        return out.toByteArray();
    }

    private static void writeTlv(ByteArrayOutputStream out, int tag, byte[] content) {
        out.write(tag & 0xFF);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
    }

    private static void writeLength(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
        } else if (length <= 0xFF) {
            out.write(0x81);
            out.write(length);
        } else if (length <= 0xFFFF) {
            out.write(0x82);
            out.write((length >> 8) & 0xFF);
            out.write(length & 0xFF);
        } else if (length <= 0xFFFFFF) {
            out.write(0x83);
            out.write((length >> 16) & 0xFF);
            out.write((length >> 8) & 0xFF);
            out.write(length & 0xFF);
        } else {
            out.write(0x84);
            out.write((length >> 24) & 0xFF);
            out.write((length >> 16) & 0xFF);
            out.write((length >> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }

    // ==================== ASN.1 BER Decoding ====================

    private static String decodeOidValue(byte[] data, int start, int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("Empty OID value");
        }
        int end = start + length;
        int pos = start;

        long firstSubId = 0;
        int count = 0;
        while (true) {
            if (pos >= end) {
                throw new IllegalArgumentException("Unterminated OID first sub-identifier");
            }
            if (++count > 9) {
                throw new IllegalArgumentException("OID sub-identifier overflow");
            }
            int b = data[pos++] & 0xFF;
            firstSubId = (firstSubId << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) {
                break;
            }
        }

        long firstArc;
        long secondArc;
        if (firstSubId < 40) {
            firstArc = 0;
            secondArc = firstSubId;
        } else if (firstSubId < 80) {
            firstArc = 1;
            secondArc = firstSubId - 40;
        } else {
            firstArc = 2;
            secondArc = firstSubId - 80;
        }

        StringBuilder sb = new StringBuilder();
        sb.append(firstArc).append('.').append(secondArc);
        int arcs = 2;

        while (pos < end) {
            if (++arcs > MAX_OID_ARCS) {
                throw new IllegalArgumentException("OID exceeds maximum arc count");
            }
            long subId = 0;
            int bytesRead = 0;
            while (true) {
                if (pos >= end) {
                    throw new IllegalArgumentException("Unterminated OID sub-identifier");
                }
                if (++bytesRead > 9) {
                    throw new IllegalArgumentException("OID sub-identifier overflow");
                }
                int b = data[pos++] & 0xFF;
                subId = (subId << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) {
                    break;
                }
            }
            sb.append('.').append(subId);
        }

        return sb.toString();
    }

    private static long decodeUnsignedLong(byte[] data, int start, int length) {
        if (length < 1 || length > 8) {
            throw new IllegalArgumentException("Invalid unsigned integer length: " + length);
        }
        long result = 0;
        for (int i = 0; i < length; i++) {
            result = (result << 8) | (data[start + i] & 0xFF);
        }
        return result;
    }

    private static final class BerCursor {
        final byte[] data;
        int pos;
        final int end;

        BerCursor(byte[] data, int start, int end) {
            this.data = data;
            this.pos = start;
            this.end = end;
        }

        boolean hasRemaining() {
            return pos < end;
        }

        int readTag() {
            if (pos >= end) {
                throw new IllegalArgumentException("Unexpected end of BER data while reading tag");
            }
            return data[pos++] & 0xFF;
        }

        int readLength() {
            if (pos >= end) {
                throw new IllegalArgumentException("Unexpected end of BER data while reading length");
            }
            int first = data[pos++] & 0xFF;
            if (first < 0x80) {
                return first;
            }
            if (first == 0x80) {
                throw new IllegalArgumentException("Indefinite BER length not supported");
            }
            int numBytes = first & 0x7F;
            if (numBytes > MAX_LENGTH_BYTES || pos + numBytes > end) {
                throw new IllegalArgumentException("Invalid BER length bytes: " + numBytes);
            }
            long len = 0;
            for (int i = 0; i < numBytes; i++) {
                len = (len << 8) | (data[pos++] & 0xFF);
            }
            if (len < 0 || len > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("BER length out of bounds: " + len);
            }
            return (int) len;
        }

        int checkedEnd(int len) {
            if (len < 0 || len > end - pos) {
                throw new IllegalArgumentException("BER length exceeds bounds: " + len);
            }
            return pos + len;
        }

        long readIntegerChecked() {
            if (readTag() != TAG_INTEGER) {
                throw new IllegalArgumentException("Expected BER INTEGER tag");
            }
            int len = readLength();
            if (len < 1 || len > 8) {
                throw new IllegalArgumentException("Invalid BER INTEGER length: " + len);
            }
            int nextEnd = checkedEnd(len);
            long value = (data[pos] & 0x80) != 0 ? -1L : 0L;
            for (int i = 0; i < len; i++) {
                value = (value << 8) | (data[pos + i] & 0xFF);
            }
            pos = nextEnd;
            return value;
        }

        byte[] readOctetString() {
            if (readTag() != TAG_OCTET_STRING) {
                throw new IllegalArgumentException("Expected BER OCTET STRING tag");
            }
            int len = readLength();
            int nextEnd = checkedEnd(len);
            byte[] out = new byte[len];
            System.arraycopy(data, pos, out, 0, len);
            pos = nextEnd;
            return out;
        }

        String readOid() {
            if (readTag() != TAG_OID) {
                throw new IllegalArgumentException("Expected BER OID tag");
            }
            int len = readLength();
            int nextEnd = checkedEnd(len);
            String oid = decodeOidValue(data, pos, len);
            pos = nextEnd;
            return oid;
        }
    }

    static final class SnmpResponse {
        final int version;
        final String community;
        final int requestId;
        final int errorStatus;
        final int errorIndex;
        final String sysDescr;
        final String sysObjectId;
        final Long sysUpTimeTicks;
        final String sysContact;
        final String sysName;
        final String sysLocation;

        SnmpResponse(
                int version,
                String community,
                int requestId,
                int errorStatus,
                int errorIndex,
                String sysDescr,
                String sysObjectId,
                Long sysUpTimeTicks,
                String sysContact,
                String sysName,
                String sysLocation
        ) {
            this.version = version;
            this.community = community;
            this.requestId = requestId;
            this.errorStatus = errorStatus;
            this.errorIndex = errorIndex;
            this.sysDescr = sysDescr;
            this.sysObjectId = sysObjectId;
            this.sysUpTimeTicks = sysUpTimeTicks;
            this.sysContact = sysContact;
            this.sysName = sysName;
            this.sysLocation = sysLocation;
        }
    }
}
