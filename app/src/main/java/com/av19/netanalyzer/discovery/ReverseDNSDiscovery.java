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
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Discovers LAN hostnames (especially DHCP hostnames of silent mobile devices)
 * by sending direct UDP port 53 PTR queries to local/private DNS servers.
 */
public class ReverseDNSDiscovery implements DiscoveryMethod {

    private static final String TAG = "ReverseDNSDiscovery";
    static final int DNS_PORT = 53;
    static final int TYPE_PTR = 12;
    static final int CLASS_IN = 1;

    private static final int DEFAULT_TIMEOUT_MS = 600;
    private static final int DEFAULT_THREADS = 30;
    private static final int DEFAULT_RETRIES = 0;
    private static final boolean DEFAULT_PRIVATE_DNS_ONLY = true;
    private static final String DEFAULT_DNS_SERVER = "";
    private static final int MAX_HOST_SCAN = 1024;

    private static final Random RANDOM = new Random();

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$"
    );

    private static final List<String> LOCAL_SUFFIXES = Arrays.asList(
            ".home.arpa", ".fritz.box", ".localdomain", ".internal",
            ".router", ".local", ".home", ".corp", ".lan"
    );

    private static final Set<String> PLACEHOLDER_HOSTNAMES = new HashSet<>(Arrays.asList(
            "", "unknown", "localhost", "unassigned", "dhcp", "none", "null"
    ));

    private final Context context;
    private final int timeoutMs;
    private final int threadCount;
    private final int retries;
    private final boolean privateDnsOnly;
    private final String customDnsServer;

    public ReverseDNSDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.timeoutMs = DEFAULT_TIMEOUT_MS;
        this.threadCount = DEFAULT_THREADS;
        this.retries = DEFAULT_RETRIES;
        this.privateDnsOnly = DEFAULT_PRIVATE_DNS_ONLY;
        this.customDnsServer = DEFAULT_DNS_SERVER;
    }

    public ReverseDNSDiscovery() {
        this(DEFAULT_TIMEOUT_MS, DEFAULT_THREADS, DEFAULT_RETRIES,
                DEFAULT_PRIVATE_DNS_ONLY, DEFAULT_DNS_SERVER);
    }

    public ReverseDNSDiscovery(int timeoutMs, int threadCount, int retries,
                               boolean privateDnsOnly, String customDnsServer) {
        this.context = null;
        this.timeoutMs = timeoutMs;
        this.threadCount = threadCount;
        this.retries = retries;
        this.privateDnsOnly = privateDnsOnly;
        this.customDnsServer = customDnsServer != null ? customDnsServer.trim() : "";
    }

    @Override
    public String getName() {
        return "Reverse DNS";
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

        int effectiveTimeoutMs = timeoutMs;
        int effectiveThreads = threadCount;
        int effectiveRetries = retries;
        boolean effectivePrivateOnly = privateDnsOnly;
        String effectiveCustomDns = customDnsServer;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            int defTimeout = context.getResources().getInteger(R.integer.rdns_timeout_default);
            int minTimeout = context.getResources().getInteger(R.integer.rdns_timeout_min);
            int maxTimeout = context.getResources().getInteger(R.integer.rdns_timeout_max);
            effectiveTimeoutMs = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("rdns", "timeout", String.valueOf(defTimeout)),
                    defTimeout, minTimeout, maxTimeout);

            int defThreads = context.getResources().getInteger(R.integer.rdns_threads_default);
            int minThreads = context.getResources().getInteger(R.integer.rdns_threads_min);
            int maxThreads = context.getResources().getInteger(R.integer.rdns_threads_max);
            effectiveThreads = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("rdns", "threads", String.valueOf(defThreads)),
                    defThreads, minThreads, maxThreads);

            int defRetries = context.getResources().getInteger(R.integer.rdns_retries_default);
            int minRetries = context.getResources().getInteger(R.integer.rdns_retries_min);
            int maxRetries = context.getResources().getInteger(R.integer.rdns_retries_max);
            effectiveRetries = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("rdns", "retries", String.valueOf(defRetries)),
                    defRetries, minRetries, maxRetries);

            effectivePrivateOnly = Boolean.parseBoolean(
                    pm.getMethodParam("rdns", "private_dns_only", String.valueOf(DEFAULT_PRIVATE_DNS_ONLY)));
            effectiveCustomDns = pm.getMethodParam("rdns", "dns_server", DEFAULT_DNS_SERVER);
        }

        List<String> dnsServers = resolveDnsServers(network, effectivePrivateOnly, effectiveCustomDns);
        if (dnsServers.isEmpty()) {
            Log.d(TAG, "No eligible local DNS servers found, skipping Reverse DNS discovery.");
            if (callback != null && (token == null || !token.isCancelled())) {
                callback.onProgress(100, null);
            }
            return new ArrayList<>();
        }

        List<String> targetIps = enumerateHosts(network.getNetworkAddress(), network.getNetmask());
        if (targetIps.isEmpty()) {
            if (callback != null && (token == null || !token.isCancelled())) {
                callback.onProgress(100, null);
            }
            return new ArrayList<>();
        }

        Log.d(TAG, "Starting Reverse DNS discovery on " + targetIps.size()
                + " host(s) using DNS server(s): " + dnsServers);

        Set<DeviceInfo> foundSet = ConcurrentHashMap.newKeySet();
        int totalHosts = targetIps.size();
        AtomicInteger completed = new AtomicInteger(0);
        AtomicInteger lastProgress = new AtomicInteger(-1);

        final int finalTimeoutMs = effectiveTimeoutMs;
        final int finalRetries = effectiveRetries;

        ExecutorService executor = Executors.newFixedThreadPool(Math.max(1, Math.min(effectiveThreads, totalHosts)));
        try {
            for (String ip : targetIps) {
                if (token != null && token.isCancelled()) break;
                executor.submit(() -> {
                    if (token != null && token.isCancelled()) return;
                    try {
                        for (String server : dnsServers) {
                            if (token != null && token.isCancelled()) return;
                            String rawFqdn = queryPtr(ip, server, finalTimeoutMs, finalRetries, token);
                            if (rawFqdn == null) continue;
                            String cleaned = cleanAndValidateHostname(rawFqdn, ip);
                            if (cleaned == null) continue;

                            DeviceInfo device = new DeviceInfo(ip, null, null, new ArrayList<>());
                            applyReverseDnsResult(device, cleaned, rawFqdn, server);
                            foundSet.add(device);
                            if (callback != null && (token == null || !token.isCancelled())) {
                                callback.onDeviceFound(device);
                            }
                            break;
                        }
                    } finally {
                        int done = completed.incrementAndGet();
                        if (callback != null && (token == null || !token.isCancelled())) {
                            int progress = Math.min(100, (done * 100) / totalHosts);
                            int prev = lastProgress.get();
                            if (progress != prev && lastProgress.compareAndSet(prev, progress)) {
                                callback.onProgress(progress, ip);
                            }
                        }
                    }
                });
            }

            executor.shutdown();
            long maxWaitMs = Math.max(5000L, (long) (totalHosts / Math.max(1, effectiveThreads) + 2)
                    * finalTimeoutMs * (finalRetries + 1L) * dnsServers.size());
            long deadline = System.currentTimeMillis() + Math.min(maxWaitMs, 60000L);
            while (!executor.awaitTermination(150, TimeUnit.MILLISECONDS)) {
                if ((token != null && token.isCancelled()) || System.currentTimeMillis() >= deadline) {
                    executor.shutdownNow();
                    break;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            executor.shutdownNow();
        } finally {
            if (!executor.isTerminated()) {
                executor.shutdownNow();
            }
        }

        if (callback != null && (token == null || !token.isCancelled()) && lastProgress.get() != 100) {
            callback.onProgress(100, null);
        }

        Log.i(TAG, "Reverse DNS discovery finished. Hosts resolved: " + foundSet.size());
        return new ArrayList<>(foundSet);
    }

    private String queryPtr(String ip, String dnsServer, int timeoutMs, int retries, CancellationToken token) {
        for (int attempt = 0; attempt <= retries; attempt++) {
            if (token != null && token.isCancelled()) return null;
            int txId = RANDOM.nextInt(0xFFFF) + 1;
            byte[] query = buildPtrQuery(txId, ip);
            if (query == null) return null;

            try (DatagramSocket socket = new DatagramSocket()) {
                socket.setSoTimeout(timeoutMs);
                InetAddress serverAddr = InetAddress.getByName(dnsServer);
                DatagramPacket sendPacket = new DatagramPacket(query, query.length, serverAddr, DNS_PORT);
                socket.send(sendPacket);

                byte[] buf = new byte[1024];
                DatagramPacket recvPacket = new DatagramPacket(buf, buf.length);
                socket.receive(recvPacket);
                return parsePtrResponse(recvPacket.getData(), recvPacket.getLength(), txId);
            } catch (SocketTimeoutException e) {
                // Retry if configured
            } catch (IOException e) {
                return null;
            }
        }
        return null;
    }

    private List<String> enumerateHosts(String networkAddress, String netmask) {
        try {
            int netInt = NetUtils.ipToInt(networkAddress);
            int maskInt = NetUtils.ipToInt(netmask);
            int base = netInt & maskInt;
            int broadcast = base | (~maskInt);
            int hostCount = broadcast - base - 1;
            if (hostCount <= 0) return Collections.emptyList();
            int limit = Math.min(hostCount, MAX_HOST_SCAN);
            List<String> ips = new ArrayList<>(limit);
            for (int i = 1; i <= limit; i++) {
                ips.add(NetUtils.intToIp(base + i));
            }
            return ips;
        } catch (IllegalArgumentException e) {
            return Collections.emptyList();
        }
    }

    // ==================== PURE-JAVA STATIC HELPERS (UNIT-TESTABLE) ====================

    static boolean isPrivateIpv4(String ip) {
        if (ip == null) return false;
        Matcher m = IPV4_PATTERN.matcher(ip.trim());
        if (!m.matches()) return false;
        int o1 = Integer.parseInt(m.group(1));
        int o2 = Integer.parseInt(m.group(2));
        int o3 = Integer.parseInt(m.group(3));
        int o4 = Integer.parseInt(m.group(4));
        if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255) return false;
        if (o1 == 10) return true;
        if (o1 == 172 && o2 >= 16 && o2 <= 31) return true;
        if (o1 == 192 && o2 == 168) return true;
        return o1 == 169 && o2 == 254;
    }

    private static boolean isValidIpv4(String ip) {
        if (ip == null) return false;
        Matcher m = IPV4_PATTERN.matcher(ip.trim());
        if (!m.matches()) return false;
        for (int i = 1; i <= 4; i++) {
            int o = Integer.parseInt(m.group(i));
            if (o < 0 || o > 255) return false;
        }
        return true;
    }

    static List<String> resolveDnsServers(NetworkInfo network, boolean privateDnsOnly, String customDnsServer) {
        Set<String> servers = new LinkedHashSet<>();

        if (customDnsServer != null && !customDnsServer.trim().isEmpty()) {
            String trimmed = customDnsServer.trim();
            if (isValidIpv4(trimmed)) {
                servers.add(trimmed);
            }
        }

        if (network != null) {
            if (network.getDns() != null) {
                for (String dns : network.getDns()) {
                    if (!isValidIpv4(dns)) continue;
                    String trimmed = dns.trim();
                    if (!privateDnsOnly || isPrivateIpv4(trimmed)) {
                        servers.add(trimmed);
                    }
                }
            }
            String gw = network.getGateway();
            if (isValidIpv4(gw)) {
                String trimmed = gw.trim();
                if (!privateDnsOnly || isPrivateIpv4(trimmed)) {
                    servers.add(trimmed);
                }
            }
        }

        return new ArrayList<>(servers);
    }

    static byte[] buildPtrQuery(int txId, String ipv4) {
        String reverseName = MDNSParser.buildReverseIpv4Name(ipv4);
        if (reverseName == null) return null;
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeShort(txId & 0xFFFF);
            dos.writeShort(0x0100); // RD = 1
            dos.writeShort(1);      // QDCOUNT
            dos.writeShort(0);      // ANCOUNT
            dos.writeShort(0);      // NSCOUNT
            dos.writeShort(0);      // ARCOUNT
            for (String label : reverseName.split("\\.")) {
                byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
                dos.writeByte(bytes.length);
                dos.write(bytes);
            }
            dos.writeByte(0);
            dos.writeShort(TYPE_PTR);
            dos.writeShort(CLASS_IN);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            return null;
        }
    }

    static String parsePtrResponse(byte[] data, int length, int expectedTxId) {
        if (data == null || length < 12) return null;
        ByteBuffer buf = ByteBuffer.wrap(data, 0, Math.min(length, data.length));
        int txId = buf.getShort() & 0xFFFF;
        if (txId != (expectedTxId & 0xFFFF)) return null;

        int flags = buf.getShort() & 0xFFFF;
        boolean isResponse = (flags & 0x8000) != 0;
        int rcode = flags & 0x000F;
        if (!isResponse || rcode != 0) return null;

        int qdCount = buf.getShort() & 0xFFFF;
        int anCount = buf.getShort() & 0xFFFF;
        buf.getShort(); // NSCOUNT
        buf.getShort(); // ARCOUNT

        for (int i = 0; i < qdCount; i++) {
            skipDnsName(buf);
            if (buf.remaining() < 4) return null;
            buf.getShort(); // QTYPE
            buf.getShort(); // QCLASS
        }

        for (int i = 0; i < anCount; i++) {
            if (buf.remaining() < 1) return null;
            skipDnsName(buf);
            if (buf.remaining() < 10) return null;
            int type = buf.getShort() & 0xFFFF;
            buf.getShort(); // CLASS
            buf.getInt();   // TTL
            int rdLength = buf.getShort() & 0xFFFF;
            if (buf.remaining() < rdLength) return null;

            int rdStart = buf.position();
            if (type == TYPE_PTR) {
                String target = readDnsName(buf);
                if (target != null && !target.trim().isEmpty()) {
                    return target.trim();
                }
            }
            buf.position(rdStart + rdLength);
        }
        return null;
    }

    private static void skipDnsName(ByteBuffer buf) {
        while (buf.remaining() > 0) {
            int len = buf.get() & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) == 0xC0) {
                if (buf.remaining() > 0) buf.get();
                break;
            }
            if (buf.remaining() < len) {
                buf.position(buf.limit());
                break;
            }
            buf.position(buf.position() + len);
        }
    }

    private static String readDnsName(ByteBuffer buf) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        int savedPos = -1;
        int jumps = 0;
        while (buf.remaining() > 0) {
            int len = buf.get() & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) == 0xC0) {
                if (buf.remaining() < 1) break;
                int offset = ((len & 0x3F) << 8) | (buf.get() & 0xFF);
                if (offset >= buf.limit() || ++jumps > 16) break;
                if (savedPos == -1) savedPos = buf.position();
                buf.position(offset);
                continue;
            }
            if (buf.remaining() < len) break;
            if (!first) sb.append('.');
            byte[] labelBytes = new byte[len];
            buf.get(labelBytes);
            sb.append(new String(labelBytes, StandardCharsets.UTF_8));
            first = false;
        }
        if (savedPos != -1) buf.position(savedPos);
        return sb.toString();
    }

    static String cleanAndValidateHostname(String rawFqdn, String ip) {
        if (rawFqdn == null) return null;
        String host = rawFqdn.trim();
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        String lower = host.toLowerCase(Locale.ROOT);
        for (String suffix : LOCAL_SUFFIXES) {
            if (lower.endsWith(suffix)) {
                host = host.substring(0, host.length() - suffix.length());
                lower = host.toLowerCase(Locale.ROOT);
                break;
            }
        }
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        host = host.trim();
        lower = host.toLowerCase(Locale.ROOT);

        if (PLACEHOLDER_HOSTNAMES.contains(lower) || isValidIpv4(host) || host.contains(":")) {
            return null;
        }

        // Reject synthetic IP-based PTR names like host-192-168-0-11 or 192.168.0.11.isp
        if (ip != null && isValidIpv4(ip)) {
            String[] octets = ip.trim().split("\\.");
            String dashIp = octets[0] + "-" + octets[1] + "-" + octets[2] + "-" + octets[3];
            String underIp = octets[0] + "_" + octets[1] + "_" + octets[2] + "_" + octets[3];
            if (lower.contains(dashIp) || lower.contains(underIp) || lower.contains(ip.trim())) {
                return null;
            }
        }

        return host;
    }

    static void applyReverseDnsResult(DeviceInfo device, String cleanHostname, String rawFqdn, String dnsServer) {
        if (device == null || cleanHostname == null || cleanHostname.isEmpty()) return;

        device.setHostname(new DeviceInfo.PriorityValue(1, cleanHostname));
        if (rawFqdn != null && !rawFqdn.isEmpty()) {
            device.addDetail("RDNS_FQDN", rawFqdn);
        }
        if (dnsServer != null && !dnsServer.isEmpty()) {
            device.addDetail("RDNS_SERVER", dnsServer);
        }

        String lower = cleanHostname.toLowerCase(Locale.ROOT);
        if (lower.startsWith("iphone")) {
            setInferredMobileHints(device, "Apple", "iOS", "iPhone (Reverse DNS)");
        } else if (lower.startsWith("ipad")) {
            setInferredMobileHints(device, "Apple", "iPadOS", "iPad (Reverse DNS)");
        } else if (lower.startsWith("macbook") || lower.startsWith("imac") || lower.startsWith("mac-mini") || lower.startsWith("macmini")) {
            setInferredMobileHints(device, "Apple", "macOS", "Mac (Reverse DNS)");
        } else if (lower.startsWith("galaxy") || lower.startsWith("sm-s") || lower.startsWith("sm-a")
                || lower.startsWith("sm-g") || lower.startsWith("samsung")) {
            setInferredMobileHints(device, "Samsung", "Android", "Android Phone (Reverse DNS)");
        } else if (lower.startsWith("pixel")) {
            setInferredMobileHints(device, "Google", "Android", "Android Phone (Reverse DNS)");
        } else if (lower.startsWith("redmi") || lower.startsWith("xiaomi") || lower.startsWith("poco")
                || lower.startsWith("mi-")) {
            setInferredMobileHints(device, "Xiaomi", "Android", "Android Phone (Reverse DNS)");
        } else if (lower.startsWith("oneplus")) {
            setInferredMobileHints(device, "OnePlus", "Android", "Android Phone (Reverse DNS)");
        } else if (lower.startsWith("huawei") || lower.startsWith("honor")) {
            setInferredMobileHints(device, "Huawei", "Android", "Android Phone (Reverse DNS)");
        } else if (lower.startsWith("android") || lower.startsWith("moto-") || lower.startsWith("motorola")
                || lower.startsWith("oppo") || lower.startsWith("realme")) {
            setInferredMobileHints(device, null, "Android", "Android Phone (Reverse DNS)");
        }
    }

    private static void setInferredMobileHints(DeviceInfo device, String vendor, String os, String deviceType) {
        if (vendor != null && (device.getVendor() == null || device.getVendor().isEmpty())) {
            device.setVendor(vendor, 0);
        }
        if (os != null && (device.getOs() == null || device.getOs().getPriority() < 0)) {
            device.setOs(new DeviceInfo.PriorityValue(0, os));
        }
        if (deviceType != null && !device.getExtraDetails().containsKey("device_type")) {
            device.addDetail("device_type", deviceType);
        }
    }
}
