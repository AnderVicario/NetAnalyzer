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

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class NetBIOSDiscovery implements DiscoveryMethod {

    private static final String TAG = "NetBIOSDiscovery";
    static final int NETBIOS_PORT = 137;
    private static final int DEFAULT_TIMEOUT_MS = 1500;
    private static final int DEFAULT_THREADS = 40;
    private static final int DEFAULT_RETRIES = 0;
    private static final boolean DEFAULT_INCLUDE_WORKGROUP = true;

    private static final Random RANDOM = new Random();

    private final Context context;
    private final int timeoutMs;
    private final int threadCount;
    private final int retries;
    private final boolean includeWorkgroup;

    public NetBIOSDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.timeoutMs = DEFAULT_TIMEOUT_MS;
        this.threadCount = DEFAULT_THREADS;
        this.retries = DEFAULT_RETRIES;
        this.includeWorkgroup = DEFAULT_INCLUDE_WORKGROUP;
    }

    public NetBIOSDiscovery() {
        this(DEFAULT_TIMEOUT_MS, DEFAULT_THREADS, DEFAULT_RETRIES, DEFAULT_INCLUDE_WORKGROUP);
    }

    public NetBIOSDiscovery(int timeoutMs, int threadCount, int retries, boolean includeWorkgroup) {
        this.context = null;
        this.timeoutMs = timeoutMs;
        this.threadCount = threadCount;
        this.retries = retries;
        this.includeWorkgroup = includeWorkgroup;
    }

    @Override
    public String getName() {
        return "NetBIOS";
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
        boolean effectiveIncludeWorkgroup = includeWorkgroup;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            int defaultTimeout = context.getResources().getInteger(R.integer.netbios_timeout_default);
            int minTimeout = context.getResources().getInteger(R.integer.netbios_timeout_min);
            int maxTimeout = context.getResources().getInteger(R.integer.netbios_timeout_max);
            effectiveTimeoutMs = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("netbios", "timeout", String.valueOf(defaultTimeout)),
                    defaultTimeout, minTimeout, maxTimeout);

            int defaultThreads = context.getResources().getInteger(R.integer.netbios_threads_default);
            int minThreads = context.getResources().getInteger(R.integer.netbios_threads_min);
            int maxThreads = context.getResources().getInteger(R.integer.netbios_threads_max);
            effectiveThreads = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("netbios", "threads", String.valueOf(defaultThreads)),
                    defaultThreads, minThreads, maxThreads);

            int defaultRetries = context.getResources().getInteger(R.integer.netbios_retries_default);
            int minRetries = context.getResources().getInteger(R.integer.netbios_retries_min);
            int maxRetries = context.getResources().getInteger(R.integer.netbios_retries_max);
            effectiveRetries = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("netbios", "retries", String.valueOf(defaultRetries)),
                    defaultRetries, minRetries, maxRetries);

            effectiveIncludeWorkgroup = Boolean.parseBoolean(
                    pm.getMethodParam("netbios", "include_workgroup", String.valueOf(DEFAULT_INCLUDE_WORKGROUP)));
        }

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
        Log.d(TAG, "Starting NetBIOS scan on " + totalHostsLong + " hosts (threads=" + poolSize
                + ", timeout=" + effectiveTimeoutMs + "ms, retries=" + effectiveRetries
                + ", includeWorkgroup=" + effectiveIncludeWorkgroup + ")");

        Map<String, DeviceInfo> deviceMap = new ConcurrentHashMap<>();
        AtomicInteger scanned = new AtomicInteger(0);
        AtomicInteger lastProgress = new AtomicInteger(-1);
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);

        final int finalTimeoutMs = effectiveTimeoutMs;
        final int finalRetries = effectiveRetries;
        final boolean finalIncludeWorkgroup = effectiveIncludeWorkgroup;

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
                        NetBIOSResult result = queryNodeStatus(
                                ip, NETBIOS_PORT, finalTimeoutMs, finalRetries, token);
                        if (result != null && result.hostname != null && !result.hostname.isEmpty()) {
                            DeviceInfo device = createDeviceInfo(ip, result, finalIncludeWorkgroup);
                            deviceMap.put(ip, device);
                            if (callback != null) {
                                callback.onDeviceFound(device);
                            }
                            Log.i(TAG, "NetBIOS detected: " + ip + " -> " + result.hostname
                                    + " [" + result.mac + "]");
                        }
                    } catch (Exception e) {
                        Log.e(TAG, "Error in NetBIOS query to " + ip, e);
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
            Log.e(TAG, "NetBIOS scan interrupted");
        } finally {
            executor.shutdownNow();
        }

        if (callback != null && (token == null || !token.isCancelled()) && lastProgress.get() != 100) {
            callback.onProgress(100, null);
        }

        Log.d(TAG, "NetBIOS scan finished. Devices found: " + deviceMap.size());
        return new ArrayList<>(deviceMap.values());
    }

    static DeviceInfo createDeviceInfo(String ip, NetBIOSResult result, boolean includeWorkgroup) {
        String validMac = isValidMac(result.mac) ? result.mac : null;
        DeviceInfo device = new DeviceInfo(ip, validMac, null, null);
        if (result.hostname != null && !result.hostname.isEmpty()) {
            device.setHostname(new DeviceInfo.PriorityValue(1, result.hostname));
        }
        if (validMac != null) {
            device.addDetail("mac", validMac);
        }
        if (includeWorkgroup && result.workgroup != null && !result.workgroup.isEmpty()) {
            device.addDetail("NETBIOS_WORKGROUP", result.workgroup);
        }
        return device;
    }

    static NetBIOSResult queryNodeStatus(
            String ipAddress,
            int port,
            int timeoutMs,
            int retries,
            CancellationToken token
    ) {
        if (ipAddress == null || ipAddress.trim().isEmpty()) {
            return null;
        }
        if (token != null && token.isCancelled()) {
            return null;
        }

        int safeTimeout = Math.max(50, timeoutMs);
        int maxAttempts = Math.max(0, retries) + 1;

        InetAddress address;
        try {
            address = InetAddress.getByName(ipAddress);
        } catch (IOException e) {
            return null;
        }

        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(safeTimeout);
            byte[] request = buildNBSTATRequest();
            DatagramPacket packet = new DatagramPacket(request, request.length, address, port);
            byte[] buffer = new byte[1024];

            for (int attempt = 0; attempt < maxAttempts; attempt++) {
                if (token != null && token.isCancelled()) {
                    return null;
                }
                try {
                    socket.send(packet);
                    DatagramPacket response = new DatagramPacket(buffer, buffer.length);
                    socket.receive(response);
                    return parseNBSTATResponse(response.getData(), response.getLength());
                } catch (SocketTimeoutException e) {
                    // Retry if attempts remain
                }
            }
        } catch (IOException ignored) {
            return null;
        }

        return null;
    }

    static byte[] buildNBSTATRequest() {
        ByteBuffer buffer = ByteBuffer.allocate(50);

        short transactionId = (short) RANDOM.nextInt(0xFFFF);
        buffer.putShort(transactionId);
        buffer.putShort((short) 0x0000);  // Flags
        buffer.putShort((short) 1);       // Questions
        buffer.putShort((short) 0);       // Answer RRs
        buffer.putShort((short) 0);       // Authority RRs
        buffer.putShort((short) 0);       // Additional RRs

        byte[] encodedName = new byte[32];
        // '*' (0x2A) -> 'CK'
        encodedName[0] = (byte) 'C';
        encodedName[1] = (byte) 'K';
        // 15 null bytes (0x00) -> 'AA'
        for (int i = 1; i < 16; i++) {
            encodedName[i * 2] = (byte) 'A';
            encodedName[i * 2 + 1] = (byte) 'A';
        }

        buffer.put((byte) 0x20);          // Name length 32
        buffer.put(encodedName);          // 32 encoded bytes
        buffer.put((byte) 0x00);          // Terminator

        buffer.putShort((short) 0x0021);  // Type: NBSTAT (33)
        buffer.putShort((short) 0x0001);  // Class: IN

        return buffer.array();
    }

    static NetBIOSResult parseNBSTATResponse(byte[] data, int length) {
        if (data == null || length < 12 || length > data.length) {
            return null;
        }

        try {
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(data, 0, length));

            dis.readShort(); // transactionId
            short flags = dis.readShort();
            int questions = dis.readUnsignedShort();
            int answerRRs = dis.readUnsignedShort();
            dis.readShort(); // authorityRRs
            dis.readShort(); // additionalRRs

            if ((flags & 0x8000) == 0) {
                return null;
            }
            if ((flags & 0x000F) != 0) {
                return null;
            }

            for (int i = 0; i < questions; i++) {
                skipNameField(dis);
                if (dis.available() < 4) {
                    return null;
                }
                dis.readShort(); // qType
                dis.readShort(); // qClass
            }

            for (int i = 0; i < answerRRs; i++) {
                skipNameField(dis);
                if (dis.available() < 10) {
                    return null;
                }

                int type = dis.readUnsignedShort();
                dis.readShort(); // rrClass
                dis.readInt();   // ttl
                int dataLen = dis.readUnsignedShort();

                if (dataLen > dis.available()) {
                    break;
                }

                if (type == 0x0021 && dataLen > 0) {
                    byte[] rrData = new byte[dataLen];
                    dis.readFully(rrData);
                    ByteArrayInputStream bais = new ByteArrayInputStream(rrData);

                    if (bais.available() < 1) {
                        return null;
                    }
                    int numNames = bais.read();
                    String hostname = null;
                    String workgroup = null;

                    for (int n = 0; n < numNames; n++) {
                        if (bais.available() < 18) {
                            return null;
                        }
                        byte[] rawName = new byte[15];
                        readFully(bais, rawName);
                        int suffix = bais.read();
                        int flagHigh = bais.read();
                        int flagLow = bais.read();
                        int nameFlags = (flagHigh << 8) | flagLow;

                        String decodedName = new String(rawName, StandardCharsets.US_ASCII).trim();
                        if (decodedName.isEmpty()) {
                            continue;
                        }

                        boolean isGroup = (nameFlags & 0x8000) != 0;
                        if (!isGroup && suffix == 0x00) {
                            hostname = decodedName;
                        } else if (isGroup && suffix == 0x00) {
                            workgroup = decodedName;
                        }
                    }

                    String mac = null;
                    if (bais.available() >= 6) {
                        byte[] macBytes = new byte[6];
                        readFully(bais, macBytes);
                        String candidate = bytesToMAC(macBytes);
                        if (isValidMac(candidate)) {
                            mac = candidate;
                        }
                    }

                    if (hostname != null) {
                        return new NetBIOSResult(hostname, workgroup, mac);
                    }
                    break;
                } else {
                    skipFully(dis, dataLen);
                }
            }
        } catch (Exception ignored) {
            return null;
        }
        return null;
    }

    private static void readFully(ByteArrayInputStream bais, byte[] dest) throws IOException {
        int offset = 0;
        while (offset < dest.length) {
            int read = bais.read(dest, offset, dest.length - offset);
            if (read < 0) {
                throw new IOException("Unexpected EOF in NBSTAT record");
            }
            offset += read;
        }
    }

    private static void skipNameField(DataInputStream dis) throws IOException {
        while (true) {
            if (dis.available() < 1) {
                throw new IOException("Unexpected EOF in NetBIOS name");
            }
            int len = dis.readUnsignedByte();
            if (len == 0) {
                break;
            }
            if ((len & 0xC0) == 0xC0) {
                if (dis.available() < 1) {
                    throw new IOException("Unexpected EOF in NetBIOS pointer");
                }
                dis.readUnsignedByte();
                break;
            }
            if (len > dis.available()) {
                throw new IOException("NetBIOS label exceeds available bytes");
            }
            skipFully(dis, len);
        }
    }

    private static void skipFully(DataInputStream dis, int n) throws IOException {
        if (n <= 0) {
            return;
        }
        int remaining = n;
        while (remaining > 0) {
            long skipped = dis.skip(remaining);
            if (skipped <= 0) {
                dis.readByte();
                remaining--;
            } else {
                remaining -= (int) skipped;
            }
        }
    }

    private static String bytesToMAC(byte[] mac) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < mac.length; i++) {
            sb.append(String.format("%02X", mac[i] & 0xFF));
            if (i < mac.length - 1) {
                sb.append(':');
            }
        }
        return sb.toString();
    }

    private static boolean isValidMac(String mac) {
        return mac != null && !mac.isEmpty() && !"00:00:00:00:00:00".equals(mac);
    }

    static final class NetBIOSResult {
        final String hostname;
        final String workgroup;
        final String mac;

        NetBIOSResult(String hostname, String workgroup, String mac) {
            this.hostname = hostname;
            this.workgroup = workgroup;
            this.mac = mac;
        }
    }
}
