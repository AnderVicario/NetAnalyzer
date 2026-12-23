package com.av19.netanalyzer.discovery;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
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
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class MDNSDiscovery implements DiscoveryMethod {
    private static final String TAG = "MDNSDiscovery";
    private static final int DEFAULT_SERVICE_TYPE_TIMEOUT_MS = 5000;
    private static final int DEFAULT_INSTANCE_TIMEOUT_MS = 5000;
    private static final int DEFAULT_SOCKET_TIMEOUT_MS = 500;
    private static final boolean DEFAULT_SEND_SECOND_QUERY = true;
    private static final boolean DEFAULT_PROBE_KNOWN_SERVICES = true;
    private static final boolean DEFAULT_REVERSE_LOOKUP = true;
    private static final int REVERSE_BATCH_SIZE = 16;
    private static final int REVERSE_BATCH_DELAY_MS = 15;
    // Porcentajes: fase1 (tipos) 25%, fase2 (instancias) 55% (o 75% sin reverse), fase3 (reverse PTR) 20%
    private static final int PHASE1_MAX_PROGRESS = 25;
    private static final int PHASE2_MAX_PROGRESS_WITH_REVERSE = 80;

    private final Context context;
    private final NsdManager nsdManager;
    private final int serviceTypeTimeoutMs;
    private final int instanceTimeoutMs;
    private final int socketTimeoutMs;
    private final boolean sendSecondQuery;
    private final boolean probeKnownServices;
    private final boolean reverseLookup;
    private final Map<String, DeviceInfo> foundDevices = new ConcurrentHashMap<>();
    private final Map<String, Integer> hostnameQualityByIp = new ConcurrentHashMap<>();
    private final Set<String> discoveredServiceTypes = Collections.synchronizedSet(new HashSet<>());
    private final Set<NsdManager.DiscoveryListener> activeListeners = Collections.synchronizedSet(new HashSet<>());

    public MDNSDiscovery(Context context) {
        this.context = context.getApplicationContext();
        this.nsdManager = (NsdManager) this.context.getSystemService(Context.NSD_SERVICE);
        this.serviceTypeTimeoutMs = DEFAULT_SERVICE_TYPE_TIMEOUT_MS;
        this.instanceTimeoutMs = DEFAULT_INSTANCE_TIMEOUT_MS;
        this.socketTimeoutMs = DEFAULT_SOCKET_TIMEOUT_MS;
        this.sendSecondQuery = DEFAULT_SEND_SECOND_QUERY;
        this.probeKnownServices = DEFAULT_PROBE_KNOWN_SERVICES;
        this.reverseLookup = DEFAULT_REVERSE_LOOKUP;
        if (nsdManager == null) {
            Log.e(TAG, "NsdManager is null! MDNS discovery will not work.");
        }
    }

    public MDNSDiscovery() {
        this(DEFAULT_SERVICE_TYPE_TIMEOUT_MS, DEFAULT_INSTANCE_TIMEOUT_MS,
                DEFAULT_SOCKET_TIMEOUT_MS, DEFAULT_SEND_SECOND_QUERY,
                DEFAULT_PROBE_KNOWN_SERVICES, DEFAULT_REVERSE_LOOKUP);
    }

    public MDNSDiscovery(int serviceTypeTimeoutMs, int instanceTimeoutMs, int socketTimeoutMs, boolean sendSecondQuery) {
        this(serviceTypeTimeoutMs, instanceTimeoutMs, socketTimeoutMs, sendSecondQuery,
                DEFAULT_PROBE_KNOWN_SERVICES, DEFAULT_REVERSE_LOOKUP);
    }

    public MDNSDiscovery(int serviceTypeTimeoutMs, int instanceTimeoutMs, int socketTimeoutMs,
                         boolean sendSecondQuery, boolean probeKnownServices, boolean reverseLookup) {
        this.context = null;
        this.nsdManager = null;
        this.serviceTypeTimeoutMs = serviceTypeTimeoutMs;
        this.instanceTimeoutMs = instanceTimeoutMs;
        this.socketTimeoutMs = socketTimeoutMs;
        this.sendSecondQuery = sendSecondQuery;
        this.probeKnownServices = probeKnownServices;
        this.reverseLookup = reverseLookup;
    }

    @Override
    public String getName() {
        return "MDNS";
    }

    @Override
    public List<DeviceInfo> discover(NetworkInfo network, CancellationToken token, ProgressCallback callback) {
        if (token != null && token.isCancelled()) {
            return new ArrayList<>();
        }

        int effectiveServiceTypeTimeout = serviceTypeTimeoutMs;
        int effectiveInstanceTimeout = instanceTimeoutMs;
        int effectiveSocketTimeout = socketTimeoutMs;
        boolean effectiveSendSecondQuery = sendSecondQuery;
        boolean effectiveProbeKnownServices = probeKnownServices;
        boolean effectiveReverseLookup = reverseLookup;

        if (context != null) {
            PreferencesManager pm = new PreferencesManager(context);

            int defaultSvcTimeout = context.getResources().getInteger(R.integer.mdns_service_type_timeout_default);
            int minSvcTimeout = context.getResources().getInteger(R.integer.mdns_service_type_timeout_min);
            int maxSvcTimeout = context.getResources().getInteger(R.integer.mdns_service_type_timeout_max);
            effectiveServiceTypeTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("mdns", "service_type_timeout", String.valueOf(defaultSvcTimeout)),
                    defaultSvcTimeout, minSvcTimeout, maxSvcTimeout);

            int defaultInstTimeout = context.getResources().getInteger(R.integer.mdns_instance_timeout_default);
            int minInstTimeout = context.getResources().getInteger(R.integer.mdns_instance_timeout_min);
            int maxInstTimeout = context.getResources().getInteger(R.integer.mdns_instance_timeout_max);
            effectiveInstanceTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("mdns", "instance_timeout", String.valueOf(defaultInstTimeout)),
                    defaultInstTimeout, minInstTimeout, maxInstTimeout);

            int defaultSockTimeout = context.getResources().getInteger(R.integer.mdns_socket_timeout_default);
            int minSockTimeout = context.getResources().getInteger(R.integer.mdns_socket_timeout_min);
            int maxSockTimeout = context.getResources().getInteger(R.integer.mdns_socket_timeout_max);
            effectiveSocketTimeout = NetUtils.parseIntOrDefault(
                    pm.getMethodParam("mdns", "socket_timeout", String.valueOf(defaultSockTimeout)),
                    defaultSockTimeout, minSockTimeout, maxSockTimeout);

            effectiveSendSecondQuery = Boolean.parseBoolean(
                    pm.getMethodParam("mdns", "send_second_query", String.valueOf(DEFAULT_SEND_SECOND_QUERY)));
            effectiveProbeKnownServices = Boolean.parseBoolean(
                    pm.getMethodParam("mdns", "probe_known_services", String.valueOf(DEFAULT_PROBE_KNOWN_SERVICES)));
            effectiveReverseLookup = Boolean.parseBoolean(
                    pm.getMethodParam("mdns", "reverse_lookup", String.valueOf(DEFAULT_REVERSE_LOOKUP)));
        }

        Log.d(TAG, "Starting MDNS discovery (svcTimeout=" + effectiveServiceTypeTimeout
                + "ms, instTimeout=" + effectiveInstanceTimeout
                + "ms, sockTimeout=" + effectiveSocketTimeout
                + "ms, sendSecondQuery=" + effectiveSendSecondQuery
                + ", probeKnownServices=" + effectiveProbeKnownServices
                + ", reverseLookup=" + effectiveReverseLookup + ")...");
        foundDevices.clear();
        hostnameQualityByIp.clear();
        discoveredServiceTypes.clear();
        activeListeners.clear();

        if (nsdManager == null) {
            Log.e(TAG, "Cannot start discovery: NsdManager is null");
            return new ArrayList<>();
        }

        if (callback != null) callback.onProgress(0, "Discovering MDNS service types...");

        WifiManager.MulticastLock multicastLock = acquireMulticastLock();
        try {
            // ==================== FASE 1: DESCUBRIR TIPOS DE SERVICIO ====================
            List<String> serviceTypes = discoverServiceTypes(
                    token, callback, effectiveServiceTypeTimeout, effectiveSocketTimeout, effectiveSendSecondQuery);

            if (effectiveProbeKnownServices) {
                for (String known : MDNSParser.KNOWN_MOBILE_SERVICES) {
                    if (!serviceTypes.contains(known)) {
                        serviceTypes.add(known);
                    }
                }
            }
            Log.i(TAG, "Total service types to browse: " + serviceTypes.size());

            if (token != null && token.isCancelled()) {
                return new ArrayList<>(foundDevices.values());
            }

            if (callback != null) {
                callback.onProgress(PHASE1_MAX_PROGRESS, "Found " + serviceTypes.size() + " service types");
            }

            int phase2EndProgress = effectiveReverseLookup ? PHASE2_MAX_PROGRESS_WITH_REVERSE : 100;

            // ==================== FASE 2: DESCUBRIR INSTANCIAS ====================
            if (!serviceTypes.isEmpty()) {
                CountDownLatch latch = new CountDownLatch(serviceTypes.size());
                AtomicInteger completedTypes = new AtomicInteger(0);
                int totalTypes = serviceTypes.size();
                int phase2Range = phase2EndProgress - PHASE1_MAX_PROGRESS;
                Runnable stopAllListener = this::stopAllDiscoveries;
                if (token != null) {
                    token.registerListener(stopAllListener);
                }

                try {
                    for (String serviceType : serviceTypes) {
                        if (token != null && token.isCancelled()) break;
                        startSubDiscovery(serviceType, token, latch, completedTypes, totalTypes, phase2Range, effectiveInstanceTimeout, callback);
                    }

                    // Esperar comprobando cancelación cada 200ms
                    long deadline = System.currentTimeMillis() + effectiveInstanceTimeout + 2000L;
                    boolean completed = false;
                    while (System.currentTimeMillis() < deadline) {
                        if (token != null && token.isCancelled()) {
                            stopAllDiscoveries();
                            break;
                        }
                        long remaining = Math.min(200L, Math.max(1L, deadline - System.currentTimeMillis()));
                        if (latch.await(remaining, TimeUnit.MILLISECONDS)) {
                            completed = true;
                            break;
                        }
                    }
                    if (!completed) {
                        if (token == null || !token.isCancelled()) {
                            Log.w(TAG, "Not all service types completed within timeout, forcing stop");
                        }
                        stopAllDiscoveries();
                    } else {
                        Log.d(TAG, "All service types completed successfully");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    Log.w(TAG, "Discovery interrupted");
                    stopAllDiscoveries();
                } finally {
                    if (token != null) {
                        token.unregisterListener(stopAllListener);
                    }
                }
            } else {
                Log.d(TAG, "No service types found, skipping instance browsing");
            }

            // ==================== FASE 3: RESOLUCIÓN INVERSA mDNS (PTR) ====================
            if (effectiveReverseLookup && (token == null || !token.isCancelled())) {
                if (callback != null) {
                    callback.onProgress(PHASE2_MAX_PROGRESS_WITH_REVERSE, "Running reverse mDNS lookup...");
                }
                performReverseMdnsLookup(network, token, callback, effectiveSocketTimeout, effectiveSendSecondQuery);
            }

            // Asegurar 100% solo si no se canceló
            if (callback != null && (token == null || !token.isCancelled())) {
                callback.onProgress(100, "MDNS discovery finished");
            }
        } finally {
            releaseMulticastLock(multicastLock);
        }

        Log.d(TAG, "MDNS discovery finished. Found " + foundDevices.size() + " devices");
        return new ArrayList<>(foundDevices.values());
    }

    private void startSubDiscovery(String serviceType, CancellationToken token,
                                   CountDownLatch latch, AtomicInteger completedTypes,
                                   int totalTypes, int phase2Range, int instanceTimeoutMs,
                                   ProgressCallback callback) {
        AtomicBoolean stopped = new AtomicBoolean(false);
        AtomicInteger instancesFound = new AtomicInteger(0);

        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if ((token != null && token.isCancelled()) || stopped.get()) return;
                instancesFound.incrementAndGet();

                nsdManager.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                    @Override
                    public void onServiceResolved(NsdServiceInfo resolvedInfo) {
                        if ((token != null && token.isCancelled()) || stopped.get()) return;
                        processResolvedService(resolvedInfo, callback);
                    }

                    @Override
                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                        Log.d(TAG, "Resolve failed for " + info.getServiceName() + ": " + errorCode);
                    }
                });
            }

            @Override
            public void onDiscoveryStarted(String serviceType) {
                Log.d(TAG, "Discovering: " + serviceType);
            }

            @Override
            public void onDiscoveryStopped(String serviceType) {
                Log.d(TAG, "Stopped: " + serviceType + " (" + instancesFound.get() + " instances)");
                if (!stopped.getAndSet(true)) {
                    int completed = completedTypes.incrementAndGet();
                    // Calcular y reportar progreso
                    int progress = PHASE1_MAX_PROGRESS + (completed * phase2Range / totalTypes);
                    if (callback != null && (token == null || !token.isCancelled())) {
                        callback.onProgress(progress, "Completed: " + serviceType);
                    }
                    activeListeners.remove(this);
                    latch.countDown();
                }
            }

            @Override
            public void onServiceLost(NsdServiceInfo serviceInfo) {
            }

            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                Log.e(TAG, "Start failed: " + serviceType + " error=" + errorCode);
                if (!stopped.getAndSet(true)) {
                    int completed = completedTypes.incrementAndGet();
                    int progress = PHASE1_MAX_PROGRESS + (completed * phase2Range / totalTypes);
                    if (callback != null && (token == null || !token.isCancelled())) {
                        callback.onProgress(progress, "Failed: " + serviceType);
                    }
                    activeListeners.remove(this);
                    latch.countDown();
                }
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {
                Log.e(TAG, "Stop failed: " + serviceType + " error=" + errorCode);
                if (!stopped.getAndSet(true)) {
                    int completed = completedTypes.incrementAndGet();
                    int progress = PHASE1_MAX_PROGRESS + (completed * phase2Range / totalTypes);
                    if (callback != null && (token == null || !token.isCancelled())) {
                        callback.onProgress(progress, "Stop failed: " + serviceType);
                    }
                    activeListeners.remove(this);
                    latch.countDown();
                }
            }
        };

        activeListeners.add(listener);
        nsdManager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener);

        // Temporizador para detener automáticamente después de instanceTimeoutMs
        new Thread(() -> {
            try {
                Thread.sleep(instanceTimeoutMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                if (!stopped.get()) {
                    Log.d(TAG, "Auto-stopping discovery for " + serviceType);
                    stopDiscovery(listener);
                }
            }
        }).start();
    }

    /**
     * Descubre tipos de servicio (0% -> PHASE1_MAX_PROGRESS% basado en tiempo)
     */
    private List<String> discoverServiceTypes(
            CancellationToken token,
            ProgressCallback callback,
            int serviceTypeTimeoutMs,
            int socketTimeoutMs,
            boolean sendSecondQuery
    ) {
        List<String> types = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        MulticastSocket socket = MDNSUtils.openMulticastSocket();
        if (socket == null) {
            Log.e(TAG, "Failed to open multicast socket for service type discovery");
            return types;
        }

        final MulticastSocket activeSocket = socket;
        Runnable closeSocketListener = activeSocket::close;
        if (token != null) {
            token.registerListener(closeSocketListener);
        }

        try {
            byte[] query = MDNSUtils.buildQuery("_services._dns-sd._udp.local", MDNSUtils.TYPE_PTR);
            MDNSUtils.sendQuery(socket, query);

            long startTime = System.currentTimeMillis();
            byte[] buf = new byte[4096];
            socket.setSoTimeout(socketTimeoutMs);
            boolean secondQuerySent = false;
            int lastProgress = -1;

            while (System.currentTimeMillis() - startTime < serviceTypeTimeoutMs
                    && (token == null || !token.isCancelled())) {
                // Actualizar progreso de fase 1 (0 a PHASE1_MAX_PROGRESS)
                int elapsedPercent = (int) ((System.currentTimeMillis() - startTime) * 100 / serviceTypeTimeoutMs);
                int currentProgress = Math.min(PHASE1_MAX_PROGRESS, Math.max(0, elapsedPercent * PHASE1_MAX_PROGRESS / 100));
                if (currentProgress != lastProgress && callback != null && (token == null || !token.isCancelled())) {
                    callback.onProgress(currentProgress, "Discovering service types...");
                    lastProgress = currentProgress;
                }

                // Capturar el valor actual de lastProgress para usar en la lambda
                final int progressForLambda = lastProgress;

                if (sendSecondQuery && !secondQuerySent
                        && System.currentTimeMillis() - startTime > serviceTypeTimeoutMs / 2L) {
                    MDNSUtils.sendQuery(socket, query);
                    secondQuerySent = true;
                    Log.d(TAG, "Sent second service type query");
                }

                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    socket.receive(packet);
                    if (token != null && token.isCancelled()) break;
                    MDNSUtils.parseServiceTypeResponse(packet.getData(), packet.getLength(), seen, type -> {
                        if (!types.contains(type)) {
                            types.add(type);
                            Log.d(TAG, "Found service type: " + type);
                            if (callback != null && (token == null || !token.isCancelled())) {
                                // Usar la variable final capturada
                                callback.onProgress(progressForLambda, "Found: " + type);
                            }
                        }
                    });
                } catch (java.net.SocketTimeoutException e) {
                    // esperado
                } catch (Exception e) {
                    if (token == null || !token.isCancelled()) {
                        Log.e(TAG, "Error receiving MDNS response", e);
                    }
                }
            }
        } catch (Exception e) {
            if (token == null || !token.isCancelled()) {
                Log.e(TAG, "Error in service type discovery", e);
            }
        } finally {
            if (token != null) {
                token.unregisterListener(closeSocketListener);
            }
            socket.close();
        }

        return types;
    }

    private void stopDiscovery(NsdManager.DiscoveryListener listener) {
        try {
            // Solo intentamos detener si el listener aún está en el conjunto activo
            if (activeListeners.contains(listener)) {
                nsdManager.stopServiceDiscovery(listener);
                // No lo removemos aquí porque onDiscoveryStopped o onStopDiscoveryFailed lo harán
            }
        } catch (Exception e) {
            Log.e(TAG, "Error stopping discovery", e);
        }
    }

    private void stopAllDiscoveries() {
        // Copia para evitar ConcurrentModificationException
        List<NsdManager.DiscoveryListener> listenersCopy;
        synchronized (activeListeners) {
            listenersCopy = new ArrayList<>(activeListeners);
        }
        for (NsdManager.DiscoveryListener listener : listenersCopy) {
            try {
                nsdManager.stopServiceDiscovery(listener);
            } catch (IllegalArgumentException e) {
                // El listener ya no estaba registrado, ignoramos
                Log.d(TAG, "Listener already unregistered");
            } catch (Exception e) {
                Log.e(TAG, "Error stopping discovery", e);
            }
        }
        activeListeners.clear();
    }

    private void performReverseMdnsLookup(
            NetworkInfo network,
            CancellationToken token,
            ProgressCallback callback,
            int socketTimeoutMs,
            boolean sendSecondQuery
    ) {
        Set<String> targetIps = new LinkedHashSet<>(foundDevices.keySet());
        if (network != null && network.getNetworkAddress() != null
                && network.getPrefix() >= 24 && network.getPrefix() <= 30) {
            try {
                int netInt = NetUtils.ipToInt(network.getNetworkAddress());
                int hostCount = (1 << (32 - network.getPrefix())) - 2;
                int limit = Math.min(hostCount, 254);
                for (int i = 1; i <= limit; i++) {
                    targetIps.add(NetUtils.intToIp(netInt + i));
                }
            } catch (IllegalArgumentException e) {
                Log.w(TAG, "Invalid network address for reverse mDNS: " + network.getNetworkAddress());
            }
        }

        if (targetIps.isEmpty()) {
            return;
        }

        MulticastSocket socket = MDNSUtils.openMulticastSocket();
        if (socket == null) {
            Log.w(TAG, "Failed to open multicast socket for reverse mDNS lookup");
            return;
        }

        final MulticastSocket activeSocket = socket;
        Runnable closeSocketListener = activeSocket::close;
        if (token != null) {
            token.registerListener(closeSocketListener);
        }

        try {
            socket.setSoTimeout(socketTimeoutMs);
            Set<String> resolvedReverseIps = new HashSet<>();

            sendReversePtrBatches(socket, targetIps, token);

            long listenMs = Math.min(Math.max(socketTimeoutMs * 4L, 2500L), 3000L);
            long startTime = System.currentTimeMillis();
            boolean retrySent = false;
            byte[] buf = new byte[4096];

            while (System.currentTimeMillis() - startTime < listenMs
                    && (token == null || !token.isCancelled())) {
                if (sendSecondQuery && !retrySent
                        && (System.currentTimeMillis() - startTime) >= listenMs / 2L) {
                    Set<String> unresolvedIps = new LinkedHashSet<>();
                    for (String ip : targetIps) {
                        if (!resolvedReverseIps.contains(ip)) {
                            unresolvedIps.add(ip);
                        }
                    }
                    if (!unresolvedIps.isEmpty()) {
                        sendReversePtrBatches(socket, unresolvedIps, token);
                        Log.d(TAG, "Sent retry reverse mDNS PTR queries for " + unresolvedIps.size() + " IP(s)");
                    }
                    retrySent = true;
                }

                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    socket.receive(packet);
                    if (token != null && token.isCancelled()) break;
                    Map<String, String> resolved = MDNSUtils.parseReversePtrResponse(packet.getData(), packet.getLength());
                    for (Map.Entry<String, String> entry : resolved.entrySet()) {
                        String ip = entry.getKey();
                        String targetHost = entry.getValue();
                        resolvedReverseIps.add(ip);
                        MDNSParser.ParsedMdnsInfo info = MDNSParser.parseReversePtrHostname(targetHost);
                        if (info.hostname == null) continue;

                        DeviceInfo device = foundDevices.computeIfAbsent(
                                ip, k -> new DeviceInfo(k, null, null, new ArrayList<>()));
                        MDNSParser.applyParsedInfo(device, info, hostnameQualityByIp);
                        Log.d(TAG, "Reverse mDNS resolved " + ip + " -> " + info.hostname);
                        if (callback != null) {
                            callback.onDeviceFound(snapshotDevice(device));
                        }
                    }
                } catch (java.net.SocketTimeoutException e) {
                    // timeout esperado
                } catch (Exception e) {
                    if (token == null || !token.isCancelled()) {
                        Log.w(TAG, "Error receiving reverse mDNS response", e);
                    }
                }
            }
        } catch (Exception e) {
            if (token == null || !token.isCancelled()) {
                Log.w(TAG, "Reverse mDNS lookup failed", e);
            }
        } finally {
            if (token != null) {
                token.unregisterListener(closeSocketListener);
            }
            socket.close();
        }
    }

    private void sendReversePtrBatches(MulticastSocket socket, Set<String> ips, CancellationToken token) {
        List<String> reverseNames = new ArrayList<>();
        for (String ip : ips) {
            String arpa = MDNSParser.buildReverseIpv4Name(ip);
            if (arpa != null) {
                reverseNames.add(arpa);
            }
        }
        for (int i = 0; i < reverseNames.size(); i += REVERSE_BATCH_SIZE) {
            if (token != null && token.isCancelled()) break;
            int end = Math.min(i + REVERSE_BATCH_SIZE, reverseNames.size());
            List<String> batch = reverseNames.subList(i, end);
            byte[] query = MDNSUtils.buildMultiQuery(batch, MDNSUtils.TYPE_PTR);
            MDNSUtils.sendQuery(socket, query);
            if (end < reverseNames.size()) {
                try {
                    Thread.sleep(REVERSE_BATCH_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private void processResolvedService(NsdServiceInfo info, ProgressCallback callback) {
        if (info == null || info.getHost() == null) return;
        String ip = info.getHost().getHostAddress();
        if (ip == null) return;

        String rawHostName = info.getHost().getHostName();
        String srvHostName = (rawHostName != null && !rawHostName.equals(ip)) ? rawHostName : null;

        Log.d(TAG, "Found device: " + info.getServiceName() + " (" + info.getServiceType() + ") @ " + ip);

        DeviceInfo device = foundDevices.computeIfAbsent(
                ip, k -> new DeviceInfo(k, null, null, new ArrayList<>()));

        MDNSParser.ResolvedServiceData resolvedData = new MDNSParser.ResolvedServiceData(
                ip,
                info.getServiceType(),
                info.getServiceName(),
                srvHostName,
                info.getPort(),
                info.getAttributes()
        );
        MDNSParser.ParsedMdnsInfo parsed = MDNSParser.parseService(resolvedData);
        MDNSParser.applyParsedInfo(device, parsed, hostnameQualityByIp);

        if (callback != null) {
            callback.onDeviceFound(snapshotDevice(device));
        }
    }

    private WifiManager.MulticastLock acquireMulticastLock() {
        if (context == null) return null;
        try {
            WifiManager wifiManager = (WifiManager) context.getSystemService(Context.WIFI_SERVICE);
            if (wifiManager == null) return null;
            WifiManager.MulticastLock lock = wifiManager.createMulticastLock("NetAnalyzer:MDNS");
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

    // ======================== CLASE INTERNA MDNSUtils ========================
    static class MDNSUtils {
        public static final int TYPE_PTR = 12;
        public static final int CLASS_IN = 1;
        private static final String MDNS_IPV4_ADDRESS = "224.0.0.251";
        private static final int MDNS_PORT = 5353;

        public static MulticastSocket openMulticastSocket() {
            NetworkInterface ni = findMulticastInterface();
            if (ni == null) {
                Log.e(TAG, "No suitable multicast interface found");
                return null;
            }
            MulticastSocket socket = null;
            try {
                socket = new MulticastSocket(null);
                socket.setReuseAddress(true);
                socket.bind(new InetSocketAddress(MDNS_PORT));
                socket.setNetworkInterface(ni);
                socket.setTimeToLive(255);

                InetAddress ipv4Group = InetAddress.getByName(MDNS_IPV4_ADDRESS);
                socket.joinGroup(new InetSocketAddress(ipv4Group, MDNS_PORT), ni);

                if (hasIPv6(ni)) {
                    InetAddress ipv6Group = InetAddress.getByName("ff02::fb");
                    try {
                        socket.joinGroup(new InetSocketAddress(ipv6Group, MDNS_PORT), ni);
                    } catch (IOException e) {
                        Log.w(TAG, "Failed to join IPv6 multicast: " + e.getMessage());
                    }
                }
                return socket;
            } catch (Exception e) {
                if (socket != null) socket.close();
                Log.e(TAG, "Failed to open multicast socket", e);
                return null;
            }
        }

        private static NetworkInterface findMulticastInterface() {
            try {
                java.util.Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
                while (interfaces.hasMoreElements()) {
                    NetworkInterface ni = interfaces.nextElement();
                    if (ni.isLoopback() || !ni.isUp() || !ni.supportsMulticast()) continue;
                    return ni;
                }
            } catch (IOException e) {
                Log.e(TAG, "Failed to enumerate interfaces", e);
            }
            return null;
        }

        private static boolean hasIPv6(NetworkInterface ni) {
            java.util.Enumeration<InetAddress> addrs = ni.getInetAddresses();
            while (addrs.hasMoreElements()) {
                if (addrs.nextElement() instanceof Inet6Address) return true;
            }
            return false;
        }

        public static byte[] buildQuery(String name, int type) {
            return buildMultiQuery(Collections.singletonList(name), type);
        }

        public static byte[] buildMultiQuery(List<String> names, int type) {
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                DataOutputStream dos = new DataOutputStream(baos);
                dos.writeShort(0);            // ID
                dos.writeShort(0);            // Flags
                dos.writeShort(names.size()); // QDCOUNT
                dos.writeShort(0);            // ANCOUNT
                dos.writeShort(0);            // NSCOUNT
                dos.writeShort(0);            // ARCOUNT
                for (String name : names) {
                    writeDnsName(dos, name);
                    dos.writeShort(type);
                    dos.writeShort(CLASS_IN);
                }
                dos.flush();
                return baos.toByteArray();
            } catch (IOException e) {
                throw new RuntimeException("Failed to build DNS query", e);
            }
        }

        public static void sendQuery(MulticastSocket socket, byte[] query) {
            try {
                InetAddress ipv4Group = InetAddress.getByName(MDNS_IPV4_ADDRESS);
                socket.send(new DatagramPacket(query, query.length, ipv4Group, MDNS_PORT));
            } catch (IOException e) {
                Log.w(TAG, "Failed to send IPv4 query: " + e.getMessage());
            }
            try {
                InetAddress ipv6Group = InetAddress.getByName("ff02::fb");
                socket.send(new DatagramPacket(query, query.length, ipv6Group, MDNS_PORT));
            } catch (IOException e) {
            }
        }

        private static void writeDnsName(DataOutputStream dos, String name) throws IOException {
            String n = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
            for (String label : n.split("\\.")) {
                byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
                dos.writeByte(bytes.length);
                dos.write(bytes);
            }
            dos.writeByte(0);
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

        private static void skipDnsName(ByteBuffer buf) {
            while (buf.remaining() > 0) {
                int len = buf.get() & 0xFF;
                if (len == 0) break;
                if ((len & 0xC0) == 0xC0) {
                    buf.get();
                    break;
                }
                if (buf.remaining() < len) break;
                buf.position(buf.position() + len);
            }
        }

        private static String extractServiceType(String target) {
            if (target == null) return null;
            String t = target.endsWith(".") ? target.substring(0, target.length() - 1) : target;
            String[] parts = t.split("\\.");
            if (parts.length < 2) return null;
            String name = parts[0];
            String proto = parts[1];
            if (!name.startsWith("_")) return null;
            if (!proto.equals("_tcp") && !proto.equals("_udp")) return null;
            return name + "." + proto;
        }

        public static void parseServiceTypeResponse(byte[] data, int length,
                                                    Set<String> seen,
                                                    java.util.function.Consumer<String> callback) {
            if (length < 12) return;
            ByteBuffer buf = ByteBuffer.wrap(data, 0, length);
            buf.getShort(); // ID
            buf.getShort(); // Flags
            int qdCount = buf.getShort() & 0xFFFF;
            int anCount = buf.getShort() & 0xFFFF;
            int nsCount = buf.getShort() & 0xFFFF;
            int arCount = buf.getShort() & 0xFFFF;
            for (int i = 0; i < qdCount; i++) {
                skipDnsName(buf);
                if (buf.remaining() < 4) return;
                buf.getShort(); // type
                buf.getShort(); // class
            }
            int totalRecords = anCount + nsCount + arCount;
            for (int i = 0; i < totalRecords; i++) {
                if (buf.remaining() < 1) return;
                String name = readDnsName(buf);
                if (buf.remaining() < 10) return;
                int type = buf.getShort() & 0xFFFF;
                buf.getShort(); // class
                buf.getInt();   // TTL
                int rdLength = buf.getShort() & 0xFFFF;
                if (buf.remaining() < rdLength) return;
                if (type == TYPE_PTR) {
                    int rdStart = buf.position();
                    String target = readDnsName(buf);
                    buf.position(rdStart + rdLength);
                    String serviceType = extractServiceType(target);
                    if (serviceType != null && !seen.contains(serviceType)) {
                        seen.add(serviceType);
                        callback.accept(serviceType);
                    }
                } else {
                    buf.position(buf.position() + rdLength);
                }
            }
        }

        public static Map<String, String> parseReversePtrResponse(byte[] data, int length) {
            Map<String, String> results = new LinkedHashMap<>();
            if (data == null || length < 12) return results;
            ByteBuffer buf = ByteBuffer.wrap(data, 0, Math.min(length, data.length));
            buf.getShort(); // ID
            buf.getShort(); // Flags
            int qdCount = buf.getShort() & 0xFFFF;
            int anCount = buf.getShort() & 0xFFFF;
            int nsCount = buf.getShort() & 0xFFFF;
            int arCount = buf.getShort() & 0xFFFF;

            for (int i = 0; i < qdCount; i++) {
                skipDnsName(buf);
                if (buf.remaining() < 4) return results;
                buf.getShort(); // type
                buf.getShort(); // class
            }

            int totalRecords = anCount + nsCount + arCount;
            for (int i = 0; i < totalRecords; i++) {
                if (buf.remaining() < 1) return results;
                String ownerName = readDnsName(buf);
                if (buf.remaining() < 10) return results;
                int type = buf.getShort() & 0xFFFF;
                buf.getShort(); // class
                buf.getInt();   // TTL
                int rdLength = buf.getShort() & 0xFFFF;
                if (buf.remaining() < rdLength) return results;

                int rdStart = buf.position();
                if (type == TYPE_PTR) {
                    String ip = MDNSParser.extractIpv4FromReverseName(ownerName);
                    String target = readDnsName(buf);
                    if (ip != null && target != null && !target.trim().isEmpty()) {
                        results.putIfAbsent(ip, target);
                    }
                }
                buf.position(rdStart + rdLength);
            }
            return results;
        }
    }
}