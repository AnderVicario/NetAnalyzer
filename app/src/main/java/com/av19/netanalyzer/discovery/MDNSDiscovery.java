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
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import android.os.Build;
import java.nio.ByteBuffer;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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
    private static final int APF_SETTLE_DELAY_MS = 50;
    private static final int UNICAST_SERVICE_QUERY_DELAY_MS = 10;
    private static final int PHASE2_RESOLVE_DRAIN_TIMEOUT_MS = 1500;
    private static final int LEGACY_RESOLVE_TIMEOUT_MS = 2000;
    private static final int LEGACY_RESOLVE_RETRY_DELAY_MS = 100;
    private static final int RESOLVE_EXECUTOR_THREADS = 4;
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
            if (multicastLock != null && (token == null || !token.isCancelled())) {
                try {
                    Thread.sleep(APF_SETTLE_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return new ArrayList<>(foundDevices.values());
                }
            }
            if (token != null && token.isCancelled()) {
                return new ArrayList<>(foundDevices.values());
            }

            // ==================== FASE 1: DESCUBRIR TIPOS DE SERVICIO ====================
            String preferredIp = network != null ? network.getIp() : null;
            List<String> serviceTypes = discoverServiceTypes(
                    preferredIp, token, callback, effectiveServiceTypeTimeout, effectiveSocketTimeout, effectiveSendSecondQuery);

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
                AtomicInteger pendingResolves = new AtomicInteger(0);
                Object resolveMonitor = new Object();
                ExecutorService resolveExecutor = Executors.newFixedThreadPool(RESOLVE_EXECUTOR_THREADS);
                ExecutorService legacyResolveExecutor =
                        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
                                ? Executors.newSingleThreadExecutor()
                                : null;

                int totalTypes = serviceTypes.size();
                int phase2Range = phase2EndProgress - PHASE1_MAX_PROGRESS;
                final AtomicBoolean phase2Done = new AtomicBoolean(false);
                final MulticastSocket[] unicastBrowseSocketRef = new MulticastSocket[1];

                Runnable stopAllListener = () -> {
                    phase2Done.set(true);
                    stopAllDiscoveries();
                    MulticastSocket s = unicastBrowseSocketRef[0];
                    if (s != null) s.close();
                };
                if (token != null) {
                    token.registerListener(stopAllListener);
                }

                final int phase2InstanceTimeout = effectiveInstanceTimeout;
                final int phase2SocketTimeout = effectiveSocketTimeout;
                final boolean phase2SendSecondQuery = effectiveSendSecondQuery;
                Thread unicastBrowseThread = new Thread(() -> browseServicesUnicast(
                        preferredIp,
                        serviceTypes,
                        token,
                        callback,
                        phase2InstanceTimeout,
                        phase2SocketTimeout,
                        phase2SendSecondQuery,
                        phase2Done,
                        unicastBrowseSocketRef
                ), "mdns-phase2-unicast");
                unicastBrowseThread.setDaemon(true);
                unicastBrowseThread.start();

                try {
                    for (String serviceType : serviceTypes) {
                        if (token != null && token.isCancelled()) break;
                        startSubDiscovery(serviceType, token, latch, completedTypes, totalTypes,
                                phase2Range, effectiveInstanceTimeout, callback,
                                resolveExecutor, legacyResolveExecutor, pendingResolves, resolveMonitor);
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

                    // Permitir que las resoluciones ya en vuelo terminen antes de pasar a Fase 3
                    if (token == null || !token.isCancelled()) {
                        long drainDeadline = System.currentTimeMillis() + PHASE2_RESOLVE_DRAIN_TIMEOUT_MS;
                        synchronized (resolveMonitor) {
                            while (pendingResolves.get() > 0 && (token == null || !token.isCancelled())) {
                                long remaining = drainDeadline - System.currentTimeMillis();
                                if (remaining <= 0) break;
                                resolveMonitor.wait(Math.min(50L, remaining));
                            }
                        }
                        if (pendingResolves.get() > 0) {
                            Log.d(TAG, "Proceeding with " + pendingResolves.get() + " pending NSD resolve(s)");
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    Log.w(TAG, "Discovery interrupted");
                    stopAllDiscoveries();
                } finally {
                    phase2Done.set(true);
                    MulticastSocket s = unicastBrowseSocketRef[0];
                    if (s != null) s.close();
                    try {
                        unicastBrowseThread.join(1000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    if (token != null) {
                        token.unregisterListener(stopAllListener);
                    }
                    resolveExecutor.shutdownNow();
                    if (legacyResolveExecutor != null) {
                        legacyResolveExecutor.shutdownNow();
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
                                   ProgressCallback callback,
                                   ExecutorService resolveExecutor,
                                   ExecutorService legacyResolveExecutor,
                                   AtomicInteger pendingResolves,
                                   Object resolveMonitor) {
        AtomicBoolean stopped = new AtomicBoolean(false);
        AtomicInteger instancesFound = new AtomicInteger(0);

        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if ((token != null && token.isCancelled()) || stopped.get()) return;
                instancesFound.incrementAndGet();
                resolveServiceAsync(serviceInfo, token, callback, resolveExecutor, legacyResolveExecutor, pendingResolves, resolveMonitor);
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

    private void resolveServiceAsync(
            NsdServiceInfo serviceInfo,
            CancellationToken token,
            ProgressCallback callback,
            ExecutorService resolveExecutor,
            ExecutorService legacyResolveExecutor,
            AtomicInteger pendingResolves,
            Object resolveMonitor
    ) {
        if (token != null && token.isCancelled()) return;

        pendingResolves.incrementAndGet();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            AtomicBoolean completed = new AtomicBoolean(false);
            try {
                nsdManager.resolveService(serviceInfo, resolveExecutor, new NsdManager.ResolveListener() {
                    @Override
                    public void onServiceResolved(NsdServiceInfo resolvedInfo) {
                        try {
                            if (token != null && token.isCancelled()) return;
                            processResolvedService(resolvedInfo, callback);
                        } finally {
                            if (completed.compareAndSet(false, true)) {
                                decrementPendingResolves(pendingResolves, resolveMonitor);
                            }
                        }
                    }

                    @Override
                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                        Log.d(TAG, "Resolve failed for " + (info != null ? info.getServiceName() : "unknown") + ": " + errorCode);
                        if (completed.compareAndSet(false, true)) {
                            decrementPendingResolves(pendingResolves, resolveMonitor);
                        }
                    }
                });
            } catch (Exception e) {
                Log.d(TAG, "Resolve invocation failed for " + serviceInfo.getServiceName() + ": " + e.getMessage());
                if (completed.compareAndSet(false, true)) {
                    decrementPendingResolves(pendingResolves, resolveMonitor);
                }
            }
        } else {
            try {
                legacyResolveExecutor.execute(() -> {
                    try {
                        for (int attempt = 0; attempt < 2; attempt++) {
                            if (token != null && token.isCancelled()) break;
                            CountDownLatch attemptLatch = new CountDownLatch(1);
                            AtomicBoolean retryAlreadyActive = new AtomicBoolean(false);
                            try {
                                nsdManager.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                                    @Override
                                    public void onServiceResolved(NsdServiceInfo resolvedInfo) {
                                        try {
                                            if (token != null && token.isCancelled()) return;
                                            processResolvedService(resolvedInfo, callback);
                                        } finally {
                                            attemptLatch.countDown();
                                        }
                                    }

                                    @Override
                                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                                        Log.d(TAG, "Resolve failed for " + (info != null ? info.getServiceName() : "unknown") + ": " + errorCode);
                                        if (errorCode == NsdManager.FAILURE_ALREADY_ACTIVE) {
                                            retryAlreadyActive.set(true);
                                        }
                                        attemptLatch.countDown();
                                    }
                                });
                                attemptLatch.await(LEGACY_RESOLVE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                break;
                            } catch (Exception e) {
                                Log.d(TAG, "Legacy resolve failed for " + serviceInfo.getServiceName() + ": " + e.getMessage());
                                break;
                            }
                            if (retryAlreadyActive.get() && attempt == 0 && (token == null || !token.isCancelled())) {
                                try {
                                    Thread.sleep(LEGACY_RESOLVE_RETRY_DELAY_MS);
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                    break;
                                }
                                continue;
                            }
                            break;
                        }
                    } finally {
                        decrementPendingResolves(pendingResolves, resolveMonitor);
                    }
                });
            } catch (Exception e) {
                decrementPendingResolves(pendingResolves, resolveMonitor);
            }
        }
    }

    private static void decrementPendingResolves(AtomicInteger pendingResolves, Object resolveMonitor) {
        synchronized (resolveMonitor) {
            if (pendingResolves.decrementAndGet() <= 0) {
                resolveMonitor.notifyAll();
            }
        }
    }

    /**
     * Descubre tipos de servicio (0% -> PHASE1_MAX_PROGRESS% basado en tiempo)
     * usando consulta Legacy Unicast (RFC 6762 §6.7) en paralelo con multicast.
     */
    private List<String> discoverServiceTypes(
            String preferredLocalIp,
            CancellationToken token,
            ProgressCallback callback,
            int serviceTypeTimeoutMs,
            int socketTimeoutMs,
            boolean sendSecondQuery
    ) {
        List<String> types = Collections.synchronizedList(new ArrayList<>());
        Set<String> seen = Collections.synchronizedSet(new HashSet<>());

        MulticastSocket unicastSocket = MDNSUtils.openUnicastQuerySocket(preferredLocalIp);
        MulticastSocket multicastSocket = MDNSUtils.openMulticastSocket(preferredLocalIp);
        if (unicastSocket == null && multicastSocket == null) {
            Log.e(TAG, "Failed to open any socket for service type discovery");
            return new ArrayList<>();
        }

        final MulticastSocket primarySocket = unicastSocket != null ? unicastSocket : multicastSocket;
        final MulticastSocket secondarySocket = (unicastSocket != null && multicastSocket != null) ? multicastSocket : null;
        final AtomicBoolean done = new AtomicBoolean(false);

        Runnable closeSocketsListener = () -> {
            done.set(true);
            if (unicastSocket != null) unicastSocket.close();
            if (multicastSocket != null) multicastSocket.close();
        };
        if (token != null) {
            token.registerListener(closeSocketsListener);
        }

        Thread secondaryThread = null;
        try {
            byte[] query = MDNSUtils.buildQuery("_services._dns-sd._udp.local", MDNSUtils.TYPE_PTR);
            if (unicastSocket != null) MDNSUtils.sendQuery(unicastSocket, query);
            if (multicastSocket != null) MDNSUtils.sendQuery(multicastSocket, query);

            long startTime = System.currentTimeMillis();
            final int[] progressHolder = new int[]{-1};

            if (secondarySocket != null) {
                secondarySocket.setSoTimeout(socketTimeoutMs);
                secondaryThread = new Thread(() -> {
                    byte[] mcastBuf = new byte[4096];
                    while (!done.get()
                            && System.currentTimeMillis() - startTime < serviceTypeTimeoutMs
                            && (token == null || !token.isCancelled())) {
                        try {
                            DatagramPacket packet = new DatagramPacket(mcastBuf, mcastBuf.length);
                            secondarySocket.receive(packet);
                            if (done.get() || (token != null && token.isCancelled())) break;
                            handleServiceTypePacket(packet.getData(), packet.getLength(), seen, types,
                                    progressHolder[0], token, callback);
                        } catch (java.net.SocketTimeoutException e) {
                            // esperado
                        } catch (Exception e) {
                            if (!done.get() && (token == null || !token.isCancelled())) {
                                Log.d(TAG, "Multicast service type reader stopped: " + e.getMessage());
                            }
                            break;
                        }
                    }
                }, "mdns-phase1-mcast");
                secondaryThread.setDaemon(true);
                secondaryThread.start();
            }

            byte[] buf = new byte[4096];
            primarySocket.setSoTimeout(socketTimeoutMs);
            boolean secondQuerySent = false;

            while (System.currentTimeMillis() - startTime < serviceTypeTimeoutMs
                    && (token == null || !token.isCancelled())) {
                int elapsedPercent = (int) ((System.currentTimeMillis() - startTime) * 100 / serviceTypeTimeoutMs);
                int currentProgress = Math.min(PHASE1_MAX_PROGRESS, Math.max(0, elapsedPercent * PHASE1_MAX_PROGRESS / 100));
                if (currentProgress != progressHolder[0] && callback != null && (token == null || !token.isCancelled())) {
                    callback.onProgress(currentProgress, "Discovering service types...");
                    progressHolder[0] = currentProgress;
                }

                if (sendSecondQuery && !secondQuerySent
                        && System.currentTimeMillis() - startTime > serviceTypeTimeoutMs / 2L) {
                    if (unicastSocket != null) MDNSUtils.sendQuery(unicastSocket, query);
                    if (multicastSocket != null) MDNSUtils.sendQuery(multicastSocket, query);
                    secondQuerySent = true;
                    Log.d(TAG, "Sent second service type query");
                }

                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    primarySocket.receive(packet);
                    if (token != null && token.isCancelled()) break;
                    handleServiceTypePacket(packet.getData(), packet.getLength(), seen, types,
                            progressHolder[0], token, callback);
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
            done.set(true);
            if (token != null) {
                token.unregisterListener(closeSocketsListener);
            }
            if (unicastSocket != null) unicastSocket.close();
            if (multicastSocket != null) multicastSocket.close();
            if (secondaryThread != null) {
                try {
                    secondaryThread.join(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        synchronized (types) {
            return new ArrayList<>(types);
        }
    }

    private void handleServiceTypePacket(
            byte[] data,
            int length,
            Set<String> seen,
            List<String> types,
            int progress,
            CancellationToken token,
            ProgressCallback callback
    ) {
        MDNSUtils.parseServiceTypeResponse(data, length, seen, type -> {
            boolean added;
            synchronized (types) {
                if (!types.contains(type)) {
                    types.add(type);
                    added = true;
                } else {
                    added = false;
                }
            }
            if (added) {
                Log.d(TAG, "Found service type: " + type);
                if (callback != null && (token == null || !token.isCancelled())) {
                    callback.onProgress(progress, "Found: " + type);
                }
            }
        });
    }

    private void browseServicesUnicast(
            String preferredLocalIp,
            List<String> serviceTypes,
            CancellationToken token,
            ProgressCallback callback,
            int instanceTimeoutMs,
            int socketTimeoutMs,
            boolean sendSecondQuery,
            AtomicBoolean phase2Done,
            MulticastSocket[] socketRef
    ) {
        MulticastSocket socket = MDNSUtils.openUnicastQuerySocket(preferredLocalIp);
        if (socket == null) {
            Log.w(TAG, "Failed to open unicast socket for Phase 2 DNS-SD browse");
            return;
        }
        socketRef[0] = socket;

        Set<String> allowedNormalizedTypes = new HashSet<>();
        List<String> queryNames = new ArrayList<>();
        for (String st : serviceTypes) {
            String norm = MDNSParser.normalizeServiceType(st);
            if (norm != null && allowedNormalizedTypes.add(norm)) {
                queryNames.add(norm + ".local");
            }
        }
        if (queryNames.isEmpty()) {
            socket.close();
            return;
        }

        MDNSUtils.UnicastDnsSdState state = new MDNSUtils.UnicastDnsSdState();
        Set<String> followUpQueried = new HashSet<>();
        Set<String> emittedKeys = new HashSet<>();

        try {
            socket.setSoTimeout(Math.min(socketTimeoutMs, 400));
            sendServicePtrQueries(socket, queryNames, token, phase2Done);

            long startTime = System.currentTimeMillis();
            boolean secondQuerySent = false;
            byte[] buf = new byte[4096];

            while (!phase2Done.get()
                    && (System.currentTimeMillis() - startTime < instanceTimeoutMs)
                    && (token == null || !token.isCancelled())) {
                if (sendSecondQuery && !secondQuerySent
                        && (System.currentTimeMillis() - startTime >= instanceTimeoutMs / 2L)) {
                    sendServicePtrQueries(socket, queryNames, token, phase2Done);
                    secondQuerySent = true;
                    Log.d(TAG, "Sent second unicast service PTR queries for " + queryNames.size() + " type(s)");
                }

                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    socket.receive(packet);
                    if (phase2Done.get() || (token != null && token.isCancelled())) break;

                    String srcIp = packet.getAddress() != null ? packet.getAddress().getHostAddress() : null;
                    Set<String> incompleteInstances = new LinkedHashSet<>();
                    List<MDNSParser.ResolvedServiceData> resolved = MDNSUtils.parseServiceResponse(
                            packet.getData(),
                            packet.getLength(),
                            srcIp,
                            allowedNormalizedTypes,
                            state,
                            incompleteInstances
                    );

                    for (String instanceFqdn : incompleteInstances) {
                        String key = instanceFqdn.toLowerCase(Locale.ROOT);
                        if (followUpQueried.add(key) && !phase2Done.get() && (token == null || !token.isCancelled())) {
                            byte[] followUp = MDNSUtils.buildQuestionsQuery(
                                    Collections.singletonList(instanceFqdn),
                                    new int[]{MDNSUtils.TYPE_SRV, MDNSUtils.TYPE_TXT}
                            );
                            MDNSUtils.sendQuery(socket, followUp);
                        }
                    }

                    for (MDNSParser.ResolvedServiceData item : resolved) {
                        if (token != null && token.isCancelled()) break;
                        String emitKey = item.ip + "|" + item.serviceType + "|" + item.serviceName
                                + "|" + item.port + "|" + item.txtAttributes.size();
                        if (emittedKeys.add(emitKey)) {
                            Log.d(TAG, "Unicast DNS-SD found: " + item.serviceName
                                    + " (" + item.serviceType + ") @ " + item.ip);
                            applyResolvedServiceData(item, callback);
                        }
                    }
                } catch (java.net.SocketTimeoutException e) {
                    // timeout esperado
                } catch (Exception e) {
                    if (!phase2Done.get() && (token == null || !token.isCancelled())) {
                        Log.w(TAG, "Error receiving unicast DNS-SD response", e);
                    }
                }
            }
        } catch (Exception e) {
            if (!phase2Done.get() && (token == null || !token.isCancelled())) {
                Log.w(TAG, "Unicast DNS-SD browse failed", e);
            }
        } finally {
            socket.close();
        }
    }

    private void sendServicePtrQueries(
            MulticastSocket socket,
            List<String> queryNames,
            CancellationToken token,
            AtomicBoolean phase2Done
    ) {
        for (int i = 0; i < queryNames.size(); i++) {
            if (phase2Done.get() || (token != null && token.isCancelled())) break;
            byte[] query = MDNSUtils.buildQuery(queryNames.get(i), MDNSUtils.TYPE_PTR);
            MDNSUtils.sendQuery(socket, query);
            if (i + 1 < queryNames.size()) {
                try {
                    Thread.sleep(UNICAST_SERVICE_QUERY_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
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

        String preferredIp = network != null ? network.getIp() : null;
        MulticastSocket unicastSocket = MDNSUtils.openUnicastQuerySocket(preferredIp);
        MulticastSocket multicastSocket = MDNSUtils.openMulticastSocket(preferredIp);
        if (unicastSocket == null && multicastSocket == null) {
            Log.w(TAG, "Failed to open sockets for reverse mDNS lookup");
            return;
        }

        final MulticastSocket primarySocket = unicastSocket != null ? unicastSocket : multicastSocket;
        final MulticastSocket secondarySocket = (unicastSocket != null && multicastSocket != null) ? multicastSocket : null;
        final AtomicBoolean done = new AtomicBoolean(false);

        Runnable closeSocketsListener = () -> {
            done.set(true);
            if (unicastSocket != null) unicastSocket.close();
            if (multicastSocket != null) multicastSocket.close();
        };
        if (token != null) {
            token.registerListener(closeSocketsListener);
        }

        Thread secondaryThread = null;
        try {
            primarySocket.setSoTimeout(socketTimeoutMs);
            Set<String> resolvedReverseIps = Collections.synchronizedSet(new HashSet<>());

            sendReversePtrBatches(primarySocket, targetIps, token);

            long listenMs = Math.min(Math.max(socketTimeoutMs * 4L, 2500L), 3000L);
            long startTime = System.currentTimeMillis();
            boolean retrySent = false;

            if (secondarySocket != null) {
                secondarySocket.setSoTimeout(socketTimeoutMs);
                secondaryThread = new Thread(() -> {
                    byte[] mcastBuf = new byte[4096];
                    while (!done.get()
                            && System.currentTimeMillis() - startTime < listenMs
                            && (token == null || !token.isCancelled())) {
                        try {
                            DatagramPacket packet = new DatagramPacket(mcastBuf, mcastBuf.length);
                            secondarySocket.receive(packet);
                            if (done.get() || (token != null && token.isCancelled())) break;
                            handleReversePtrPacket(packet.getData(), packet.getLength(), resolvedReverseIps, callback);
                        } catch (java.net.SocketTimeoutException e) {
                            // timeout esperado
                        } catch (Exception e) {
                            if (!done.get() && (token == null || !token.isCancelled())) {
                                Log.d(TAG, "Multicast reverse mDNS reader stopped: " + e.getMessage());
                            }
                            break;
                        }
                    }
                }, "mdns-phase3-mcast");
                secondaryThread.setDaemon(true);
                secondaryThread.start();
            }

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
                        if (unicastSocket != null) sendReversePtrBatches(unicastSocket, unresolvedIps, token);
                        if (multicastSocket != null) sendReversePtrBatches(multicastSocket, unresolvedIps, token);
                        Log.d(TAG, "Sent retry reverse mDNS PTR queries for " + unresolvedIps.size() + " IP(s)");
                    }
                    retrySent = true;
                }

                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    primarySocket.receive(packet);
                    if (token != null && token.isCancelled()) break;
                    handleReversePtrPacket(packet.getData(), packet.getLength(), resolvedReverseIps, callback);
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
            done.set(true);
            if (token != null) {
                token.unregisterListener(closeSocketsListener);
            }
            if (unicastSocket != null) unicastSocket.close();
            if (multicastSocket != null) multicastSocket.close();
            if (secondaryThread != null) {
                try {
                    secondaryThread.join(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private void handleReversePtrPacket(
            byte[] data,
            int length,
            Set<String> resolvedReverseIps,
            ProgressCallback callback
    ) {
        Map<String, String> resolved = MDNSUtils.parseReversePtrResponse(data, length);
        for (Map.Entry<String, String> entry : resolved.entrySet()) {
            String ip = entry.getKey();
            String targetHost = entry.getValue();
            resolvedReverseIps.add(ip);
            MDNSParser.ParsedMdnsInfo info = MDNSParser.parseReversePtrHostname(targetHost);
            if (info.hostname == null) continue;

            DeviceInfo device = foundDevices.computeIfAbsent(
                    ip, k -> new DeviceInfo(k, null, null, new ArrayList<>()));
            DeviceInfo snapshot;
            synchronized (device) {
                MDNSParser.applyParsedInfo(device, info, hostnameQualityByIp);
                snapshot = snapshotDevice(device);
            }
            Log.d(TAG, "Reverse mDNS resolved " + ip + " -> " + info.hostname);
            if (callback != null) {
                callback.onDeviceFound(snapshot);
            }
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
        if (info == null) return;
        String ip = extractBestHostIp(info);
        if (ip == null) return;

        Log.d(TAG, "Found device: " + info.getServiceName() + " (" + info.getServiceType() + ") @ " + ip);

        MDNSParser.ResolvedServiceData resolvedData = new MDNSParser.ResolvedServiceData(
                ip,
                info.getServiceType(),
                info.getServiceName(),
                null,
                info.getPort(),
                info.getAttributes()
        );
        applyResolvedServiceData(resolvedData, callback);
    }

    private void applyResolvedServiceData(MDNSParser.ResolvedServiceData resolvedData, ProgressCallback callback) {
        if (resolvedData == null || resolvedData.ip == null) return;

        DeviceInfo device = foundDevices.computeIfAbsent(
                resolvedData.ip, k -> new DeviceInfo(k, null, null, new ArrayList<>()));
        MDNSParser.ParsedMdnsInfo parsed = MDNSParser.parseService(resolvedData);
        DeviceInfo snapshot;
        synchronized (device) {
            MDNSParser.applyParsedInfo(device, parsed, hostnameQualityByIp);
            snapshot = snapshotDevice(device);
        }

        if (callback != null) {
            callback.onDeviceFound(snapshot);
        }
    }

    private static String extractBestHostIp(NsdServiceInfo info) {
        InetAddress chosen = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            List<InetAddress> addresses = info.getHostAddresses();
            if (addresses != null) {
                for (InetAddress addr : addresses) {
                    if (addr == null) continue;
                    if (addr instanceof Inet4Address) {
                        chosen = addr;
                        break;
                    }
                    if (chosen == null) {
                        chosen = addr;
                    }
                }
            }
        }
        if (chosen == null) {
            chosen = info.getHost();
        }
        return chosen != null ? chosen.getHostAddress() : null;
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

    // ======================== CLASE INTERNA MDNSUtils ========================
    static class MDNSUtils {
        public static final int TYPE_A = 1;
        public static final int TYPE_PTR = 12;
        public static final int TYPE_TXT = 16;
        public static final int TYPE_AAAA = 28;
        public static final int TYPE_SRV = 33;
        public static final int CLASS_IN = 1;
        private static final String MDNS_IPV4_ADDRESS = "224.0.0.251";
        private static final int MDNS_PORT = 5353;

        static class SrvRecord {
            final int port;
            final String targetHost;

            SrvRecord(int port, String targetHost) {
                this.port = port;
                this.targetHost = targetHost;
            }
        }

        static class UnicastDnsSdState {
            final Map<String, String> instanceToServiceType = new LinkedHashMap<>();
            final Map<String, String> instanceFqdns = new LinkedHashMap<>();
            final Map<String, SrvRecord> srvByInstance = new HashMap<>();
            final Map<String, Map<String, byte[]>> txtByInstance = new HashMap<>();
            final Map<String, String> ipv4ByHost = new HashMap<>();
        }

        public static MulticastSocket openUnicastQuerySocket(String preferredLocalIp) {
            NetworkInterface ni = findMulticastInterface(preferredLocalIp);
            MulticastSocket socket = null;
            try {
                socket = new MulticastSocket(0);
                if (ni != null) {
                    socket.setNetworkInterface(ni);
                }
                socket.setTimeToLive(255);
                return socket;
            } catch (Exception e) {
                if (socket != null) socket.close();
                Log.w(TAG, "Failed to open unicast query socket: " + e.getMessage());
                return null;
            }
        }

        public static MulticastSocket openMulticastSocket() {
            return openMulticastSocket(null);
        }

        public static MulticastSocket openMulticastSocket(String preferredLocalIp) {
            NetworkInterface ni = findMulticastInterface(preferredLocalIp);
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

        private static NetworkInterface findMulticastInterface(String preferredLocalIp) {
            NetworkInterface fallback = null;
            try {
                java.util.Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
                while (interfaces.hasMoreElements()) {
                    NetworkInterface ni = interfaces.nextElement();
                    if (ni.isLoopback() || !ni.isUp() || !ni.supportsMulticast()) continue;
                    if (preferredLocalIp != null && !preferredLocalIp.isEmpty()) {
                        java.util.Enumeration<InetAddress> addrs = ni.getInetAddresses();
                        while (addrs.hasMoreElements()) {
                            if (preferredLocalIp.equals(addrs.nextElement().getHostAddress())) {
                                return ni;
                            }
                        }
                    }
                    if (fallback == null) {
                        fallback = ni;
                    }
                }
            } catch (IOException e) {
                Log.e(TAG, "Failed to enumerate interfaces", e);
            }
            return fallback;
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
            return buildQuestionsQuery(names, new int[]{type});
        }

        public static byte[] buildQuestionsQuery(List<String> names, int[] types) {
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                DataOutputStream dos = new DataOutputStream(baos);
                dos.writeShort(0);                        // ID
                dos.writeShort(0);                        // Flags
                dos.writeShort(names.size() * types.length); // QDCOUNT
                dos.writeShort(0);                        // ANCOUNT
                dos.writeShort(0);                        // NSCOUNT
                dos.writeShort(0);                        // ARCOUNT
                for (String name : names) {
                    for (int type : types) {
                        writeDnsName(dos, name);
                        dos.writeShort(type);
                        dos.writeShort(CLASS_IN);
                    }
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
                    if (buf.remaining() >= 1) buf.get();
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

        public static List<MDNSParser.ResolvedServiceData> parseServiceResponse(
                byte[] data,
                int length,
                String fallbackSourceIp,
                Set<String> allowedServiceTypes
        ) {
            return parseServiceResponse(data, length, fallbackSourceIp, allowedServiceTypes,
                    new UnicastDnsSdState(), null);
        }

        public static List<MDNSParser.ResolvedServiceData> parseServiceResponse(
                byte[] data,
                int length,
                String fallbackSourceIp,
                Set<String> allowedServiceTypes,
                UnicastDnsSdState state,
                Set<String> incompleteInstanceFqdns
        ) {
            List<MDNSParser.ResolvedServiceData> results = new ArrayList<>();
            if (data == null || length < 12 || state == null) return results;

            int safeLen = Math.min(length, data.length);
            ByteBuffer buf = ByteBuffer.wrap(data, 0, safeLen);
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

            Set<String> touchedInstances = new LinkedHashSet<>();
            int totalRecords = anCount + nsCount + arCount;
            for (int i = 0; i < totalRecords; i++) {
                if (buf.remaining() < 1) break;
                String ownerName = readDnsName(buf);
                if (buf.remaining() < 10) break;
                int type = buf.getShort() & 0xFFFF;
                buf.getShort(); // class
                buf.getInt();   // TTL
                int rdLength = buf.getShort() & 0xFFFF;
                if (buf.remaining() < rdLength) break;

                int rdStart = buf.position();
                String ownerLower = stripTrailingDot(ownerName).toLowerCase(Locale.ROOT);

                if (type == TYPE_PTR) {
                    String target = stripTrailingDot(readDnsName(buf));
                    String rawSvcType = extractServiceType(ownerName);
                    String normSvcType = rawSvcType != null ? MDNSParser.normalizeServiceType(rawSvcType) : null;
                    if (normSvcType != null && !target.isEmpty()
                            && (allowedServiceTypes == null || allowedServiceTypes.contains(normSvcType))) {
                        String targetLower = target.toLowerCase(Locale.ROOT);
                        state.instanceToServiceType.put(targetLower, normSvcType);
                        state.instanceFqdns.putIfAbsent(targetLower, target);
                        touchedInstances.add(targetLower);
                    }
                } else if (type == TYPE_SRV) {
                    if (rdLength >= 6) {
                        buf.getShort(); // priority
                        buf.getShort(); // weight
                        int port = buf.getShort() & 0xFFFF;
                        String targetHost = stripTrailingDot(readDnsName(buf));
                        if (!ownerLower.isEmpty()) {
                            state.srvByInstance.put(ownerLower, new SrvRecord(port, targetHost));
                            if (state.instanceToServiceType.containsKey(ownerLower)) {
                                touchedInstances.add(ownerLower);
                            }
                        }
                    }
                } else if (type == TYPE_TXT) {
                    if (!ownerLower.isEmpty()) {
                        Map<String, byte[]> txt = parseTxtRdata(data, rdStart, rdLength);
                        state.txtByInstance.put(ownerLower, txt);
                        if (state.instanceToServiceType.containsKey(ownerLower)) {
                            touchedInstances.add(ownerLower);
                        }
                    }
                } else if (type == TYPE_A) {
                    if (rdLength == 4 && !ownerLower.isEmpty()) {
                        String ipv4 = (buf.get() & 0xFF) + "."
                                + (buf.get() & 0xFF) + "."
                                + (buf.get() & 0xFF) + "."
                                + (buf.get() & 0xFF);
                        state.ipv4ByHost.put(ownerLower, ipv4);
                    }
                }

                buf.position(rdStart + rdLength);
            }

            // Emit any known instances affected by this packet (or whose A record just arrived)
            for (String instanceLower : state.instanceToServiceType.keySet()) {
                SrvRecord srv = state.srvByInstance.get(instanceLower);
                Map<String, byte[]> txt = state.txtByInstance.get(instanceLower);
                String instanceFqdn = state.instanceFqdns.get(instanceLower);
                String normSvcType = state.instanceToServiceType.get(instanceLower);

                if (incompleteInstanceFqdns != null && touchedInstances.contains(instanceLower)
                        && (srv == null || txt == null) && instanceFqdn != null) {
                    incompleteInstanceFqdns.add(instanceFqdn);
                }

                if (!touchedInstances.contains(instanceLower) && srv == null) {
                    continue;
                }

                String ip = null;
                if (srv != null && srv.targetHost != null && !srv.targetHost.isEmpty()) {
                    ip = state.ipv4ByHost.get(srv.targetHost.toLowerCase(Locale.ROOT));
                }
                if (ip == null && isValidIpv4Literal(fallbackSourceIp)) {
                    ip = fallbackSourceIp;
                }
                if (ip == null || instanceFqdn == null || normSvcType == null) {
                    continue;
                }

                String serviceName = extractServiceNameFromInstance(instanceFqdn, normSvcType);
                if (serviceName == null || serviceName.isEmpty()) {
                    continue;
                }

                int port = srv != null ? srv.port : 0;
                Map<String, byte[]> txtAttrs = txt != null ? txt : Collections.emptyMap();
                results.add(new MDNSParser.ResolvedServiceData(
                        ip,
                        normSvcType,
                        serviceName,
                        null,
                        port,
                        txtAttrs
                ));
            }

            return results;
        }

        private static Map<String, byte[]> parseTxtRdata(byte[] data, int start, int length) {
            Map<String, byte[]> txt = new LinkedHashMap<>();
            int pos = start;
            int end = Math.min(start + length, data.length);
            while (pos < end) {
                int entryLen = data[pos++] & 0xFF;
                if (entryLen == 0) continue;
                if (pos + entryLen > end) break;
                int eqPos = -1;
                for (int j = pos; j < pos + entryLen; j++) {
                    if (data[j] == '=') {
                        eqPos = j;
                        break;
                    }
                }
                if (eqPos > pos) {
                    String key = new String(data, pos, eqPos - pos, StandardCharsets.UTF_8);
                    byte[] value = Arrays.copyOfRange(data, eqPos + 1, pos + entryLen);
                    txt.put(key, value);
                } else if (eqPos < 0) {
                    String key = new String(data, pos, entryLen, StandardCharsets.UTF_8);
                    txt.putIfAbsent(key, new byte[0]);
                }
                pos += entryLen;
            }
            return txt;
        }

        static String extractServiceNameFromInstance(String instanceFqdn, String serviceType) {
            if (instanceFqdn == null || serviceType == null) return null;
            String cleaned = stripTrailingDot(instanceFqdn).trim();
            if (cleaned.isEmpty()) return null;

            String lowerCleaned = cleaned.toLowerCase(Locale.ROOT);
            if (lowerCleaned.endsWith(".local")) {
                cleaned = cleaned.substring(0, cleaned.length() - 6);
                lowerCleaned = cleaned.toLowerCase(Locale.ROOT);
            }

            String normType = stripTrailingDot(serviceType).trim().toLowerCase(Locale.ROOT);
            String suffix = "." + normType;
            if (lowerCleaned.endsWith(suffix) && cleaned.length() > suffix.length()) {
                return cleaned.substring(0, cleaned.length() - suffix.length()).trim();
            }
            return null;
        }

        private static String stripTrailingDot(String s) {
            if (s == null) return "";
            String result = s;
            while (result.endsWith(".")) {
                result = result.substring(0, result.length() - 1);
            }
            return result;
        }

        private static boolean isValidIpv4Literal(String ip) {
            if (ip == null || ip.isEmpty()) return false;
            String[] parts = ip.split("\\.", -1);
            if (parts.length != 4) return false;
            for (String part : parts) {
                if (part.isEmpty() || part.length() > 3) return false;
                for (int i = 0; i < part.length(); i++) {
                    char c = part.charAt(i);
                    if (c < '0' || c > '9') return false;
                }
                int val = Integer.parseInt(part);
                if (val < 0 || val > 255) return false;
            }
            return true;
        }
    }
}