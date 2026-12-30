package com.av19.netanalyzer.service;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

import androidx.annotation.Nullable;
import androidx.core.app.ServiceCompat;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ListDeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.discovery.ARPDiscovery;
import com.av19.netanalyzer.discovery.DiscoveryMethod;
import com.av19.netanalyzer.discovery.ICMPDiscovery;
import com.av19.netanalyzer.discovery.MDNSDiscovery;
import com.av19.netanalyzer.discovery.NetBIOSDiscovery;
import com.av19.netanalyzer.discovery.ReverseDNSDiscovery;
import com.av19.netanalyzer.discovery.SNMPDiscovery;
import com.av19.netanalyzer.discovery.SSDPDiscovery;
import com.av19.netanalyzer.discovery.TCPDiscovery;
import com.av19.netanalyzer.discovery.WSDiscovery;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.scanner.NetworkScanner;
import com.av19.netanalyzer.utils.CancellationToken;
import com.av19.netanalyzer.utils.FingerprintManager;
import com.av19.netanalyzer.utils.NetUtils;
import com.av19.netanalyzer.utils.OpenRouterApiClient;
import com.av19.netanalyzer.utils.PermissionManager;
import com.av19.netanalyzer.utils.PreferencesManager;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ScanService extends Service {
    private static final String TAG = "ScanService";
    private static final String CHANNEL_ID = "scan_channel";
    private static final int NOTIFICATION_ID = 1;
    private static final long NOTIFICATION_THROTTLE_MS = 500;
    // Lista especializada que maneja la fusión de dispositivos sin duplicados
    private final ListDeviceInfo discoveredDevices = new ListDeviceInfo();
    private ScanRepository repository;
    private volatile CancellationToken cancellationToken;
    private NetworkScanner networkScanner;
    private Handler mainHandler;
    private long lastNotificationUpdate = 0;
    private long scanStartTime;
    private volatile ScanState.Phase lastNotifiedPhase = null;
    private volatile int lastDiscoveryPercent = 0;
    private volatile boolean discoveryProgressReceived = false;

    @Override
    public void onCreate() {
        super.onCreate();
        repository = ScanRepository.getInstance();
        mainHandler = new Handler(Looper.getMainLooper());
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            stopSelf();
            return START_NOT_STICKY;
        }

        if ("STOP_SCAN".equals(intent.getAction())) {
            cancelScan();
            mainHandler.removeCallbacksAndMessages(null);
            repository.setLiveScanStartTime(0L);
            stopForegroundCompat();
            repository.reset();
            stopSelf();
            return START_NOT_STICKY;
        }

        ProManager proManager = ProManager.getInstance(this);
        String scanMethod = proManager.getEffectiveScanMethod(getScanMethod(intent));
        String scanLevel = proManager.getEffectiveScanLevel(getScanLevel(intent));
        int[] ports = NetUtils.loadPortsFromAssets(this, "top" + scanLevel + ".txt");

        this.scanStartTime = System.currentTimeMillis();
        repository.setLiveScanStartTime(this.scanStartTime);
        this.lastNotifiedPhase = ScanState.Phase.DISCOVERY;
        this.lastDiscoveryPercent = 0;
        this.discoveryProgressReceived = false;
        Notification initialNotification = ScanNotificationHelper.buildNotification(
                this, CHANNEL_ID, ScanNotificationHelper.ProgressSnapshot.starting(this.scanStartTime));
        ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                initialNotification,
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ? ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC : 0
        );
        startScan(scanMethod, scanLevel, ports);

        return START_NOT_STICKY;
    }

    private void startScan(String scanMethod, String scanLevel, int[] ports) {
        cancelScan();
        mainHandler.removeCallbacksAndMessages(null);
        discoveredDevices.clear();
        OpenRouterApiClient.getInstance(this);
        final CancellationToken scanToken = new CancellationToken();
        this.cancellationToken = scanToken;

        NetworkInfo networkInfo = collectNetworkInfo();
        if (networkInfo == null) {
            if (!scanToken.isCancelled() && scanToken == this.cancellationToken) {
                repository.setLiveScanStartTime(0L);
                repository.setError(getString(R.string.scan_network_info_error), ScanState.Phase.DISCOVERY, "Network Analysis");
            }
            stopForegroundCompat();
            stopSelf();
            return;
        }

        networkScanner = new NetworkScanner(networkInfo, ports);

        // Añadir métodos según configuración y rastrear progreso individual
        final Map<String, Integer> methodProgressMap = new LinkedHashMap<>();
        List<String> methods = parseMethods(scanMethod);
        for (String m : methods) {
            DiscoveryMethod discoveryMethod = null;
            switch (m) {
                case "ARP":
                    discoveryMethod = new ARPDiscovery();
                    break;
                case "ICMP":
                    discoveryMethod = new ICMPDiscovery(this);
                    break;
                case "TCP":
                    discoveryMethod = new TCPDiscovery(this);
                    break;
                case "MDNS":
                    discoveryMethod = new MDNSDiscovery(this);
                    break;
                case "SSDP":
                    discoveryMethod = new SSDPDiscovery(this);
                    break;
                case "NETBIOS":
                    discoveryMethod = new NetBIOSDiscovery(this);
                    break;
                case "WSD":
                    discoveryMethod = new WSDiscovery(this);
                    break;
                case "SNMP":
                    discoveryMethod = new SNMPDiscovery(this);
                    break;
                case "RDNS":
                    discoveryMethod = new ReverseDNSDiscovery(this);
                    break;
            }
            if (discoveryMethod != null) {
                networkScanner.addMethod(discoveryMethod);
                methodProgressMap.put(discoveryMethod.getName(), 0);
            }
        }
        final int totalMethods = methodProgressMap.size();
        final NetworkScanner.Callback scanCallback = new NetworkScanner.Callback() {
            @Override
            public void onDiscoveryProgress(String methodName, int progressPercent) {
                if (scanToken.isCancelled() || scanToken != cancellationToken) {
                    return;
                }
                int globalProgress;
                int doneCount;
                int totalCount;
                Map<String, Integer> progressSnapshot;
                synchronized (methodProgressMap) {
                    int clamped = Math.max(0, Math.min(100, progressPercent));
                    Integer prev = methodProgressMap.get(methodName);
                    if (prev == null || clamped > prev) {
                        methodProgressMap.put(methodName, clamped);
                    }
                    int sum = 0;
                    int done = 0;
                    for (int p : methodProgressMap.values()) {
                        sum += p;
                        if (p >= 100) {
                            done++;
                        }
                    }
                    totalCount = Math.max(totalMethods, methodProgressMap.size());
                    globalProgress = totalCount > 0 ? Math.min(100, sum / totalCount) : clamped;
                    doneCount = done;
                    progressSnapshot = new LinkedHashMap<>(methodProgressMap);
                }
                // Tomamos una instantánea de los dispositivos ya descubiertos y fusionados
                List<DeviceInfo> snapshot = discoveredDevices.getDevices();
                lastDiscoveryPercent = globalProgress;
                boolean firstProgress = !discoveryProgressReceived;
                discoveryProgressReceived = true;
                repository.setScanning(globalProgress, ScanState.Phase.DISCOVERY, methodName, null,
                        snapshot, networkInfo, progressSnapshot, doneCount, totalCount);
                ScanNotificationHelper.ProgressSnapshot notifSnapshot =
                        ScanNotificationHelper.ProgressSnapshot.discovery(
                                globalProgress, snapshot.size(), false, scanStartTime);
                updateNotification(notifSnapshot, scanToken, firstProgress);
            }

            @Override
            public void onDeviceFound(DeviceInfo device) {
                if (scanToken.isCancelled() || scanToken != cancellationToken) {
                    return;
                }
                // Añadir o fusionar el dispositivo y obtener la versión actualizada
                DeviceInfo merged = discoveredDevices.addOrUpdate(device);
                // Enriquecimiento común (roles, OS por TTL, etc.)
                FingerprintManager.getInstance().enrichDevice(merged, networkInfo);
                if (lastNotifiedPhase == ScanState.Phase.DISCOVERY) {
                    ScanNotificationHelper.ProgressSnapshot notifSnapshot =
                            ScanNotificationHelper.ProgressSnapshot.discovery(
                                    lastDiscoveryPercent,
                                    discoveredDevices.getDevices().size(),
                                    !discoveryProgressReceived,
                                    scanStartTime
                            );
                    updateNotification(notifSnapshot, scanToken, false);
                }
                // No actualizamos el repositorio aquí para evitar demasiadas notificaciones;
                // la UI se actualizará en onDiscoveryProgress.
            }

            @Override
            public void onPortScanProgress(int current, int total, String currentIp, List<DeviceInfo> currentDevices) {
                if (scanToken.isCancelled() || scanToken != cancellationToken) {
                    return;
                }
                int percent = total > 0 ? (int) ((current / (float) total) * 100) : 0;
                int openPortsCount = 0;
                for (DeviceInfo d : currentDevices) {
                    if (d.getOpenPorts() != null) {
                        openPortsCount += d.getOpenPorts().size();
                    }
                }
                boolean phaseChanged = lastNotifiedPhase != ScanState.Phase.PORT_SCAN;
                ScanNotificationHelper.ProgressSnapshot notifSnapshot =
                        ScanNotificationHelper.ProgressSnapshot.portScan(
                                current, total, openPortsCount, scanStartTime);
                updateNotification(notifSnapshot, scanToken, phaseChanged || current == total);
                // Usamos directamente la lista proporcionada por el scanner (ya contiene los puertos actualizados)
                repository.setScanning(percent, ScanState.Phase.PORT_SCAN, "NIO", currentIp,
                        currentDevices, networkInfo, Collections.emptyMap(), current, total);
            }

            @Override
            public void onComplete(List<DeviceInfo> devices) {
                if (scanToken.isCancelled() || scanToken != cancellationToken) {
                    return;
                }
                // Re-enriquecer con los puertos ya verificados por TCP
                FingerprintManager fp = FingerprintManager.getInstance();
                for (DeviceInfo device : devices) {
                    fp.enrichDevice(device, networkInfo);
                }
                // Calcular resumen (duración desde que se inició el servicio, número de dispositivos)
                long duration = (System.currentTimeMillis() - scanStartTime) / 1000;
                int deviceCount = devices.size();

                PreferencesManager pm = new PreferencesManager(getApplicationContext());
                int maxHistory = ProManager.getInstance(getApplicationContext()).getMaxHistoryCount();
                String networkCidr = (networkInfo.getNetworkAddress() != null)
                        ? (networkInfo.getNetworkAddress() + "/" + networkInfo.getPrefix())
                        : null;
                ScanRecord record = new ScanRecord(
                        System.currentTimeMillis(),
                        duration,
                        deviceCount,
                        devices,
                        networkInfo.getSsid(),
                        networkCidr,
                        networkInfo.getConnectionType(),
                        scanLevel
                );
                pm.addScanRecord(record, maxHistory);

                // Notificar a la UI (repositorio)
                repository.setLiveScanStartTime(0L);
                repository.setCompleted(devices, networkInfo);
                stopForegroundCompat();
                stopSelf();
            }

            @Override
            public void onCancelled() {
                if (scanToken != cancellationToken) {
                    return;
                }
                repository.setLiveScanStartTime(0L);
                stopForegroundCompat();
                stopSelf();
            }
        };

        new Thread(() -> {
            if (scanToken.isCancelled() || scanToken != cancellationToken) {
                return;
            }
            if (!PermissionManager.hasLocalNetworkAccess(this)
                    || !PermissionManager.isLanSendPermitted(networkInfo.getGateway())) {
                Log.w(TAG, "Local network access blocked by system (AppOps/EPERM)");
                if (!scanToken.isCancelled() && scanToken == cancellationToken) {
                    repository.setLiveScanStartTime(0L);
                    repository.setError(
                            getString(R.string.scan_local_network_blocked_error),
                            ScanState.Phase.DISCOVERY,
                            "Local Network"
                    );
                }
                stopForegroundCompat();
                stopSelf();
                return;
            }
            networkScanner.start(scanToken, scanCallback);
        }).start();
    }

    private void cancelScan() {
        CancellationToken current = cancellationToken;
        if (current != null) {
            current.cancel();
        }
    }

    private void stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    @Override
    public void onDestroy() {
        cancelScan();
        if (mainHandler != null) {
            mainHandler.removeCallbacksAndMessages(null);
        }
        super.onDestroy();
    }

    // ---------- Métodos auxiliares (sin cambios) ----------

    @SuppressLint("DefaultLocale")
    private NetworkInfo collectNetworkInfo() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        Network network = cm.getActiveNetwork();
        if (network == null) return null;

        LinkProperties lp = cm.getLinkProperties(network);
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        if (lp == null || caps == null) return null;

        String ip = null, netmask = null, networkAddr = null, gateway = null;
        ArrayList<String> dnsServers = new ArrayList<>();
        int prefix = 0;
        String connectionType = "Unknown";
        boolean hasInternet = false, validated = false, metered = true;
        int downstream = 0, upstream = 0;
        String ssid = null, bssid = null;
        int rssi = 0, linkSpeed = 0, frequency = 0;

        for (LinkAddress la : lp.getLinkAddresses()) {
            InetAddress addr = la.getAddress();
            if (addr instanceof Inet4Address) {
                ip = addr.getHostAddress();
                prefix = la.getPrefixLength();
                int maskInt = 0xffffffff << (32 - prefix);
                netmask = String.format("%d.%d.%d.%d",
                        (maskInt >> 24) & 0xff, (maskInt >> 16) & 0xff,
                        (maskInt >> 8) & 0xff, maskInt & 0xff);
                byte[] bytes = addr.getAddress();
                int ipInt = ((bytes[0] & 0xff) << 24) | ((bytes[1] & 0xff) << 16) |
                        ((bytes[2] & 0xff) << 8) | (bytes[3] & 0xff);
                int networkInt = ipInt & maskInt;
                networkAddr = String.format("%d.%d.%d.%d",
                        (networkInt >> 24) & 0xff, (networkInt >> 16) & 0xff,
                        (networkInt >> 8) & 0xff, networkInt & 0xff);
                break;
            }
        }

        for (RouteInfo route : lp.getRoutes()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                if (route.hasGateway()) {
                    gateway = route.getGateway().getHostAddress();
                    break;
                }
            } else {
                InetAddress gw = route.getGateway();
                if (gw != null && !gw.isAnyLocalAddress()) {
                    gateway = gw.getHostAddress();
                    break;
                }
            }
        }

        List<InetAddress> dnsList = lp.getDnsServers();
        for (InetAddress dnsAddr : dnsList) {
            dnsServers.add(dnsAddr.getHostAddress());
        }

        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            connectionType = "WiFi";
        } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            connectionType = "Cellular";
        } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            connectionType = "VPN";
        } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
            connectionType = "Ethernet";
        }

        hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
        downstream = caps.getLinkDownstreamBandwidthKbps();
        upstream = caps.getLinkUpstreamBandwidthKbps();

        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && PermissionManager.canReadWifiInfo(this)) {
            WifiManager wifiManager = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            WifiInfo wifiInfo = wifiManager != null ? wifiManager.getConnectionInfo() : null;
            if (wifiInfo != null) {
                String rawSsid = wifiInfo.getSSID();
                if (rawSsid != null && !rawSsid.equals("<unknown ssid>")) {
                    ssid = rawSsid.replaceAll("^\"|\"$", "");
                }
                String rawBssid = wifiInfo.getBSSID();
                if (rawBssid != null && !rawBssid.equals("02:00:00:00:00:00")) {
                    bssid = rawBssid;
                }
                rssi = wifiInfo.getRssi();
                linkSpeed = wifiInfo.getLinkSpeed();
                frequency = wifiInfo.getFrequency();
            }
        }

        return new NetworkInfo(ip, netmask, prefix, networkAddr, gateway, dnsServers,
                connectionType, hasInternet, validated, metered,
                downstream, upstream, ssid, bssid, rssi, linkSpeed, frequency);
    }

    private List<String> parseMethods(String method) {
        List<String> methods = new ArrayList<>();
        if (method == null || method.isEmpty() || method.equals("AUTO")) {
            methods.add("ICMP");
            methods.add("MDNS");
            methods.add("SSDP");
            methods.add("NETBIOS");
            methods.add("WSD");
            methods.add("SNMP");
            methods.add("RDNS");
            if (android.os.Build.VERSION.SDK_INT < 29) {
                methods.add("ARP");
            }
            return methods;
        }
        String[] parts = method.split("[+,]");
        for (String part : parts) {
            String trimmed = part.trim().toUpperCase();
            if (trimmed.equals("ARP") || trimmed.equals("ICMP") || trimmed.equals("TCP") || trimmed.equals("MDNS") || trimmed.equals("SSDP") || trimmed.equals("NETBIOS") || trimmed.equals("WSD") || trimmed.equals("SNMP") || trimmed.equals("RDNS")) {
                methods.add(trimmed);
            }
        }
        if (methods.isEmpty()) {
            methods.add("ICMP");
            methods.add("ARP");
            methods.add("MDNS");
            methods.add("SSDP");
            methods.add("NETBIOS");
            methods.add("WSD");
            methods.add("SNMP");
            methods.add("RDNS");
        }
        return methods;
    }

    private String getScanMethod(Intent intent) {
        if (intent != null && intent.getStringExtra("SCAN_METHOD") != null) {
            return intent.getStringExtra("SCAN_METHOD");
        }
        return getSharedPreferences("app_settings", MODE_PRIVATE)
                .getString("scan_method", "AUTO");
    }

    private String getScanLevel(Intent intent) {
        if (intent != null && intent.getStringExtra("SCAN_LEVEL") != null) {
            return intent.getStringExtra("SCAN_LEVEL");
        }
        return getSharedPreferences("app_settings", MODE_PRIVATE)
                .getString("scan_level", "100");
    }

    private void updateNotification(
            ScanNotificationHelper.ProgressSnapshot snapshot,
            CancellationToken scanToken,
            boolean forceImmediate
    ) {
        if (scanToken.isCancelled() || scanToken != cancellationToken) {
            return;
        }
        long now = System.currentTimeMillis();
        if (!forceImmediate && now - lastNotificationUpdate < NOTIFICATION_THROTTLE_MS) {
            return;
        }
        lastNotificationUpdate = now;
        lastNotifiedPhase = snapshot.phase;
        mainHandler.post(() -> {
            if (scanToken.isCancelled() || scanToken != cancellationToken) {
                return;
            }
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) {
                Notification notification = ScanNotificationHelper.buildNotification(this, CHANNEL_ID, snapshot);
                nm.notify(NOTIFICATION_ID, notification);
            }
        });
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    @Override
    public void onTimeout(int startId, int fgsType) {
        cancelScan();
        mainHandler.removeCallbacksAndMessages(null);
        repository.setLiveScanStartTime(0L);
        stopForegroundCompat();
        repository.reset();
        stopSelf(startId);
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}