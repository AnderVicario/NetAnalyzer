package com.av19.netanalyzer.scanner;

import android.util.Log;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ListDeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.discovery.DiscoveryMethod;
import com.av19.netanalyzer.utils.CancellationToken;
import com.av19.netanalyzer.utils.ProgressCallback;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

public class NetworkScanner {

    private static final String TAG = "NetworkScanner";
    private static final int MAX_CONCURRENT_PORT_SCANS = 8;

    private final List<DiscoveryMethod> methods = new ArrayList<>();
    private final NetworkInfo networkInfo;
    private final int[] ports;
    private final NioPortScanner portScanner;
    private CancellationToken token;
    private Callback callback;

    public NetworkScanner(NetworkInfo networkInfo, int[] ports) {
        this.networkInfo = networkInfo;
        this.ports = ports;
        this.portScanner = new NioPortScanner(ports);
    }

    public void addMethod(DiscoveryMethod method) {
        methods.add(method);
    }

    public void start(CancellationToken token, Callback callback) {
        this.token = token;
        this.callback = callback;

        new Thread(() -> {
            // Descubrimiento
            ListDeviceInfo deviceList = discoverAll();

            if (token.isCancelled()) {
                callback.onCancelled();
                return;
            }

            List<DeviceInfo> allDevices = deviceList.getDevices();
            if (allDevices.isEmpty()) {
                callback.onComplete(allDevices);
                return;
            }

            // Escaneo de puertos
            scanPorts(allDevices);
        }).start();
    }

    private ListDeviceInfo discoverAll() {
        ListDeviceInfo deviceList = new ListDeviceInfo();
        int totalMethods = methods.size();
        CountDownLatch latch = new CountDownLatch(totalMethods);

        for (DiscoveryMethod method : methods) {
            new Thread(() -> {
                if (token.isCancelled()) {
                    latch.countDown();
                    return;
                }

                // Ejecutar el método de descubrimiento
                List<DeviceInfo> result = method.discover(networkInfo, token, new ProgressCallback() {
                    @Override
                    public void onProgress(int percent, String currentIp) {
                        if (token.isCancelled()) {
                            return;
                        }
                        if (callback != null) {
                            callback.onDiscoveryProgress(method.getName(), percent);
                            Log.d(TAG, "Progress: " + method.getName() + " " + percent + "%");
                        }
                    }

                    @Override
                    public void onDeviceFound(DeviceInfo device) {
                        if (token.isCancelled()) {
                            return;
                        }
                        // Añadir o fusionar el dispositivo y obtener la versión actualizada
                        DeviceInfo mergedDevice = deviceList.addOrUpdate(device);
                        if (callback != null) {
                            callback.onDeviceFound(mergedDevice);
                        }
                    }
                });

                // Procesar dispositivos devueltos por el método (por si no se reportaron individualmente)
                if (!token.isCancelled()) {
                    for (DeviceInfo d : result) {
                        DeviceInfo merged = deviceList.addOrUpdate(d);
                        if (callback != null) {
                            callback.onDeviceFound(merged);
                        }
                    }
                    if (callback != null) {
                        callback.onDiscoveryProgress(method.getName(), 100);
                    }
                }

                latch.countDown();
            }).start();
        }

        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            Log.e(TAG, "Espera de descubrimiento interrumpida");
        }
        return deviceList;
    }

    private void scanPorts(List<DeviceInfo> devices) {
        int total = devices.size();
        AtomicInteger completed = new AtomicInteger(0);
        CountDownLatch latch = new CountDownLatch(total);
        int poolSize = Math.max(1, Math.min(total, MAX_CONCURRENT_PORT_SCANS));
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);

        try {
            for (DeviceInfo device : devices) {
                executor.execute(() -> {
                    if (token.isCancelled()) {
                        latch.countDown();
                        return;
                    }
                    try {
                        int[] targetPorts = buildCandidatePorts(this.ports, device.getOpenPorts());
                        List<Integer> openPorts = portScanner.scan(device.getIp(), targetPorts, token);
                        device.setOpenPorts(openPorts);
                    } catch (Exception e) {
                        Log.e(TAG, "Error scanning ports for " + device.getIp(), e);
                    } finally {
                        int done = completed.incrementAndGet();
                        if (!token.isCancelled() && callback != null) {
                            // Pasamos la lista actualizada (puede haber cambiado por fusiones, pero aquí es estable)
                            callback.onPortScanProgress(done, total, device.getIp(), devices);
                        }
                        latch.countDown();
                    }
                });
            }

            latch.await();
            if (!token.isCancelled()) {
                callback.onComplete(devices);
            } else {
                callback.onCancelled();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            callback.onCancelled();
        } finally {
            executor.shutdownNow();
        }
    }

    static int[] buildCandidatePorts(int[] basePorts, List<Integer> discoveredPorts) {
        Set<Integer> merged = new TreeSet<>();
        if (basePorts != null) {
            for (int p : basePorts) {
                if (p > 0 && p <= 65535) merged.add(p);
            }
        }
        if (discoveredPorts != null) {
            for (Integer p : discoveredPorts) {
                if (p != null && p > 0 && p <= 65535) merged.add(p);
            }
        }
        int[] result = new int[merged.size()];
        int i = 0;
        for (int p : merged) {
            result[i++] = p;
        }
        return result;
    }

    static List<Integer> mergePorts(List<Integer> existingPorts, List<Integer> scannedPorts) {
        Set<Integer> merged = new TreeSet<>();
        if (existingPorts != null) {
            for (Integer p : existingPorts) {
                if (p != null && p > 0 && p <= 65535) merged.add(p);
            }
        }
        if (scannedPorts != null) {
            for (Integer p : scannedPorts) {
                if (p != null && p > 0 && p <= 65535) merged.add(p);
            }
        }
        return new ArrayList<>(merged);
    }

    public interface Callback {
        void onDiscoveryProgress(String methodName, int progressPercent);

        void onDeviceFound(DeviceInfo device);

        void onPortScanProgress(int current, int total, String currentIp, List<DeviceInfo> currentDevices);

        void onComplete(List<DeviceInfo> devices);

        void onCancelled();
    }
}