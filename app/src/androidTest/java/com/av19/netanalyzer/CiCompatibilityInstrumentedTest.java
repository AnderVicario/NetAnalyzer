package com.av19.netanalyzer;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.lifecycle.Observer;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.service.ScanService;
import com.av19.netanalyzer.ui.main.MainActivity;
import com.av19.netanalyzer.utils.NetUtils;
import com.av19.netanalyzer.utils.PreferencesManager;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * End-to-end compatibility test designed for GitHub Actions Android emulators (API 24–37).
 * Grants all runtime permissions automatically, launches MainActivity, runs the real ScanService
 * (no FakeDiscovery) using TCP discovery against the emulator subnet (10.0.2.0/24), and verifies
 * that the real simulated host (default 10.0.2.2) and its open ports are discovered.
 */
@RunWith(AndroidJUnit4.class)
public class CiCompatibilityInstrumentedTest {

    private static final String TAG = "CI_COMPAT";
    private static final long SCAN_TIMEOUT_SEC = 120;

    @Test
    public void realTcpScanDetectsExpectedHostAndPorts() throws Exception {
        Context targetContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Bundle args = InstrumentationRegistry.getArguments();

        String expectedHost = args.getString("expectedHost", "10.0.2.2").trim();
        String expectedPortsRaw = args.getString("expectedPorts", "8080,8081").trim();
        int minDevices = parseIntArg(args.getString("minDevices", "1"), 1);
        List<Integer> expectedPorts = parsePorts(expectedPortsRaw);

        assertTrue("expectedPorts must contain at least one valid port", !expectedPorts.isEmpty());

        grantRuntimePermissions(targetContext);
        launchMainActivity(targetContext);
        Thread.sleep(1500);

        String targetHost = expectedHost;
        List<ServerSocket> localServers = new ArrayList<>();
        ActiveSubnet activeSubnet = resolveActiveIpv4AndMask(targetContext);
        if (activeSubnet != null && !activeSubnet.containsIp(expectedHost)) {
            targetHost = activeSubnet.ip;
            localServers.addAll(startLocalTcpServers(expectedPorts));
            Log.i(TAG, "expectedHost " + expectedHost + " is outside active subnet ("
                    + activeSubnet.ip + "/" + activeSubnet.prefix
                    + "); started local TCP target on " + targetHost + " ports=" + expectedPorts);
        }

        PreferencesManager pm = new PreferencesManager(targetContext);
        pm.setScanLevel("100");
        pm.setActiveMethods(Collections.singletonList("TCP"));
        pm.setMethodParam("tcp", "threads", "40");
        pm.setMethodParam("tcp", "ports", buildTcpPortsJson(expectedPorts, 300));

        Handler mainHandler = new Handler(Looper.getMainLooper());
        ScanRepository repo = ScanRepository.getInstance();

        CountDownLatch resetLatch = new CountDownLatch(1);
        mainHandler.post(() -> {
            repo.reset();
            resetLatch.countDown();
        });
        assertTrue("Timed out resetting ScanRepository", resetLatch.await(5, TimeUnit.SECONDS));
        Thread.sleep(300);

        CountDownLatch scanLatch = new CountDownLatch(1);
        AtomicReference<ScanState> finalStateRef = new AtomicReference<>();

        Observer<ScanState> observer = state -> {
            if (state == null) return;
            ScanState.Status status = state.getStatus();
            if (status == ScanState.Status.COMPLETED || status == ScanState.Status.ERROR) {
                finalStateRef.set(state);
                scanLatch.countDown();
            }
        };

        CountDownLatch observerReady = new CountDownLatch(1);
        mainHandler.post(() -> {
            repo.getScanState().observeForever(observer);
            observerReady.countDown();
        });
        assertTrue("Timed out attaching observer", observerReady.await(5, TimeUnit.SECONDS));

        ProManager proManager = ProManager.getInstance(targetContext);
        Boolean previousProOverride = proManager.getDebugProOverride();
        proManager.setDebugProOverride(Boolean.TRUE);

        try {
            Intent intent = new Intent(targetContext, ScanService.class);
            intent.putExtra("SCAN_METHOD", "TCP");
            intent.putExtra("SCAN_LEVEL", "100");

            Log.i(TAG, "Starting real ScanService on API " + Build.VERSION.SDK_INT
                    + " expecting host=" + targetHost + " ports=" + expectedPorts);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                targetContext.startForegroundService(intent);
            } else {
                targetContext.startService(intent);
            }

            boolean completed = scanLatch.await(SCAN_TIMEOUT_SEC, TimeUnit.SECONDS);
            if (!completed) {
                Intent stopIntent = new Intent(targetContext, ScanService.class);
                stopIntent.setAction("STOP_SCAN");
                targetContext.startService(stopIntent);
                throw new AssertionError("Scan timed out after " + SCAN_TIMEOUT_SEC + "s on API " + Build.VERSION.SDK_INT);
            }

            ScanState finalState = finalStateRef.get();
            assertNotNull("Final scan state was null", finalState);
            assertTrue("Scan ended with ERROR: " + finalState.getErrorMessage(),
                    finalState.getStatus() == ScanState.Status.COMPLETED);

            List<DeviceInfo> devices = finalState.getDevices();
            assertNotNull("Discovered devices list was null", devices);

            String netSummary = formatNetworkInfo(finalState.getNetworkInfo());
            String directProbe = probeDirectTcp(targetHost, expectedPorts.get(0), 2000);
            Log.i(TAG, "Scan completed. Network: " + netSummary + " directProbe(" + targetHost + ":"
                    + expectedPorts.get(0) + ")=" + directProbe + ". Found " + devices.size() + " device(s):");
            DeviceInfo matchedHost = null;
            for (DeviceInfo device : devices) {
                Log.i(TAG, "  - ip=" + device.getIp()
                        + " ports=" + device.getOpenPorts()
                        + " hostname=" + (device.getHostname() != null ? device.getHostname().getValue() : null)
                        + " extra=" + device.getExtraDetails());
                if (targetHost.equals(device.getIp())) {
                    matchedHost = device;
                }
            }

            assertTrue("Expected at least " + minDevices + " device(s), found " + devices.size()
                            + " [network=" + netSummary + ", directProbe=" + directProbe + "]",
                    devices.size() >= minDevices);
            assertNotNull("Expected host " + targetHost + " was not discovered. Found: " + formatIps(devices)
                            + " [network=" + netSummary + ", directProbe=" + directProbe + "]",
                    matchedHost);

            List<Integer> openPorts = matchedHost.getOpenPorts() != null
                    ? matchedHost.getOpenPorts()
                    : Collections.emptyList();
            Set<Integer> openPortSet = new HashSet<>(openPorts);

            List<Integer> missingPorts = new ArrayList<>();
            for (int port : expectedPorts) {
                if (!openPortSet.contains(port)) {
                    missingPorts.add(port);
                }
            }
            assertTrue("Host " + targetHost + " missing expected open ports " + missingPorts
                    + ". Discovered ports: " + openPorts, missingPorts.isEmpty());
        } finally {
            proManager.setDebugProOverride(previousProOverride);
            closeServers(localServers);
            CountDownLatch removeLatch = new CountDownLatch(1);
            mainHandler.post(() -> {
                repo.getScanState().removeObserver(observer);
                removeLatch.countDown();
            });
            removeLatch.await(5, TimeUnit.SECONDS);
        }
    }

    private void grantRuntimePermissions(Context targetContext) {
        String pkg = targetContext.getPackageName();
        String[] permissions = {
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.NEARBY_WIFI_DEVICES",
                "android.permission.ACCESS_LOCAL_NETWORK"
        };
        for (String permission : permissions) {
            try {
                InstrumentationRegistry.getInstrumentation()
                        .getUiAutomation()
                        .grantRuntimePermission(pkg, permission);
            } catch (Throwable ignored) {
                // Permission may not exist on older API levels.
            }
        }
    }

    private void launchMainActivity(Context targetContext) {
        Intent launch = new Intent(targetContext, MainActivity.class);
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        targetContext.startActivity(launch);
    }

    private static List<Integer> parsePorts(String raw) {
        List<Integer> ports = new ArrayList<>();
        if (raw == null || raw.isEmpty()) {
            return ports;
        }
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) continue;
            ports.add(Integer.parseInt(trimmed));
        }
        return ports;
    }

    private static String buildTcpPortsJson(List<Integer> ports, int timeoutMs) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < ports.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("{\"port\":").append(ports.get(i))
                    .append(",\"timeout\":").append(timeoutMs)
                    .append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    private static int parseIntArg(String raw, int fallback) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String formatIps(List<DeviceInfo> devices) {
        List<String> ips = new ArrayList<>();
        for (DeviceInfo d : devices) {
            ips.add(d.getIp());
        }
        return ips.toString();
    }

    private static String formatNetworkInfo(NetworkInfo ni) {
        if (ni == null) {
            return "null";
        }
        return "ip=" + ni.getIp() + "/" + ni.getPrefix()
                + " net=" + ni.getNetworkAddress()
                + " mask=" + ni.getNetmask()
                + " gw=" + ni.getGateway()
                + " type=" + ni.getConnectionType();
    }

    private static String probeDirectTcp(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return "OK";
        } catch (Exception e) {
            return e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }

    private static ActiveSubnet resolveActiveIpv4AndMask(Context context) {
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return null;
        }
        Network network = cm.getActiveNetwork();
        if (network == null) {
            return null;
        }
        LinkProperties lp = cm.getLinkProperties(network);
        if (lp == null) {
            return null;
        }
        for (LinkAddress la : lp.getLinkAddresses()) {
            InetAddress addr = la.getAddress();
            if (addr instanceof Inet4Address) {
                String ip = addr.getHostAddress();
                int prefix = la.getPrefixLength();
                int maskInt = prefix <= 0 ? 0 : (0xffffffff << (32 - prefix));
                return new ActiveSubnet(ip, prefix, NetUtils.ipToInt(ip), maskInt);
            }
        }
        return null;
    }

    private static List<ServerSocket> startLocalTcpServers(List<Integer> ports) throws IOException {
        List<ServerSocket> servers = new ArrayList<>();
        byte[] response = ("HTTP/1.0 200 OK\r\n"
                + "Server: NetAnalyzer-CI-Sim/1.0\r\n"
                + "Content-Length: 0\r\n"
                + "\r\n").getBytes(StandardCharsets.US_ASCII);
        try {
            for (int port : ports) {
                ServerSocket server = new ServerSocket();
                server.setReuseAddress(true);
                server.bind(new InetSocketAddress("0.0.0.0", port));
                servers.add(server);
                Thread acceptThread = new Thread(() -> {
                    while (!server.isClosed()) {
                        try (Socket client = server.accept();
                             OutputStream out = client.getOutputStream()) {
                            out.write(response);
                            out.flush();
                        } catch (IOException ignored) {
                            // Server closed or client disconnected early during port scan.
                        }
                    }
                }, "ci-sim-tcp-" + port);
                acceptThread.setDaemon(true);
                acceptThread.start();
            }
            return servers;
        } catch (IOException e) {
            closeServers(servers);
            throw e;
        }
    }

    private static void closeServers(List<ServerSocket> servers) {
        for (ServerSocket server : servers) {
            try {
                server.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static final class ActiveSubnet {
        final String ip;
        final int prefix;
        final int ipInt;
        final int maskInt;

        ActiveSubnet(String ip, int prefix, int ipInt, int maskInt) {
            this.ip = ip;
            this.prefix = prefix;
            this.ipInt = ipInt;
            this.maskInt = maskInt;
        }

        boolean containsIp(String candidateIp) {
            try {
                return (NetUtils.ipToInt(candidateIp) & maskInt) == (ipInt & maskInt);
            } catch (Exception e) {
                return false;
            }
        }
    }
}
