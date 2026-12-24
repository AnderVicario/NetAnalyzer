package com.av19.netanalyzer.scanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.discovery.DiscoveryMethod;
import com.av19.netanalyzer.utils.CancellationToken;
import com.av19.netanalyzer.utils.ProgressCallback;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

@RunWith(RobolectricTestRunner.class)
public class NetworkScannerTest {

    @Test
    public void cancelDuringDiscovery_suppressesLateCallbacksAndCallsOnCancelledOnly() throws Exception {
        NetworkInfo networkInfo = new NetworkInfo(
                "192.168.1.10", "255.255.255.0", 24, "192.168.1.0",
                "192.168.1.1", new ArrayList<>(), "WiFi",
                true, true, false, 0, 0, "TestNet", "00:00:00:00:00:00", -50, 100, 2400
        );
        NetworkScanner scanner = new NetworkScanner(networkInfo, new int[]{80});
        CancellationToken token = new CancellationToken();

        CountDownLatch startedLatch = new CountDownLatch(1);
        CountDownLatch cancelledLatch = new CountDownLatch(1);
        CountDownLatch finishCallbackLatch = new CountDownLatch(1);

        AtomicInteger progressCalls = new AtomicInteger(0);
        AtomicInteger deviceFoundCalls = new AtomicInteger(0);
        AtomicInteger portProgressCalls = new AtomicInteger(0);
        AtomicBoolean completedCalled = new AtomicBoolean(false);
        AtomicBoolean cancelledCalled = new AtomicBoolean(false);

        scanner.addMethod(new DiscoveryMethod() {
            @Override
            public String getName() {
                return "LateEmitter";
            }

            @Override
            public List<DeviceInfo> discover(NetworkInfo network, CancellationToken t, ProgressCallback cb) {
                startedLatch.countDown();
                try {
                    cancelledLatch.await(2, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                // Simulate a method emitting late callbacks after cancellation
                DeviceInfo lateDevice = new DeviceInfo("192.168.1.50", null, null, null);
                cb.onDeviceFound(lateDevice);
                cb.onProgress(80, "192.168.1.50");
                cb.onProgress(100, null);
                return Collections.singletonList(lateDevice);
            }
        });

        scanner.start(token, new NetworkScanner.Callback() {
            @Override
            public void onDiscoveryProgress(String methodName, int progressPercent) {
                progressCalls.incrementAndGet();
            }

            @Override
            public void onDeviceFound(DeviceInfo device) {
                deviceFoundCalls.incrementAndGet();
            }

            @Override
            public void onPortScanProgress(int current, int total, String currentIp, List<DeviceInfo> currentDevices) {
                portProgressCalls.incrementAndGet();
            }

            @Override
            public void onComplete(List<DeviceInfo> devices) {
                completedCalled.set(true);
                finishCallbackLatch.countDown();
            }

            @Override
            public void onCancelled() {
                cancelledCalled.set(true);
                finishCallbackLatch.countDown();
            }
        });

        assertTrue(startedLatch.await(2, TimeUnit.SECONDS));
        token.cancel();
        cancelledLatch.countDown();

        assertTrue(finishCallbackLatch.await(3, TimeUnit.SECONDS));
        assertTrue(cancelledCalled.get());
        assertFalse(completedCalled.get());
        assertEquals(0, progressCalls.get());
        assertEquals(0, deviceFoundCalls.get());
        assertEquals(0, portProgressCalls.get());
    }

    @Test
    public void mergePorts_combinesDiscoveryAndScannedPortsSortedAndDeduplicated() {
        List<Integer> discovered = Arrays.asList(1256, 8080, 60006);
        List<Integer> scanned = Arrays.asList(23, 80, 443, 8080);

        List<Integer> merged = NetworkScanner.mergePorts(discovered, scanned);
        assertEquals(Arrays.asList(23, 80, 443, 1256, 8080, 60006), merged);
    }

    @Test
    public void buildCandidatePorts_deduplicatesSortsAndFiltersInvalidPorts() {
        int[] base = {443, 80, 0, 70000};
        List<Integer> discovered = Arrays.asList(8008, 80, null, -5, 60006);

        int[] candidates = NetworkScanner.buildCandidatePorts(base, discovered);
        assertEquals(4, candidates.length);
        assertEquals(80, candidates[0]);
        assertEquals(443, candidates[1]);
        assertEquals(8008, candidates[2]);
        assertEquals(60006, candidates[3]);
    }
}
