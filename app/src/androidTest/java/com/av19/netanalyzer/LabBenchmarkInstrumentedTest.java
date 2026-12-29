package com.av19.netanalyzer;

import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.Log;

import androidx.lifecycle.Observer;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.service.ScanService;
import com.av19.netanalyzer.ui.main.MainActivity;
import com.av19.netanalyzer.utils.PreferencesManager;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(AndroidJUnit4.class)
public class LabBenchmarkInstrumentedTest {

    private static final String REPORT_FILE_NAME = "lab_benchmark_results.json";
    private static final String REPORT_LOG_TAG = "LAB_BENCHMARK_REPORT";
    private static final int REPORT_CHUNK_SIZE = 2000;

    @Test
    public void runLabProfilesBenchmark() throws Exception {
        Context testContext = InstrumentationRegistry.getInstrumentation().getContext();
        Context targetContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Bundle args = InstrumentationRegistry.getArguments();
        String requestedProfile = args.getString("profile", "").trim();

        JSONObject groundTruth = new JSONObject(readAsset(testContext, "lab/ground_truth.json"));
        Map<String, JSONObject> truthByIp = new HashMap<>();
        JSONArray truthDevices = groundTruth.getJSONArray("devices");
        for (int i = 0; i < truthDevices.length(); i++) {
            JSONObject d = truthDevices.getJSONObject(i);
            truthByIp.put(d.getString("ip"), d);
        }

        JSONObject expectationsRoot = new JSONObject(readAsset(testContext, "lab/expectations.json"));
        JSONArray allProfiles = expectationsRoot.getJSONArray("profiles");

        List<JSONObject> selectedProfiles = new ArrayList<>();
        for (int i = 0; i < allProfiles.length(); i++) {
            JSONObject p = allProfiles.getJSONObject(i);
            if (requestedProfile.isEmpty() || requestedProfile.equals(p.getString("name"))) {
                selectedProfiles.add(p);
            }
        }
        assertTrue("Requested profile not found: " + requestedProfile, !selectedProfiles.isEmpty());

        grantRuntimePermissions(targetContext);
        launchMainActivity(targetContext);
        Thread.sleep(1500);

        PreferencesManager pm = new PreferencesManager(targetContext);
        ProManager proManager = ProManager.getInstance(targetContext);
        Boolean previousProOverride = proManager.getDebugProOverride();
        proManager.setDebugProOverride(Boolean.TRUE);
        Handler mainHandler = new Handler(Looper.getMainLooper());
        ScanRepository repo = ScanRepository.getInstance();

        JSONObject report = new JSONObject();
        report.put("timestamp", System.currentTimeMillis());
        report.put("deviceModel", Build.MANUFACTURER + " " + Build.MODEL);
        report.put("androidVersion", Build.VERSION.RELEASE);
        JSONArray resultsArray = new JSONArray();
        report.put("profiles", resultsArray);

        List<String> failedSummaries = new ArrayList<>();

        try {
            for (JSONObject profileExp : selectedProfiles) {
                JSONObject profileResult = executeProfile(
                        testContext, targetContext, pm, mainHandler, repo, truthByIp, profileExp);
                resultsArray.put(profileResult);

                if (!profileResult.getBoolean("passed")) {
                    failedSummaries.add(profileResult.getString("profile") + ": "
                            + profileResult.getJSONArray("failures").toString());
                }

                // Allow foreground service teardown between consecutive scans
                Thread.sleep(1500);
            }
        } finally {
            proManager.setDebugProOverride(previousProOverride);
            writeReport(targetContext, report);
        }

        assertTrue(
                "Lab benchmark failed for " + failedSummaries.size() + " profile(s): " + failedSummaries,
                failedSummaries.isEmpty()
        );
    }

    private JSONObject executeProfile(
            Context testContext,
            Context targetContext,
            PreferencesManager pm,
            Handler mainHandler,
            ScanRepository repo,
            Map<String, JSONObject> truthByIp,
            JSONObject profileExp
    ) throws Exception {
        String name = profileExp.getString("name");
        int maxDurationSec = profileExp.optInt("max_duration_sec", 120);
        boolean checkPorts = profileExp.optBoolean("check_ports", false);
        boolean checkMetadata = profileExp.optBoolean("check_metadata", false);
        boolean checkTtl = profileExp.optBoolean("check_ttl", false);

        JSONObject res = new JSONObject();
        res.put("profile", name);
        JSONArray failures = new JSONArray();
        res.put("failures", failures);

        String profileJson = readAsset(testContext, "lab/" + name + ".json");
        if (!pm.importAdvancedSettings(profileJson)) {
            failures.put("importAdvancedSettings returned false");
            res.put("passed", false);
            res.put("durationSec", 0);
            return res;
        }

        // Reset repository cleanly on main thread and wait for IDLE state
        CountDownLatch resetLatch = new CountDownLatch(1);
        mainHandler.post(() -> {
            repo.reset();
            resetLatch.countDown();
        });
        resetLatch.await(5, TimeUnit.SECONDS);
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

        long startMs = System.currentTimeMillis();
        CountDownLatch observerReady = new CountDownLatch(1);
        mainHandler.post(() -> {
            repo.getScanState().observeForever(observer);
            observerReady.countDown();
        });
        observerReady.await(5, TimeUnit.SECONDS);

        try {
            Intent intent = new Intent(targetContext, ScanService.class);
            intent.putExtra("SCAN_LEVEL", pm.getScanLevel());
            List<String> activeMethods = pm.getActiveMethods();
            String methodStr = activeMethods.contains("AUTO") ? "AUTO" : TextUtils.join(",", activeMethods);
            intent.putExtra("SCAN_METHOD", methodStr);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                targetContext.startForegroundService(intent);
            } else {
                targetContext.startService(intent);
            }

            boolean completed = scanLatch.await(maxDurationSec + 15, TimeUnit.SECONDS);
            long durationSec = Math.round((System.currentTimeMillis() - startMs) / 1000.0);
            res.put("durationSec", durationSec);

            if (!completed) {
                Intent stopIntent = new Intent(targetContext, ScanService.class);
                stopIntent.setAction("STOP_SCAN");
                targetContext.startService(stopIntent);
                failures.put("Scan timed out after " + (maxDurationSec + 15) + "s");
                res.put("passed", false);
                return res;
            }

            ScanState finalState = finalStateRef.get();
            if (finalState == null || finalState.getStatus() == ScanState.Status.ERROR) {
                String err = finalState != null ? finalState.getErrorMessage() : "null state";
                failures.put("Scan ended with ERROR: " + err);
                res.put("passed", false);
                return res;
            }

            if (durationSec > maxDurationSec) {
                failures.put("Duration " + durationSec + "s exceeded max_duration_sec=" + maxDurationSec + "s");
            }

            Map<String, DeviceInfo> foundByIp = new HashMap<>();
            for (DeviceInfo d : finalState.getDevices()) {
                if (d.getIp() != null) {
                    foundByIp.put(d.getIp(), d);
                }
            }

            JSONArray mustFindArr = profileExp.getJSONArray("must_find");
            JSONArray mustNotFindArr = profileExp.optJSONArray("must_not_find");
            JSONObject expectedFieldsRoot = profileExp.optJSONObject("expected_fields");

            JSONArray missingIps = new JSONArray();
            JSONArray unexpectedIps = new JSONArray();
            int foundCount = 0;
            int portsFound = 0;
            int portsExpected = 0;
            int metaHits = 0;
            int metaChecks = 0;

            for (int i = 0; i < mustFindArr.length(); i++) {
                String ip = mustFindArr.getString(i);
                DeviceInfo got = foundByIp.get(ip);
                JSONObject gt = truthByIp.get(ip);

                if (got == null) {
                    missingIps.put(ip);
                    failures.put("Missing expected IP " + ip);
                    if (checkPorts && gt != null) {
                        portsExpected += gt.getJSONArray("expected_ports").length();
                    }
                    if (checkMetadata && gt != null) {
                        metaChecks += countExpectedMeta(gt);
                    }
                    continue;
                }

                foundCount++;

                if (checkPorts && gt != null) {
                    JSONArray expPorts = gt.getJSONArray("expected_ports");
                    Set<Integer> gotPorts = new HashSet<>();
                    if (got.getOpenPorts() != null) {
                        gotPorts.addAll(got.getOpenPorts());
                    }
                    for (int p = 0; p < expPorts.length(); p++) {
                        int port = expPorts.getInt(p);
                        portsExpected++;
                        if (gotPorts.contains(port)) {
                            portsFound++;
                        } else {
                            failures.put("Missing port " + port + " on " + ip);
                        }
                    }
                }

                if (checkTtl && gt != null && gt.optBoolean("icmp", false)) {
                    int expTtl = gt.getInt("ttl");
                    Integer gotTtl = got.getTtl();
                    if (gotTtl == null || gotTtl != expTtl) {
                        failures.put("TTL mismatch on " + ip + ": expected " + expTtl + ", got " + gotTtl);
                    }
                }

                if (checkMetadata && gt != null) {
                    metaChecks += checkMetaField(gt, "expected_hostname", pvValue(got.getHostname()), ip, failures, false) ? 1 : 0;
                    if (isMetaPresent(gt, "expected_hostname") && matches(gt.optString("expected_hostname"), pvValue(got.getHostname()))) metaHits++;

                    metaChecks += checkMetaField(gt, "expected_os", pvValue(got.getOs()), ip, failures, false) ? 1 : 0;
                    if (isMetaPresent(gt, "expected_os") && matches(gt.optString("expected_os"), pvValue(got.getOs()))) metaHits++;

                    metaChecks += checkMetaField(gt, "expected_model", pvValue(got.getModel()), ip, failures, false) ? 1 : 0;
                    if (isMetaPresent(gt, "expected_model") && matches(gt.optString("expected_model"), pvValue(got.getModel()))) metaHits++;

                    metaChecks += checkMetaField(gt, "expected_vendor", got.getVendor(), ip, failures, false) ? 1 : 0;
                    if (isMetaPresent(gt, "expected_vendor") && matches(gt.optString("expected_vendor"), got.getVendor())) metaHits++;
                }

                if (expectedFieldsRoot != null && expectedFieldsRoot.has(ip)) {
                    JSONObject fields = expectedFieldsRoot.getJSONObject(ip);
                    Iterator<String> keys = fields.keys();
                    while (keys.hasNext()) {
                        String key = keys.next();
                        String expected = fields.getString(key);
                        String actual = extractDeviceField(got, key);
                        metaChecks++;
                        if (matches(expected, actual)) {
                            metaHits++;
                        } else {
                            failures.put("Field mismatch " + key + " on " + ip + ": expected '" + expected + "', got '" + actual + "'");
                        }
                    }
                }
            }

            if (mustNotFindArr != null) {
                for (int i = 0; i < mustNotFindArr.length(); i++) {
                    String forbiddenIp = mustNotFindArr.getString(i);
                    if (foundByIp.containsKey(forbiddenIp)) {
                        unexpectedIps.put(forbiddenIp);
                        failures.put("Unexpected IP found: " + forbiddenIp);
                    }
                }
            }

            res.put("foundCount", foundCount);
            res.put("expectedCount", mustFindArr.length());
            res.put("missingIps", missingIps);
            res.put("unexpectedIps", unexpectedIps);
            res.put("portsFound", portsFound);
            res.put("portsExpected", portsExpected);
            res.put("metaHits", metaHits);
            res.put("metaChecks", metaChecks);
            res.put("passed", failures.length() == 0);
            return res;
        } finally {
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
            }
        }
    }

    private void launchMainActivity(Context targetContext) {
        Intent launch = new Intent(targetContext, MainActivity.class);
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        targetContext.startActivity(launch);
    }

    private boolean isMetaPresent(JSONObject gt, String key) {
        return gt.has(key) && !gt.isNull(key) && !gt.optString(key, "").isEmpty();
    }

    private int countExpectedMeta(JSONObject gt) {
        int c = 0;
        if (isMetaPresent(gt, "expected_hostname")) c++;
        if (isMetaPresent(gt, "expected_os")) c++;
        if (isMetaPresent(gt, "expected_model")) c++;
        if (isMetaPresent(gt, "expected_vendor")) c++;
        return c;
    }

    private boolean checkMetaField(JSONObject gt, String key, String actual, String ip, JSONArray failures, boolean ignore) {
        if (!isMetaPresent(gt, key)) {
            return false;
        }
        String expected = gt.optString(key);
        if (!matches(expected, actual)) {
            failures.put("Metadata mismatch " + key + " on " + ip + ": expected '" + expected + "', got '" + actual + "'");
        }
        return true;
    }

    private boolean matches(String expected, String actual) {
        if (expected == null || expected.isEmpty()) return true;
        if (actual == null || actual.isEmpty()) return false;
        return actual.toLowerCase(Locale.ROOT).contains(expected.toLowerCase(Locale.ROOT));
    }

    private String pvValue(DeviceInfo.PriorityValue pv) {
        return pv != null ? pv.getValue() : null;
    }

    private String extractDeviceField(DeviceInfo device, String key) {
        switch (key) {
            case "hostname":
                return pvValue(device.getHostname());
            case "os":
                return pvValue(device.getOs());
            case "model":
                return pvValue(device.getModel());
            case "vendor":
                return device.getVendor();
            case "mac":
                return device.getMac();
            default:
                return device.getExtraDetails().get(key);
        }
    }

    private String readAsset(Context context, String path) throws Exception {
        try (InputStream is = context.getAssets().open(path);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            return baos.toString(StandardCharsets.UTF_8.name());
        }
    }

    private void writeReport(Context targetContext, JSONObject report) {
        File outFile = new File(targetContext.getFilesDir(), REPORT_FILE_NAME);
        try (FileOutputStream fos = new FileOutputStream(outFile)) {
            fos.write(report.toString(2).getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }

        // Emit compact JSON via logcat so the host script can extract it even after
        // connectedDebugAndroidTest uninstalls the app package.
        String compact = report.toString();
        Log.i(REPORT_LOG_TAG, "BEGIN");
        for (int i = 0; i < compact.length(); i += REPORT_CHUNK_SIZE) {
            int end = Math.min(i + REPORT_CHUNK_SIZE, compact.length());
            Log.i(REPORT_LOG_TAG, "CHUNK:" + compact.substring(i, end));
        }
        Log.i(REPORT_LOG_TAG, "END");
    }
}
