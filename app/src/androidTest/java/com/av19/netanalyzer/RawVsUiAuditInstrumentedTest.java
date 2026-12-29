package com.av19.netanalyzer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.lifecycle.Observer;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.service.ScanService;
import com.av19.netanalyzer.ui.devices.DeviceAdapter;
import com.av19.netanalyzer.ui.devices.DeviceUiModel;
import com.av19.netanalyzer.ui.main.MainActivity;
import com.av19.netanalyzer.utils.PreferencesManager;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(AndroidJUnit4.class)
public class RawVsUiAuditInstrumentedTest {

    private static final String LOG_TAG = "RAW_VS_UI_AUDIT";
    private static final int CHUNK_SIZE = 2000;

    @Test
    public void runFullScanAndAuditRawVsJavaUiObjects() throws Exception {
        Context targetContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String pkg = targetContext.getPackageName();
        String[] perms = {
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.NEARBY_WIFI_DEVICES",
                "android.permission.ACCESS_LOCAL_NETWORK"
        };
        for (String p : perms) {
            try {
                InstrumentationRegistry.getInstrumentation().getUiAutomation().grantRuntimePermission(pkg, p);
            } catch (Throwable ignored) {
            }
        }
        PreferencesManager pm = new PreferencesManager(targetContext);
        pm.setScanLevel("100");
        pm.setActiveMethods(Arrays.asList("TCP", "ICMP", "MDNS", "SSDP", "NETBIOS", "WSD", "SNMP", "RDNS"));

        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            Thread.sleep(1000);

            Handler mainHandler = new Handler(Looper.getMainLooper());
            ScanRepository repo = ScanRepository.getInstance();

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
                if (state.getStatus() == ScanState.Status.COMPLETED || state.getStatus() == ScanState.Status.ERROR) {
                    finalStateRef.set(state);
                    scanLatch.countDown();
                }
            };

            CountDownLatch obsLatch = new CountDownLatch(1);
            mainHandler.post(() -> {
                repo.getScanState().observeForever(observer);
                obsLatch.countDown();
            });
            obsLatch.await(5, TimeUnit.SECONDS);

            ProManager proManager = ProManager.getInstance(targetContext);
            Boolean previousProOverride = proManager.getDebugProOverride();
            proManager.setDebugProOverride(Boolean.TRUE);

            long startMs = System.currentTimeMillis();
            try {
                Intent intent = new Intent(targetContext, ScanService.class);
                intent.putExtra("SCAN_LEVEL", "100");
                intent.putExtra("SCAN_METHOD", "TCP,ICMP,MDNS,SSDP,NETBIOS,WSD,SNMP,RDNS");
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    targetContext.startForegroundService(intent);
                } else {
                    targetContext.startService(intent);
                }

                assertTrue("Scan timed out", scanLatch.await(120, TimeUnit.SECONDS));
            } finally {
                proManager.setDebugProOverride(previousProOverride);
                CountDownLatch rmLatch = new CountDownLatch(1);
                mainHandler.post(() -> {
                    repo.getScanState().removeObserver(observer);
                    rmLatch.countDown();
                });
                rmLatch.await(5, TimeUnit.SECONDS);
            }

            long durationSec = Math.round((System.currentTimeMillis() - startMs) / 1000.0);
            ScanState finalState = finalStateRef.get();
            assertNotNull("Final state is null", finalState);
            assertEquals("Scan ended in error: " + finalState.getErrorMessage(),
                    ScanState.Status.COMPLETED, finalState.getStatus());

            List<DeviceInfo> repoDevices = finalState.getDevices();
            assertNotNull(repoDevices);
            assertTrue("Expected at least 10 devices, got " + repoDevices.size(), repoDevices.size() >= 10);

            List<ScanRecord> history = pm.getScanHistory();
            assertFalse("Scan history is empty", history.isEmpty());
            ScanRecord latestRecord = history.get(0);
            assertEquals("Repository vs persisted history count mismatch",
                    repoDevices.size(), latestRecord.getDevices().size());

            // Audit live Java UI objects inside themed MainActivity
            AtomicReference<JSONObject> reportRef = new AtomicReference<>();
            AtomicReference<Throwable> errorRef = new AtomicReference<>();
            CountDownLatch uiLatch = new CountDownLatch(1);

            scenario.onActivity(activity -> {
                try {
                    JSONObject report = auditUiObjects(activity, repoDevices, durationSec, latestRecord);
                    reportRef.set(report);
                } catch (Throwable t) {
                    errorRef.set(t);
                } finally {
                    uiLatch.countDown();
                }
            });
            assertTrue("UI audit timed out", uiLatch.await(15, TimeUnit.SECONDS));
            if (errorRef.get() != null) {
                if (errorRef.get() instanceof AssertionError) throw (AssertionError) errorRef.get();
                throw new RuntimeException(errorRef.get());
            }

            JSONObject report = reportRef.get();
            emitReport(report);

            JSONArray failures = report.getJSONArray("auditFailures");
            assertTrue("Raw vs UI audit failures: " + failures.toString(), failures.length() == 0);
        }
    }

    private JSONObject auditUiObjects(
            Activity activity,
            List<DeviceInfo> repoDevices,
            long durationSec,
            ScanRecord latestRecord
    ) throws Exception {
        RecyclerView rv = new RecyclerView(activity);
        LinearLayoutManager lm = new LinearLayoutManager(activity);
        rv.setLayoutManager(lm);
        rv.setItemAnimator(null);
        ViewGroup contentRoot = activity.findViewById(android.R.id.content);
        contentRoot.addView(rv, new ViewGroup.LayoutParams(1080, 2000));

        DeviceAdapter adapter = new DeviceAdapter(new ArrayList<>());
        AtomicInteger lastExpandedPos = new AtomicInteger(-1);
        adapter.setOnDeviceExpandListener(lastExpandedPos::set);
        rv.setAdapter(adapter);
        adapter.updateDevices(repoDevices);

        int widthSpec = View.MeasureSpec.makeMeasureSpec(1080, View.MeasureSpec.EXACTLY);
        int heightSpec = View.MeasureSpec.makeMeasureSpec(2000, View.MeasureSpec.EXACTLY);
        rv.measure(widthSpec, heightSpec);
        rv.layout(0, 0, 1080, 2000);

        JSONObject report = new JSONObject();
        report.put("durationSec", durationSec);
        report.put("repoDeviceCount", repoDevices.size());
        report.put("historyDeviceCount", latestRecord.getDeviceCount());

        JSONArray devicesJson = new JSONArray();
        JSONArray failures = new JSONArray();
        Map<String, JSONObject> byIp = new HashMap<>();

        try {
            for (int pos = 0; pos < adapter.getItemCount(); pos++) {
                DeviceUiModel uiModel = adapter.getUiModelForPosition(activity, pos);
                assertNotNull("DeviceUiModel null at pos " + pos, uiModel);

                lm.scrollToPositionWithOffset(pos, 0);
                rv.measure(widthSpec, heightSpec);
                rv.layout(0, 0, 1080, 2000);

                DeviceAdapter.DeviceViewHolder vh = (DeviceAdapter.DeviceViewHolder) rv.findViewHolderForAdapterPosition(pos);
                assertNotNull("ViewHolder null at pos " + pos, vh);

            TextView titleTv = vh.itemView.findViewById(R.id.titleTextView);
            TextView subtitleTv = vh.itemView.findViewById(R.id.subtitleTextView);
            TextView tagTv = vh.itemView.findViewById(R.id.device_tag);
            ImageView chevronIv = vh.itemView.findViewById(R.id.accessoryImageView);
            LinearLayout buttonPanel = vh.itemView.findViewById(R.id.buttonPanel);
            LinearLayout detailsPanel = vh.itemView.findViewById(R.id.details_panel);
            ViewGroup expandedBadges = vh.itemView.findViewById(R.id.expanded_badges_container);
            ViewGroup servicesGroup = vh.itemView.findViewById(R.id.services_chip_group);
            ViewGroup portsGroup = vh.itemView.findViewById(R.id.ports_chip_group);
            TextView portsNone = vh.itemView.findViewById(R.id.ports_none_text);
            View technicalSection = vh.itemView.findViewById(R.id.technical_section);
            LinearLayout technicalToggle = vh.itemView.findViewById(R.id.technical_toggle_row);
            TextView technicalLabel = vh.itemView.findViewById(R.id.technical_toggle_label);
            ImageView technicalChevron = vh.itemView.findViewById(R.id.technical_chevron);
            LinearLayout technicalContainer = vh.itemView.findViewById(R.id.technical_details_container);

            // Collapsed invariants
            if (uiModel.headerBadge == DeviceUiModel.HeaderBadge.NONE && tagTv.getVisibility() != View.GONE) {
                failures.put(uiModel.ip + ": expected device_tag GONE for normal device, got visibility=" + tagTv.getVisibility());
            }
            if (uiModel.headerBadge != DeviceUiModel.HeaderBadge.NONE && tagTv.getVisibility() != View.VISIBLE) {
                failures.put(uiModel.ip + ": expected device_tag VISIBLE for role " + uiModel.headerBadge);
            }
            if (titleTv.getText().toString().contains("Linux / Android")) {
                failures.put(uiModel.ip + ": generic TTL OS leaked into collapsed title: " + titleTv.getText());
            }
            if (detailsPanel.getVisibility() != View.GONE) {
                failures.put(uiModel.ip + ": details_panel should start GONE");
            }
            if (!uiModel.technicalRows.isEmpty() && technicalContainer.getVisibility() != View.GONE) {
                failures.put(uiModel.ip + ": technical_details_container should start GONE");
            }
            if (chevronIv.getRotation() != 0f) {
                failures.put(uiModel.ip + ": chevron should start at 0 deg");
            }

            // Simulate main click -> verify listener & detailsPanel visibility
            lastExpandedPos.set(-1);
            buttonPanel.performClick();
            boolean expandCallbackFired = lastExpandedPos.get() == pos;
            boolean detailsVisibleAfterClick = detailsPanel.getVisibility() == View.VISIBLE;
            if (!expandCallbackFired) {
                failures.put(uiModel.ip + ": OnDeviceExpandListener did not fire with pos=" + pos + " (got " + lastExpandedPos.get() + ")");
            }
            if (!detailsVisibleAfterClick) {
                failures.put(uiModel.ip + ": details_panel did not become VISIBLE on click");
            }

            // Simulate nested technical details click if present
            boolean techToggledOpen = false;
            boolean techToggledClosed = false;
            if (technicalSection.getVisibility() == View.VISIBLE) {
                technicalToggle.performClick();
                techToggledOpen = technicalContainer.getVisibility() == View.VISIBLE;
                technicalToggle.performClick();
                techToggledClosed = technicalContainer.getVisibility() == View.GONE;
                if (!techToggledOpen || !techToggledClosed) {
                    failures.put(uiModel.ip + ": technical toggle failed open=" + techToggledOpen + " closed=" + techToggledClosed);
                }
            }

            // Match raw DeviceInfo
            DeviceInfo raw = findByIp(repoDevices, uiModel.ip);
            JSONObject d = new JSONObject();
            d.put("ip", uiModel.ip);
            d.put("raw_hostname", raw != null && raw.getHostname() != null ? raw.getHostname().getValue() : JSONObject.NULL);
            d.put("raw_mac", raw != null && raw.getMac() != null ? raw.getMac() : JSONObject.NULL);
            d.put("raw_mac_priority", raw != null ? raw.getMacPriority() : -1);
            d.put("raw_vendor", raw != null && raw.getVendor() != null ? raw.getVendor() : JSONObject.NULL);
            d.put("raw_os", raw != null && raw.getOs() != null ? raw.getOs().getValue() : JSONObject.NULL);
            d.put("raw_os_priority", raw != null && raw.getOs() != null ? raw.getOs().getPriority() : JSONObject.NULL);
            d.put("raw_model", raw != null && raw.getModel() != null ? raw.getModel().getValue() : JSONObject.NULL);
            d.put("raw_ttl", raw != null && raw.getTtl() != null ? raw.getTtl() : JSONObject.NULL);
            d.put("raw_isCurrent", raw != null && Boolean.TRUE.equals(raw.getIsCurrent()));
            d.put("raw_isGateway", raw != null && Boolean.TRUE.equals(raw.getIsGateway()));
            d.put("raw_isDNS", raw != null && Boolean.TRUE.equals(raw.getIsDNS()));
            d.put("raw_ports", raw != null && raw.getOpenPorts() != null ? new JSONArray(raw.getOpenPorts()) : new JSONArray());
            d.put("raw_extra_keys", raw != null && raw.getExtraDetails() != null ? new JSONArray(raw.getExtraDetails().keySet()) : new JSONArray());
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("ssdp_services")) {
                d.put("raw_ssdp_services", raw.getExtraDetails().get("ssdp_services"));
            }
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("WSD_SCOPES")) {
                d.put("raw_wsd_scopes", raw.getExtraDetails().get("WSD_SCOPES"));
            }
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("device_type")) {
                d.put("raw_device_type", raw.getExtraDetails().get("device_type"));
            }
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("udn")) {
                d.put("raw_udn", raw.getExtraDetails().get("udn"));
            }
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("USN")) {
                d.put("raw_usn", raw.getExtraDetails().get("USN"));
            }
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("LOCATION")) {
                d.put("raw_location", raw.getExtraDetails().get("LOCATION"));
            }

            d.put("ui_title", titleTv.getText().toString());
            d.put("ui_subtitle", subtitleTv.getText().toString());
            d.put("ui_headerBadge", uiModel.headerBadge.name());
            d.put("ui_tagVisibility", tagTv.getVisibility() == View.VISIBLE ? "VISIBLE" : "GONE");
            d.put("ui_tagText", tagTv.getText().toString());
            d.put("ui_icon", uiModel.icon.name());
            d.put("ui_expandedRoles", childTexts(expandedBadges));
            d.put("ui_services", childTexts(servicesGroup));
            d.put("ui_ports", portsGroup.getVisibility() == View.VISIBLE ? childTexts(portsGroup) : portsNone.getText().toString());
            d.put("ui_technicalCount", uiModel.technicalRows.size());
            d.put("ui_technicalLabel", technicalLabel.getText().toString());
            d.put("ui_techToggleOk", technicalSection.getVisibility() != View.VISIBLE || (techToggledOpen && techToggledClosed));
            d.put("ui_expandCallbackFired", expandCallbackFired);

            // Check no UNKNOWN port text in UI
            String portsText = d.get("ui_ports").toString().toUpperCase(Locale.ROOT);
            if (portsText.contains("UNKNOWN")) {
                failures.put(uiModel.ip + ": port chip contains UNKNOWN: " + portsText);
            }
            // Check no redundant extraDetails.mac
            if (raw != null && raw.getExtraDetails() != null && raw.getExtraDetails().containsKey("mac")) {
                failures.put(uiModel.ip + ": redundant extraDetails.mac present");
            }
            // Check no %20 in WSD_SCOPES
            if (raw != null && raw.getExtraDetails() != null) {
                String scopes = raw.getExtraDetails().get("WSD_SCOPES");
                if (scopes != null && scopes.contains("%20")) {
                    failures.put(uiModel.ip + ": undecoded %20 in WSD_SCOPES: " + scopes);
                }
            }

            // Specific targeted assertions from our previous scan audit
            String ip = uiModel.ip;
            if ("192.168.0.1".equals(ip)) {
                if (raw == null || !Boolean.TRUE.equals(raw.getIsGateway())) {
                    failures.put("192.168.0.1: expected isGateway=true");
                }
                if (raw != null && raw.getExtraDetails() != null) {
                    String ssdp = raw.getExtraDetails().get("ssdp_services");
                    if (ssdp != null && ssdp.toLowerCase(Locale.ROOT).contains("wfawlanconfig")
                            && ssdp.split("WFAWLANConfig", -1).length - 1 > 1) {
                        failures.put("192.168.0.1: duplicate WFAWLANConfig in ssdp_services: " + ssdp);
                    }
                }
            } else if ("192.168.0.23".equals(ip)) {
                if (uiModel.icon != DeviceUiModel.DeviceIcon.TABLET) {
                    failures.put("192.168.0.23 (iPad): expected TABLET icon, got " + uiModel.icon);
                }
            } else if ("192.168.0.224".equals(ip) && raw != null && raw.getOpenPorts() != null) {
                if (raw.getOpenPorts().contains(80)) {
                    failures.put("192.168.0.224 (smart-tv): phantom port 80 still present!");
                }
            } else if ("192.168.0.228".equals(ip) && raw != null && raw.getOpenPorts() != null) {
                if (raw.getOpenPorts().contains(41234)) {
                    failures.put("192.168.0.228 (android-phone): phantom port 41234 still present!");
                }
            } else if ("192.168.0.230".equals(ip) && raw != null && raw.getOpenPorts() != null) {
                if (raw.getOpenPorts().contains(49152)) {
                    failures.put("192.168.0.230 (apple-iphone): phantom port 49152 still present!");
                }
            } else if ("192.168.0.225".equals(ip) && raw != null && raw.getExtraDetails() != null) {
                String ssdp = raw.getExtraDetails().get("ssdp_services");
                if (ssdp != null && ssdp.split("ContentDirectory", -1).length - 1 > 1) {
                    failures.put("192.168.0.225 (linux-nas): duplicate ContentDirectory in ssdp_services: " + ssdp);
                }
            } else if ("192.168.0.223".equals(ip) && raw != null) {
                if (raw.getOs() != null && raw.getOs().getPriority() < 0) {
                    failures.put("192.168.0.223 (wsd-printer): generic TTL OS should be suppressed on printer");
                }
            }

            // Note: also check technicalChevron rotation reset
            if (technicalSection.getVisibility() == View.VISIBLE && technicalChevron.getRotation() < 0) {
                failures.put(uiModel.ip + ": invalid technicalChevron rotation");
            }

            // Collapse back before moving on to keep layout clean
            buttonPanel.performClick();

            devicesJson.put(d);
            byIp.put(ip, d);
        }
        } finally {
            contentRoot.removeView(rv);
        }

        // Verify all 10 Docker lab devices were discovered
        List<String> labIps = Arrays.asList(
                "192.168.0.221", "192.168.0.222", "192.168.0.223", "192.168.0.224", "192.168.0.225",
                "192.168.0.226", "192.168.0.227", "192.168.0.228", "192.168.0.230", "192.168.0.231"
        );
        for (String labIp : labIps) {
            if (!byIp.containsKey(labIp)) {
                failures.put("Missing lab device: " + labIp);
            }
        }

        report.put("devices", devicesJson);
        report.put("auditFailures", failures);
        return report;
    }

    private static DeviceInfo findByIp(List<DeviceInfo> list, String ip) {
        if (ip == null) return null;
        for (DeviceInfo d : list) {
            if (ip.equals(d.getIp())) return d;
        }
        return null;
    }

    private static JSONArray childTexts(ViewGroup group) {
        JSONArray arr = new JSONArray();
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child instanceof TextView) {
                arr.put(((TextView) child).getText().toString());
            }
        }
        return arr;
    }

    private static void emitReport(JSONObject report) {
        String compact = report.toString();
        Log.i(LOG_TAG, "BEGIN");
        for (int i = 0; i < compact.length(); i += CHUNK_SIZE) {
            int end = Math.min(i + CHUNK_SIZE, compact.length());
            Log.i(LOG_TAG, "CHUNK:" + compact.substring(i, end));
        }
        Log.i(LOG_TAG, "END");
    }
}
