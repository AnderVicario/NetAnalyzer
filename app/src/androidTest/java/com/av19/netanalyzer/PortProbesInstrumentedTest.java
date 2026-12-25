package com.av19.netanalyzer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.av19.netanalyzer.probe.HttpHeadersProbe;
import com.av19.netanalyzer.probe.PortProbe;
import com.av19.netanalyzer.probe.PortProbeRegistry;
import com.av19.netanalyzer.probe.PortProbeResult;
import com.av19.netanalyzer.probe.SshAuthMethodsProbe;
import com.av19.netanalyzer.probe.TelnetProbe;
import com.av19.netanalyzer.ui.main.MainActivity;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

@RunWith(AndroidJUnit4.class)
public class PortProbesInstrumentedTest {

    @Test
    public void verifyHttpSshAndTelnetProbesAgainstDockerLab() throws Exception {
        Context testContext = InstrumentationRegistry.getInstrumentation().getContext();
        Context targetContext = InstrumentationRegistry.getInstrumentation().getTargetContext();

        try {
            InstrumentationRegistry.getInstrumentation()
                    .getUiAutomation()
                    .grantRuntimePermission(
                            targetContext.getPackageName(),
                            "android.permission.ACCESS_LOCAL_NETWORK"
                    );
        } catch (Throwable ignored) {
        }

        Intent launch = new Intent(targetContext, MainActivity.class);
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        targetContext.startActivity(launch);
        Thread.sleep(1500);

        JSONObject groundTruth = new JSONObject(readAsset(testContext, "lab/ground_truth.json"));
        JSONArray devices = groundTruth.getJSONArray("devices");

        int httpChecked = 0;
        int sshChecked = 0;
        int telnetChecked = 0;

        for (int i = 0; i < devices.length(); i++) {
            JSONObject d = devices.getJSONObject(i);
            String name = d.getString("name");
            String ip = d.getString("ip");

            int warmupPort = findWarmupPort(d);
            if (warmupPort > 0) {
                warmUpTcp(ip, warmupPort);
            }

            if (d.has("http_probes")) {
                JSONArray httpProbes = d.getJSONArray("http_probes");
                for (int j = 0; j < httpProbes.length(); j++) {
                    JSONObject cfg = httpProbes.getJSONObject(j);
                    int port = cfg.getInt("port");
                    String service = cfg.optString("service", "HTTP");
                    String path = cfg.optString("path", "/");

                    PortProbe probe = PortProbeRegistry.findProbe(port, service);
                    assertNotNull("No HTTP probe registered for " + name + ":" + port, probe);
                    assertEquals(HttpHeadersProbe.PROBE_ID, probe.getId());

                    PortProbeResult result = probe.probe(ip, port, service, path);
                    assertTrue(
                            "HTTP probe failed on " + name + " " + ip + ":" + port + path + ": " + result.errorMessage,
                            result.success
                    );
                    assertEquals(name + ":" + port + " scheme", cfg.getString("expected_scheme"), result.scheme);
                    assertEquals(name + ":" + port + " method", cfg.getString("expected_method"), result.methodUsed);
                    assertEquals(
                            name + ":" + port + " status",
                            Integer.valueOf(cfg.getInt("expected_status")),
                            result.statusCode
                    );

                    String output = result.formatOutput();
                    String outputLower = output.toLowerCase(Locale.ROOT);
                    if (cfg.has("expected_server")) {
                        String expSrv = cfg.getString("expected_server");
                        assertTrue(
                                name + ":" + port + " missing server '" + expSrv + "' in:\n" + output,
                                outputLower.contains(expSrv.toLowerCase(Locale.ROOT))
                        );
                    }
                    if (cfg.has("expected_location")) {
                        String expLoc = cfg.getString("expected_location");
                        assertTrue(
                                name + ":" + port + " missing location '" + expLoc + "' in:\n" + output,
                                outputLower.contains(expLoc.toLowerCase(Locale.ROOT))
                        );
                    }
                    if (cfg.optBoolean("expect_tls_cert", false)) {
                        assertNotNull(name + ":" + port + " expected TLS cert summary", result.summary);
                        assertFalse(result.summary.trim().isEmpty());
                    }
                    httpChecked++;
                }
            }

            if (d.has("ssh_probe")) {
                JSONObject cfg = d.getJSONObject("ssh_probe");
                int port = cfg.getInt("port");
                PortProbe probe = PortProbeRegistry.findProbe(port, "SSH");
                assertNotNull("No SSH probe registered for " + name + ":" + port, probe);
                assertEquals(SshAuthMethodsProbe.PROBE_ID, probe.getId());

                PortProbeResult result = probe.probe(ip, port, "SSH", null);
                assertTrue(
                        "SSH probe failed on " + name + " " + ip + ":" + port + ": " + result.errorMessage,
                        result.success
                );
                assertNotNull(name + " expected SSH host key summary", result.summary);

                String output = result.formatOutput();
                String outputLower = output.toLowerCase(Locale.ROOT);
                JSONArray expectedMethods = cfg.getJSONArray("expected_methods");
                for (int m = 0; m < expectedMethods.length(); m++) {
                    String method = expectedMethods.getString(m);
                    assertTrue(
                            name + " missing SSH auth method '" + method + "' in:\n" + output,
                            outputLower.contains("- " + method.toLowerCase(Locale.ROOT))
                    );
                }
                JSONArray forbiddenMethods = cfg.optJSONArray("forbidden_methods");
                if (forbiddenMethods != null) {
                    for (int m = 0; m < forbiddenMethods.length(); m++) {
                        String method = forbiddenMethods.getString(m);
                        assertFalse(
                                name + " unexpectedly allowed SSH method '" + method + "' in:\n" + output,
                                outputLower.contains("- " + method.toLowerCase(Locale.ROOT))
                        );
                    }
                }
                if (!cfg.isNull("expected_banner")) {
                    String expBanner = cfg.getString("expected_banner");
                    assertTrue(
                            name + " missing SSH banner '" + expBanner + "' in:\n" + output,
                            output.contains(expBanner)
                    );
                }
                sshChecked++;
            }

            if (d.has("telnet_probe")) {
                JSONObject cfg = d.getJSONObject("telnet_probe");
                int port = cfg.getInt("port");
                PortProbe probe = PortProbeRegistry.findProbe(port, "TELNET");
                assertNotNull("No Telnet probe registered for " + name + ":" + port, probe);
                assertEquals(TelnetProbe.PROBE_ID, probe.getId());

                PortProbeResult result = probe.probe(ip, port, "TELNET", null);
                assertTrue(
                        "Telnet probe failed on " + name + " " + ip + ":" + port + ": " + result.errorMessage,
                        result.success
                );
                assertEquals(name + " telnet badge", cfg.getString("expected_badge"), result.methodUsed);
                assertNotNull(name + " expected telnet summary", result.summary);

                String output = result.formatOutput();
                JSONArray expOut = cfg.getJSONArray("expected_output_contains");
                for (int k = 0; k < expOut.length(); k++) {
                    String token = expOut.getString(k);
                    assertTrue(
                            name + " missing output token '" + token + "' in:\n" + output,
                            output.contains(token)
                    );
                }
                JSONArray expSummary = cfg.getJSONArray("expected_summary_contains");
                for (int k = 0; k < expSummary.length(); k++) {
                    String token = expSummary.getString(k);
                    assertTrue(
                            name + " missing summary token '" + token + "' in:\n" + result.summary,
                            result.summary.contains(token)
                    );
                }
                telnetChecked++;
            }
        }

        // Custom HTTP path test against linux-nas:5000/description.xml
        PortProbeResult customHttp = new HttpHeadersProbe().probe("192.168.0.225", 5000, "HTTP", "/description.xml");
        assertTrue("Custom HTTP path failed: " + customHttp.errorMessage, customHttp.success);
        assertEquals(Integer.valueOf(200), customHttp.statusCode);
        assertTrue(customHttp.formatOutput().toLowerCase(Locale.ROOT).contains("text/xml"));

        // Custom Telnet command test against smart-tv:23 (Denon AVR)
        PortProbeResult customTelnet = new TelnetProbe().probe("192.168.0.224", 23, "TELNET", "MV?");
        assertTrue("Custom Telnet command failed: " + customTelnet.errorMessage, customTelnet.success);
        assertTrue(customTelnet.formatOutput().contains("Command sent: MV?"));
        assertTrue(customTelnet.formatOutput().contains("MV575"));

        assertTrue("Expected at least 1 HTTP probe check", httpChecked >= 1);
        assertTrue("Expected at least 1 SSH probe check", sshChecked >= 1);
        assertTrue("Expected at least 1 Telnet probe check", telnetChecked >= 1);
    }

    private static int findWarmupPort(JSONObject device) {
        JSONArray httpProbes = device.optJSONArray("http_probes");
        if (httpProbes != null && httpProbes.length() > 0) {
            JSONObject first = httpProbes.optJSONObject(0);
            if (first != null) {
                return first.optInt("port", -1);
            }
        }
        JSONObject sshProbe = device.optJSONObject("ssh_probe");
        if (sshProbe != null) {
            return sshProbe.optInt("port", -1);
        }
        JSONObject telnetProbe = device.optJSONObject("telnet_probe");
        if (telnetProbe != null) {
            return telnetProbe.optInt("port", -1);
        }
        return -1;
    }

    private static void warmUpTcp(String ip, int port) {
        for (int attempt = 0; attempt < 3; attempt++) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(ip, port), 2000);
                return;
            } catch (Exception ignored) {
            }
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
}
