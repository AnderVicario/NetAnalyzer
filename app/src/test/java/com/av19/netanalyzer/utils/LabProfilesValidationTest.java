package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
public class LabProfilesValidationTest {

    private PreferencesManager preferencesManager;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        context.getSharedPreferences("app_preferences", Context.MODE_PRIVATE)
                .edit().clear().commit();
        preferencesManager = new PreferencesManager(context);
    }

    @Test
    public void allLabProfiles_areValidAndImportable() throws Exception {
        File profilesDir = resolveProfilesDir();
        assertTrue("Profiles directory not found: " + profilesDir.getAbsolutePath(), profilesDir.isDirectory());

        File expectationsFile = new File(profilesDir, "expectations.json");
        assertTrue("expectations.json not found", expectationsFile.isFile());

        String expectationsRaw = readFile(expectationsFile);
        JSONObject expectations = new JSONObject(expectationsRaw);
        JSONArray profiles = expectations.getJSONArray("profiles");
        assertTrue("expectations.json must define at least one profile", profiles.length() > 0);

        for (int i = 0; i < profiles.length(); i++) {
            JSONObject entry = profiles.getJSONObject(i);
            String name = entry.getString("name");
            File profileFile = new File(profilesDir, name + ".json");
            assertTrue("Missing profile file: " + profileFile.getName(), profileFile.isFile());

            String json = readFile(profileFile);
            JSONObject parsed = new JSONObject(json);

            boolean imported = preferencesManager.importAdvancedSettings(json);
            assertTrue("Profile failed importAdvancedSettings: " + name, imported);

            JSONArray expectedMethodsArr = parsed.getJSONArray("active_methods");
            List<String> expectedMethods = new ArrayList<>();
            for (int j = 0; j < expectedMethodsArr.length(); j++) {
                expectedMethods.add(expectedMethodsArr.getString(j));
            }
            assertFalse("Profile active_methods empty: " + name, expectedMethods.isEmpty());
            assertEquals("active_methods mismatch for " + name, expectedMethods, preferencesManager.getActiveMethods());
            assertEquals("scan_level mismatch for " + name, parsed.getString("scan_level"), preferencesManager.getScanLevel());
        }
    }

    private File resolveProfilesDir() {
        File fromModule = new File("../docker-lab/profiles");
        if (fromModule.isDirectory()) {
            return fromModule;
        }
        return new File("docker-lab/profiles");
    }

    private String readFile(File file) throws Exception {
        byte[] bytes = Files.readAllBytes(file.toPath());
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
