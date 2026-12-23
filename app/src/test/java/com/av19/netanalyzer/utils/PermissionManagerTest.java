package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.Manifest;
import android.content.Context;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.util.Arrays;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
public class PermissionManagerTest {

    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        context.getSharedPreferences("app_preferences", Context.MODE_PRIVATE)
                .edit().clear().commit();
    }

    @Test
    public void getRequiredRuntimePermissions_android8To12_returnsLocationOnly() {
        List<String> expected = Arrays.asList(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
        );
        assertEquals(expected, PermissionManager.getRequiredRuntimePermissions(26, 36));
        assertEquals(expected, PermissionManager.getRequiredRuntimePermissions(32, 36));
    }

    @Test
    public void getRequiredRuntimePermissions_android13To16_includesNearbyAndNotifications() {
        List<String> expected = Arrays.asList(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION,
                Manifest.permission.NEARBY_WIFI_DEVICES,
                Manifest.permission.POST_NOTIFICATIONS
        );
        assertEquals(expected, PermissionManager.getRequiredRuntimePermissions(33, 36));
        assertEquals(expected, PermissionManager.getRequiredRuntimePermissions(36, 36));
    }

    @Test
    public void getRequiredRuntimePermissions_android17Targeting36_includesLocalNetworkPermission() {
        List<String> perms = PermissionManager.getRequiredRuntimePermissions(37, 36);
        assertTrue(perms.contains(Manifest.permission.NEARBY_WIFI_DEVICES));
        assertTrue(perms.contains(Manifest.permission.POST_NOTIFICATIONS));
        assertTrue(perms.contains(PermissionManager.PERMISSION_ACCESS_LOCAL_NETWORK));
    }

    @Test
    public void getRequiredRuntimePermissions_android17Targeting37_includesLocalNetworkPermission() {
        List<String> perms = PermissionManager.getRequiredRuntimePermissions(37, 37);
        assertTrue(perms.contains(Manifest.permission.ACCESS_FINE_LOCATION));
        assertTrue(perms.contains(Manifest.permission.ACCESS_COARSE_LOCATION));
        assertTrue(perms.contains(Manifest.permission.NEARBY_WIFI_DEVICES));
        assertTrue(perms.contains(Manifest.permission.POST_NOTIFICATIONS));
        assertTrue(perms.contains(PermissionManager.PERMISSION_ACCESS_LOCAL_NETWORK));
    }

    @Test
    public void requiresLocalNetworkRuntimePermission_checksSdkInt() {
        assertFalse(PermissionManager.requiresLocalNetworkRuntimePermission(36, 36));
        assertFalse(PermissionManager.requiresLocalNetworkRuntimePermission(36, 37));
        assertTrue(PermissionManager.requiresLocalNetworkRuntimePermission(37, 36));
        assertTrue(PermissionManager.requiresLocalNetworkRuntimePermission(37, 37));
        assertTrue(PermissionManager.requiresLocalNetworkRuntimePermission(38, 37));
    }

    @Test
    public void onboardingCompleted_persistsInPreferences() {
        assertFalse(PermissionManager.hasCompletedOnboarding(context));
        PermissionManager.setOnboardingCompleted(context, true);
        assertTrue(PermissionManager.hasCompletedOnboarding(context));
        PermissionManager.setOnboardingCompleted(context, false);
        assertFalse(PermissionManager.hasCompletedOnboarding(context));
    }
}
