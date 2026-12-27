package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.Manifest;
import android.app.AppOpsManager;
import android.app.Application;
import android.content.Context;
import android.os.Process;
import android.system.ErrnoException;
import android.system.OsConstants;

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;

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
    public void getRequiredRuntimePermissions_android17Targeting36_excludesLocalNetworkPermission() {
        List<String> perms = PermissionManager.getRequiredRuntimePermissions(37, 36);
        assertTrue(perms.contains(Manifest.permission.NEARBY_WIFI_DEVICES));
        assertTrue(perms.contains(Manifest.permission.POST_NOTIFICATIONS));
        assertFalse(perms.contains(Manifest.permission.ACCESS_LOCAL_NETWORK));
    }

    @Test
    public void getRequiredRuntimePermissions_android17Targeting37_includesLocalNetworkPermission() {
        List<String> perms = PermissionManager.getRequiredRuntimePermissions(37, 37);
        assertTrue(perms.contains(Manifest.permission.ACCESS_FINE_LOCATION));
        assertTrue(perms.contains(Manifest.permission.ACCESS_COARSE_LOCATION));
        assertTrue(perms.contains(Manifest.permission.NEARBY_WIFI_DEVICES));
        assertTrue(perms.contains(Manifest.permission.POST_NOTIFICATIONS));
        assertTrue(perms.contains(Manifest.permission.ACCESS_LOCAL_NETWORK));
    }

    @Test
    public void requiresLocalNetworkRuntimePermission_requiresBothSdkAndTarget37() {
        assertFalse(PermissionManager.requiresLocalNetworkRuntimePermission(36, 36));
        assertFalse(PermissionManager.requiresLocalNetworkRuntimePermission(36, 37));
        assertFalse(PermissionManager.requiresLocalNetworkRuntimePermission(37, 36));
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

    @Test
    public void getVisiblePermissionGroups_android8To12_returnsLocationOnly() {
        List<PermissionManager.PermissionGroup> expected = Arrays.asList(
                PermissionManager.PermissionGroup.LOCATION
        );
        assertEquals(expected, PermissionManager.getVisiblePermissionGroups(26, 36));
        assertEquals(expected, PermissionManager.getVisiblePermissionGroups(32, 36));
    }

    @Test
    public void getVisiblePermissionGroups_android13To16_includesNearbyAndNotifications() {
        List<PermissionManager.PermissionGroup> expected = Arrays.asList(
                PermissionManager.PermissionGroup.LOCATION,
                PermissionManager.PermissionGroup.NEARBY_WIFI,
                PermissionManager.PermissionGroup.NOTIFICATIONS
        );
        assertEquals(expected, PermissionManager.getVisiblePermissionGroups(33, 36));
        assertEquals(expected, PermissionManager.getVisiblePermissionGroups(36, 36));
    }

    @Test
    public void getVisiblePermissionGroups_android17_includesLocalNetwork() {
        List<PermissionManager.PermissionGroup> expectedTargeting36 = Arrays.asList(
                PermissionManager.PermissionGroup.LOCATION,
                PermissionManager.PermissionGroup.NEARBY_WIFI,
                PermissionManager.PermissionGroup.NOTIFICATIONS
        );
        List<PermissionManager.PermissionGroup> expectedTargeting37 = Arrays.asList(
                PermissionManager.PermissionGroup.LOCATION,
                PermissionManager.PermissionGroup.NEARBY_WIFI,
                PermissionManager.PermissionGroup.NOTIFICATIONS,
                PermissionManager.PermissionGroup.LOCAL_NETWORK
        );
        assertEquals(expectedTargeting36, PermissionManager.getVisiblePermissionGroups(37, 36));
        assertEquals(expectedTargeting37, PermissionManager.getVisiblePermissionGroups(37, 37));
    }

    @Test
    public void getPermissionsForGroup_returnsExpectedPermissions() {
        assertArrayEquals(
                new String[]{Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION},
                PermissionManager.getPermissionsForGroup(PermissionManager.PermissionGroup.LOCATION)
        );
        assertArrayEquals(
                new String[]{Manifest.permission.NEARBY_WIFI_DEVICES},
                PermissionManager.getPermissionsForGroup(PermissionManager.PermissionGroup.NEARBY_WIFI)
        );
        assertArrayEquals(
                new String[]{Manifest.permission.POST_NOTIFICATIONS},
                PermissionManager.getPermissionsForGroup(PermissionManager.PermissionGroup.NOTIFICATIONS)
        );
        assertArrayEquals(
                new String[]{PermissionManager.PERMISSION_ACCESS_LOCAL_NETWORK},
                PermissionManager.getPermissionsForGroup(PermissionManager.PermissionGroup.LOCAL_NETWORK)
        );
    }

    @Test
    @Config(sdk = 34)
    public void isGroupGranted_reflectsShadowGrantState() {
        Application app = RuntimeEnvironment.getApplication();
        assertFalse(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.LOCATION));
        assertFalse(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.NEARBY_WIFI));
        assertFalse(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.NOTIFICATIONS));

        Shadows.shadowOf(app).grantPermissions(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.NEARBY_WIFI_DEVICES,
                Manifest.permission.POST_NOTIFICATIONS
        );

        assertTrue(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.LOCATION));
        assertTrue(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.NEARBY_WIFI));
        assertTrue(PermissionManager.isGroupGranted(app, PermissionManager.PermissionGroup.NOTIFICATIONS));
    }

    @Test
    public void isPermissionDeniedException_detectsEpermAndEaccesInCauseChain() {
        assertTrue(PermissionManager.isPermissionDeniedException(
                new ErrnoException("sendto", OsConstants.EPERM)));
        assertTrue(PermissionManager.isPermissionDeniedException(
                new ErrnoException("sendto", OsConstants.EACCES)));
        assertTrue(PermissionManager.isPermissionDeniedException(
                new IOException("wrapped", new ErrnoException("sendto", OsConstants.EPERM))));
        assertTrue(PermissionManager.isPermissionDeniedException(
                new IOException("sendto failed: EPERM (Operation not permitted)")));
        assertTrue(PermissionManager.isPermissionDeniedException(
                new IOException("connect failed: EACCES (Permission denied)")));

        assertFalse(PermissionManager.isPermissionDeniedException(null));
        assertFalse(PermissionManager.isPermissionDeniedException(new SocketTimeoutException("timed out")));
        assertFalse(PermissionManager.isPermissionDeniedException(
                new ErrnoException("connect", OsConstants.EHOSTUNREACH)));
    }

    @Test
    @Config(sdk = 36)
    public void hasLocalNetworkAccess_android16_ignoresAppOp() {
        Application app = RuntimeEnvironment.getApplication();
        assertTrue(PermissionManager.hasLocalNetworkAccess(app));
        assertFalse(PermissionManager.isLocalNetworkBlockedByAppOp(app));
    }

    @Test
    @Config(sdk = 34)
    public void isLocalNetworkAppOpDenied_underAndroid17_returnsFalse() {
        Application app = RuntimeEnvironment.getApplication();
        assertFalse(PermissionManager.isLocalNetworkAppOpDenied(app));
    }

    @Test
    @Config(sdk = 37)
    public void hasLocalNetworkAccess_android17_checksPermissionAndAppOp() {
        Application app = RuntimeEnvironment.getApplication();
        AppOpsManager appOps = (AppOpsManager) app.getSystemService(Context.APP_OPS_SERVICE);

        assertFalse(PermissionManager.hasLocalNetworkAccess(app));
        assertFalse(PermissionManager.isLocalNetworkBlockedByAppOp(app));

        Shadows.shadowOf(app).grantPermissions(Manifest.permission.ACCESS_LOCAL_NETWORK);
        assertTrue(PermissionManager.hasLocalNetworkAccess(app));
        assertFalse(PermissionManager.isLocalNetworkBlockedByAppOp(app));

        Shadows.shadowOf(appOps).setMode(
                PermissionManager.OP_ACCESS_LOCAL_NETWORK,
                Process.myUid(),
                app.getPackageName(),
                AppOpsManager.MODE_IGNORED
        );
        assertTrue(PermissionManager.isLocalNetworkBlockedByAppOp(app));
        assertFalse(PermissionManager.hasLocalNetworkAccess(app));
        assertTrue(PermissionManager.getMissingRuntimePermissions(app)
                .contains(Manifest.permission.ACCESS_LOCAL_NETWORK));

        Shadows.shadowOf(appOps).setMode(
                PermissionManager.OP_ACCESS_LOCAL_NETWORK,
                Process.myUid(),
                app.getPackageName(),
                AppOpsManager.MODE_ALLOWED
        );
        assertTrue(PermissionManager.hasLocalNetworkAccess(app));
        assertFalse(PermissionManager.isLocalNetworkBlockedByAppOp(app));
    }

    @Test
    public void isLanSendPermitted_returnsTrueForLoopback() {
        assertTrue(PermissionManager.isLanSendPermitted("127.0.0.1"));
    }
}
