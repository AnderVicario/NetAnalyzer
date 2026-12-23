package com.av19.netanalyzer.utils;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.core.content.ContextCompat;

import java.util.ArrayList;
import java.util.List;

/**
 * Centralized, version-aware runtime permission helper supporting Android 8 through Android 17+.
 */
public final class PermissionManager {

    public static final String PERMISSION_ACCESS_LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK";
    public static final int API_ANDROID_13 = 33;
    public static final int API_ANDROID_17 = 37;

    private static final String PREFS_NAME = "app_preferences";
    private static final String KEY_ONBOARDING_COMPLETED = "permissions_onboarding_completed";

    private PermissionManager() {
    }

    public static List<String> getRequiredRuntimePermissions(int sdkInt, int targetSdkInt) {
        List<String> permissions = new ArrayList<>();
        permissions.add(Manifest.permission.ACCESS_FINE_LOCATION);
        permissions.add(Manifest.permission.ACCESS_COARSE_LOCATION);

        if (sdkInt >= API_ANDROID_13) {
            permissions.add(Manifest.permission.NEARBY_WIFI_DEVICES);
            permissions.add(Manifest.permission.POST_NOTIFICATIONS);
        }

        if (requiresLocalNetworkRuntimePermission(sdkInt, targetSdkInt)) {
            permissions.add(PERMISSION_ACCESS_LOCAL_NETWORK);
        }

        return permissions;
    }

    public static boolean requiresLocalNetworkRuntimePermission(int sdkInt, int targetSdkInt) {
        return sdkInt >= API_ANDROID_17;
    }

    public static boolean isAndroid17OrHigher(int sdkInt) {
        return sdkInt >= API_ANDROID_17;
    }

    public static int getTargetSdk(Context context) {
        return context.getApplicationInfo().targetSdkVersion;
    }

    public static List<String> getMissingRuntimePermissions(Context context) {
        List<String> missing = new ArrayList<>();
        List<String> required = getRequiredRuntimePermissions(Build.VERSION.SDK_INT, getTargetSdk(context));
        for (String perm : required) {
            if (ContextCompat.checkSelfPermission(context, perm) != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }
        return missing;
    }

    public static boolean hasAllRuntimePermissions(Context context) {
        return getMissingRuntimePermissions(context).isEmpty();
    }

    public static boolean hasLocalNetworkAccess(Context context) {
        if (!requiresLocalNetworkRuntimePermission(Build.VERSION.SDK_INT, getTargetSdk(context))) {
            return true;
        }
        return ContextCompat.checkSelfPermission(context, PERMISSION_ACCESS_LOCAL_NETWORK)
                == PackageManager.PERMISSION_GRANTED;
    }

    public static boolean canReadWifiInfo(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return true;
        }
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED) {
            return true;
        }
        return Build.VERSION.SDK_INT >= API_ANDROID_13
                && ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES)
                == PackageManager.PERMISSION_GRANTED;
    }

    public static boolean hasCompletedOnboarding(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getBoolean(KEY_ONBOARDING_COMPLETED, false);
    }

    public static void setOnboardingCompleted(Context context, boolean completed) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putBoolean(KEY_ONBOARDING_COMPLETED, completed).apply();
    }
}
