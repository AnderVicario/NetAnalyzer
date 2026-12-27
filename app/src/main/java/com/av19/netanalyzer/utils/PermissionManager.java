package com.av19.netanalyzer.utils;

import android.Manifest;
import android.app.AppOpsManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Process;
import android.system.ErrnoException;
import android.system.OsConstants;

import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Centralized, version-aware runtime permission helper supporting Android 8 through Android 17+.
 */
public final class PermissionManager {

    public static final String PERMISSION_ACCESS_LOCAL_NETWORK = Manifest.permission.ACCESS_LOCAL_NETWORK;
    public static final String OP_ACCESS_LOCAL_NETWORK = "android:access_local_network";
    public static final int API_ANDROID_13 = 33;
    public static final int API_ANDROID_17 = 37;
    private static final int DISCARD_UDP_PORT = 9;

    private static final String PREFS_NAME = "app_preferences";
    private static final String KEY_ONBOARDING_COMPLETED = "permissions_onboarding_completed";

    private PermissionManager() {
    }

    public enum PermissionGroup {
        LOCATION,
        NEARBY_WIFI,
        NOTIFICATIONS,
        LOCAL_NETWORK
    }

    public static List<PermissionGroup> getVisiblePermissionGroups(int sdkInt, int targetSdkInt) {
        List<PermissionGroup> groups = new ArrayList<>();
        groups.add(PermissionGroup.LOCATION);

        if (sdkInt >= API_ANDROID_13) {
            groups.add(PermissionGroup.NEARBY_WIFI);
            groups.add(PermissionGroup.NOTIFICATIONS);
        }

        if (requiresLocalNetworkRuntimePermission(sdkInt, targetSdkInt)) {
            groups.add(PermissionGroup.LOCAL_NETWORK);
        }

        return groups;
    }

    public static String[] getPermissionsForGroup(PermissionGroup group) {
        switch (group) {
            case LOCATION:
                return new String[]{
                        Manifest.permission.ACCESS_FINE_LOCATION,
                        Manifest.permission.ACCESS_COARSE_LOCATION
                };
            case NEARBY_WIFI:
                return new String[]{Manifest.permission.NEARBY_WIFI_DEVICES};
            case NOTIFICATIONS:
                return new String[]{Manifest.permission.POST_NOTIFICATIONS};
            case LOCAL_NETWORK:
                return new String[]{PERMISSION_ACCESS_LOCAL_NETWORK};
            default:
                return new String[0];
        }
    }

    public static boolean isGroupGranted(Context context, PermissionGroup group) {
        switch (group) {
            case LOCATION:
                return ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION)
                        == PackageManager.PERMISSION_GRANTED;
            case NEARBY_WIFI:
                return Build.VERSION.SDK_INT < API_ANDROID_13
                        || ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES)
                        == PackageManager.PERMISSION_GRANTED;
            case NOTIFICATIONS:
                return Build.VERSION.SDK_INT < API_ANDROID_13
                        || ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
                        == PackageManager.PERMISSION_GRANTED;
            case LOCAL_NETWORK:
                return hasLocalNetworkAccess(context);
            default:
                return false;
        }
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
        return sdkInt >= API_ANDROID_17 && targetSdkInt >= API_ANDROID_17;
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
            if (PERMISSION_ACCESS_LOCAL_NETWORK.equals(perm)) {
                if (!hasLocalNetworkAccess(context)) {
                    missing.add(perm);
                }
            } else if (ContextCompat.checkSelfPermission(context, perm) != PackageManager.PERMISSION_GRANTED) {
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
        if (ContextCompat.checkSelfPermission(context, PERMISSION_ACCESS_LOCAL_NETWORK)
                != PackageManager.PERMISSION_GRANTED) {
            return false;
        }
        return !isLocalNetworkAppOpDenied(context);
    }

    /**
     * Returns true on Android 17+ when the manifest/runtime permission reports GRANTED
     * (e.g. compatibility mode on targetSdk < 37 with REVOKED_COMPAT) while AppOps is
     * actively blocking local network traffic with MODE_IGNORED or MODE_ERRORED.
     */
    public static boolean isLocalNetworkBlockedByAppOp(Context context) {
        if (!requiresLocalNetworkRuntimePermission(Build.VERSION.SDK_INT, getTargetSdk(context))) {
            return false;
        }
        return ContextCompat.checkSelfPermission(context, PERMISSION_ACCESS_LOCAL_NETWORK)
                == PackageManager.PERMISSION_GRANTED
                && isLocalNetworkAppOpDenied(context);
    }

    static boolean isLocalNetworkAppOpDenied(Context context) {
        if (Build.VERSION.SDK_INT < API_ANDROID_17 || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return false;
        }
        try {
            AppOpsManager appOps = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
            if (appOps == null) {
                return false;
            }
            String op = AppOpsManager.permissionToOp(PERMISSION_ACCESS_LOCAL_NETWORK);
            if (op == null || op.isEmpty()) {
                op = OP_ACCESS_LOCAL_NETWORK;
            }
            int mode = appOps.unsafeCheckOpNoThrow(op, Process.myUid(), context.getPackageName());
            return mode == AppOpsManager.MODE_IGNORED || mode == AppOpsManager.MODE_ERRORED;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Checks whether a network exception (or any cause in its chain) indicates a kernel-level
     * EPERM/EACCES denial (e.g. Android 17 Local Network Protection or a UID firewall).
     */
    public static boolean isPermissionDeniedException(@Nullable Throwable throwable) {
        Throwable current = throwable;
        int depth = 0;
        while (current != null && depth < 10) {
            if (current instanceof ErrnoException) {
                int errno = ((ErrnoException) current).errno;
                if (errno == OsConstants.EPERM || errno == OsConstants.EACCES) {
                    return true;
                }
            }
            String msg = current.getMessage();
            if (msg != null && (msg.contains("EPERM") || msg.contains("EACCES"))) {
                return true;
            }
            current = current.getCause();
            depth++;
        }
        return false;
    }

    /**
     * Lightweight, version-agnostic preflight probe (must be called off the main thread).
     * Sends a single 1-byte UDP packet to the discard port (9) of a LAN target to verify
     * that the kernel does not reject LAN traffic with EPERM/EACCES.
     */
    public static boolean isLanSendPermitted(@Nullable String targetLanIp) {
        String target = (targetLanIp != null && !targetLanIp.trim().isEmpty())
                ? targetLanIp.trim()
                : "239.255.255.250";
        try (DatagramSocket socket = new DatagramSocket()) {
            InetAddress address = InetAddress.getByName(target);
            byte[] payload = new byte[]{0};
            DatagramPacket packet = new DatagramPacket(payload, payload.length, address, DISCARD_UDP_PORT);
            socket.send(packet);
            return true;
        } catch (IOException e) {
            return !isPermissionDeniedException(e);
        } catch (SecurityException e) {
            return false;
        } catch (Exception e) {
            return true;
        }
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
