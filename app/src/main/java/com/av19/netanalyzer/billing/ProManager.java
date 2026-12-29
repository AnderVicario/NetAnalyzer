package com.av19.netanalyzer.billing;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Looper;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.VisibleForTesting;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.av19.netanalyzer.BuildConfig;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public final class ProManager {

    public static final String PRODUCT_ID_PRO = "netanalyzer_pro_lifetime";
    public static final String FALLBACK_PRICE = "3,99 €";
    public static final int FREE_MAX_HISTORY = 1;
    public static final int PRO_MAX_HISTORY = 20;

    static final String PREFS_NAME = "netanalyzer_pro_prefs";
    private static final String KEY_PLAY_PRO_OWNED = "play_pro_owned";
    private static final String KEY_DEBUG_OVERRIDE = "debug_pro_override";

    private static final Set<String> VALID_SCAN_LEVELS = new HashSet<>(Arrays.asList("100", "500", "1000"));

    private static volatile ProManager instance;

    private final SharedPreferences prefs;
    private final MutableLiveData<Boolean> isProLiveData;

    private ProManager(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        this.isProLiveData = new MutableLiveData<>(computeIsPro());
    }

    @NonNull
    public static ProManager getInstance(@NonNull Context context) {
        if (instance == null) {
            synchronized (ProManager.class) {
                if (instance == null) {
                    instance = new ProManager(context);
                }
            }
        }
        return instance;
    }

    @NonNull
    public LiveData<Boolean> getIsPro() {
        return isProLiveData;
    }

    public boolean isPro() {
        return computeIsPro();
    }

    public boolean hasAccess(@NonNull ProFeature feature) {
        return computeIsPro();
    }

    public int getMaxHistoryCount() {
        return computeIsPro() ? PRO_MAX_HISTORY : FREE_MAX_HISTORY;
    }

    @NonNull
    public String getEffectiveScanLevel(@Nullable String requestedLevel) {
        if (computeIsPro() && requestedLevel != null && VALID_SCAN_LEVELS.contains(requestedLevel)) {
            return requestedLevel;
        }
        return "100";
    }

    @NonNull
    public String getEffectiveScanMethod(@Nullable String requestedMethod) {
        if (computeIsPro() && requestedMethod != null && !requestedMethod.trim().isEmpty()) {
            return requestedMethod;
        }
        return "AUTO";
    }

    public void setPlayPurchaseActive(boolean active) {
        prefs.edit().putBoolean(KEY_PLAY_PRO_OWNED, active).apply();
        publishCurrentState();
    }

    public boolean isPlayPurchaseActive() {
        return prefs.getBoolean(KEY_PLAY_PRO_OWNED, false);
    }

    public void setDebugProOverride(@Nullable Boolean enabled) {
        if (!BuildConfig.DEBUG) {
            return;
        }
        int stored = enabled == null ? -1 : (enabled ? 1 : 0);
        prefs.edit().putInt(KEY_DEBUG_OVERRIDE, stored).apply();
        publishCurrentState();
    }

    @Nullable
    public Boolean getDebugProOverride() {
        if (!BuildConfig.DEBUG) {
            return null;
        }
        int stored = prefs.getInt(KEY_DEBUG_OVERRIDE, -1);
        if (stored == 1) return Boolean.TRUE;
        if (stored == 0) return Boolean.FALSE;
        return null;
    }

    @VisibleForTesting
    public static void resetForTesting() {
        synchronized (ProManager.class) {
            instance = null;
        }
    }

    private boolean computeIsPro() {
        if (BuildConfig.DEBUG) {
            int override = prefs.getInt(KEY_DEBUG_OVERRIDE, -1);
            if (override == 1) return true;
            if (override == 0) return false;
        }
        return prefs.getBoolean(KEY_PLAY_PRO_OWNED, false);
    }

    private void publishCurrentState() {
        boolean current = computeIsPro();
        if (Looper.myLooper() == Looper.getMainLooper()) {
            isProLiveData.setValue(current);
        } else {
            isProLiveData.postValue(current);
        }
    }
}
