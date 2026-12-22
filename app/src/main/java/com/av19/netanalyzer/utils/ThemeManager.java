package com.av19.netanalyzer.utils;

import android.app.UiModeManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.view.Window;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StyleRes;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.view.WindowInsetsControllerCompat;

import com.av19.netanalyzer.R;

import java.util.concurrent.atomic.AtomicBoolean;

public final class ThemeManager {

    public static final String PREFS_NAME = "MiAppPrefs";
    public static final String KEY_THEME = "tema";

    public static final String THEME_AUTO = "auto";
    public static final String THEME_LIGHT = "light";
    public static final String THEME_DARK = "dark";
    public static final String THEME_AMOLED = "amoled";

    private static final AtomicBoolean NIGHT_MODE_SYNCED = new AtomicBoolean(false);

    private ThemeManager() {
    }

    @NonNull
    public static String getSavedTheme(@NonNull Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String saved = prefs.getString(KEY_THEME, THEME_AUTO);
        return saved != null ? saved : THEME_AUTO;
    }

    public static void saveTheme(@NonNull Context context, @NonNull String mode) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putString(KEY_THEME, mode).apply();
        NIGHT_MODE_SYNCED.set(true);
        syncSystemNightMode(context, mode);
    }

    public static void syncSystemNightModeOnce(@NonNull Context context, @Nullable String mode) {
        if (NIGHT_MODE_SYNCED.compareAndSet(false, true)) {
            syncSystemNightMode(context, mode);
        }
    }

    public static void syncSystemNightMode(@NonNull Context context, @Nullable String mode) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            UiModeManager uiModeManager = context.getSystemService(UiModeManager.class);
            if (uiModeManager == null) {
                return;
            }
            int nightMode;
            if (THEME_LIGHT.equals(mode)) {
                nightMode = UiModeManager.MODE_NIGHT_NO;
            } else if (isDarkFamily(mode)) {
                nightMode = UiModeManager.MODE_NIGHT_YES;
            } else {
                nightMode = UiModeManager.MODE_NIGHT_AUTO;
            }
            uiModeManager.setApplicationNightMode(nightMode);
        } else {
            int nightMode;
            if (THEME_LIGHT.equals(mode)) {
                nightMode = AppCompatDelegate.MODE_NIGHT_NO;
            } else if (isDarkFamily(mode)) {
                nightMode = AppCompatDelegate.MODE_NIGHT_YES;
            } else {
                nightMode = AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM;
            }
            AppCompatDelegate.setDefaultNightMode(nightMode);
        }
    }

    public static boolean isDarkFamily(@Nullable String mode) {
        return THEME_DARK.equals(mode) || THEME_AMOLED.equals(mode);
    }

    public static boolean isDarkTheme(@NonNull Context context, @Nullable String mode) {
        if (isDarkFamily(mode)) {
            return true;
        }
        if (THEME_LIGHT.equals(mode)) {
            return false;
        }
        int currentNightMode = context.getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK;
        return currentNightMode == Configuration.UI_MODE_NIGHT_YES;
    }

    @StyleRes
    public static int resolveThemeResId(@NonNull Context context, @Nullable String mode) {
        if (THEME_LIGHT.equals(mode)) {
            return R.style.Theme_NetAnalyzer_Light;
        }
        if (THEME_DARK.equals(mode)) {
            return R.style.Theme_NetAnalyzer_Dark;
        }
        if (THEME_AMOLED.equals(mode)) {
            return R.style.Theme_NetAnalyzer_Amoled;
        }
        return isDarkTheme(context, mode)
                ? R.style.Theme_NetAnalyzer_Dark
                : R.style.Theme_NetAnalyzer_Light;
    }

    public static void applySystemBarAppearance(@NonNull AppCompatActivity activity, boolean isDark) {
        Window window = activity.getWindow();
        if (window == null) {
            return;
        }
        WindowInsetsControllerCompat controller =
                new WindowInsetsControllerCompat(window, window.getDecorView());
        controller.setAppearanceLightStatusBars(!isDark);
        controller.setAppearanceLightNavigationBars(!isDark);
    }
}
