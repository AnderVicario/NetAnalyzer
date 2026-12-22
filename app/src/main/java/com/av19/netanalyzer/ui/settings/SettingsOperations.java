package com.av19.netanalyzer.ui.settings;

import android.os.Handler;
import android.os.Looper;

import androidx.appcompat.app.AppCompatActivity;

import com.av19.netanalyzer.utils.LocaleManager;
import com.av19.netanalyzer.utils.ThemeManager;

public class SettingsOperations {

    public static void setAppTheme(AppCompatActivity activity, String mode) {
        ThemeManager.saveTheme(activity, mode);
        new Handler(Looper.getMainLooper()).postDelayed(activity::recreate, 300);
    }

    public static void setLanguageChange(AppCompatActivity activity, String languageCode) {
        LocaleManager.setNewLocale(activity, languageCode);
        new Handler(Looper.getMainLooper()).postDelayed(activity::recreate, 300);
    }
}