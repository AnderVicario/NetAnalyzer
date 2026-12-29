package com.av19.netanalyzer.ui.base;

import android.content.Context;
import android.os.Bundle;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;

import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.utils.LocaleManager;
import com.av19.netanalyzer.utils.ThemeManager;

public abstract class BaseActivity extends AppCompatActivity {

    private boolean isCurrentThemeDark;

    @Override
    protected void attachBaseContext(Context newBase) {
        super.attachBaseContext(LocaleManager.setLocale(newBase));
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        String mode = ThemeManager.getSavedTheme(this);
        if (ThemeManager.THEME_AMOLED.equals(mode)
                && !ProManager.getInstance(this).hasAccess(ProFeature.AMOLED_THEME)) {
            mode = ThemeManager.THEME_DARK;
        }
        ThemeManager.syncSystemNightModeOnce(this, mode);
        isCurrentThemeDark = ThemeManager.isDarkTheme(this, mode);
        setTheme(ThemeManager.resolveThemeResId(this, mode));
        super.onCreate(savedInstanceState);
    }

    @Override
    protected void onPostCreate(@Nullable Bundle savedInstanceState) {
        super.onPostCreate(savedInstanceState);
        ThemeManager.applySystemBarAppearance(this, isCurrentThemeDark);
    }
}