package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.res.Configuration;
import android.os.Build;

import androidx.appcompat.app.AppCompatDelegate;

import com.av19.netanalyzer.R;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
public class ThemeManagerTest {

    private Application context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        context.getSharedPreferences(ThemeManager.PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit();
        AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM);
    }

    @Test
    public void getSavedTheme_defaultsToAuto() {
        assertEquals(ThemeManager.THEME_AUTO, ThemeManager.getSavedTheme(context));
    }

    @Test
    @Config(sdk = Build.VERSION_CODES.R)
    public void saveTheme_andGetSavedTheme_roundTripPreS() {
        ThemeManager.saveTheme(context, ThemeManager.THEME_AMOLED);
        assertEquals(ThemeManager.THEME_AMOLED, ThemeManager.getSavedTheme(context));
        assertEquals(AppCompatDelegate.MODE_NIGHT_YES, AppCompatDelegate.getDefaultNightMode());

        ThemeManager.saveTheme(context, ThemeManager.THEME_LIGHT);
        assertEquals(ThemeManager.THEME_LIGHT, ThemeManager.getSavedTheme(context));
        assertEquals(AppCompatDelegate.MODE_NIGHT_NO, AppCompatDelegate.getDefaultNightMode());

        ThemeManager.saveTheme(context, ThemeManager.THEME_AUTO);
        assertEquals(ThemeManager.THEME_AUTO, ThemeManager.getSavedTheme(context));
        assertEquals(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM, AppCompatDelegate.getDefaultNightMode());
    }

    @Test
    public void isDarkFamily_classifiesModesCorrectly() {
        assertTrue(ThemeManager.isDarkFamily(ThemeManager.THEME_DARK));
        assertTrue(ThemeManager.isDarkFamily(ThemeManager.THEME_AMOLED));
        assertFalse(ThemeManager.isDarkFamily(ThemeManager.THEME_LIGHT));
        assertFalse(ThemeManager.isDarkFamily(ThemeManager.THEME_AUTO));
        assertFalse(ThemeManager.isDarkFamily(null));
    }

    @Test
    public void resolveThemeResId_explicitModes() {
        assertEquals(R.style.Theme_NetAnalyzer_Light,
                ThemeManager.resolveThemeResId(context, ThemeManager.THEME_LIGHT));
        assertEquals(R.style.Theme_NetAnalyzer_Dark,
                ThemeManager.resolveThemeResId(context, ThemeManager.THEME_DARK));
        assertEquals(R.style.Theme_NetAnalyzer_Amoled,
                ThemeManager.resolveThemeResId(context, ThemeManager.THEME_AMOLED));
    }

    @Test
    public void resolveThemeResId_autoFollowsSystemConfiguration() {
        Configuration config = new Configuration(context.getResources().getConfiguration());

        config.uiMode = (config.uiMode & ~Configuration.UI_MODE_NIGHT_MASK)
                | Configuration.UI_MODE_NIGHT_YES;
        Context nightContext = context.createConfigurationContext(config);
        assertTrue(ThemeManager.isDarkTheme(nightContext, ThemeManager.THEME_AUTO));
        assertEquals(R.style.Theme_NetAnalyzer_Dark,
                ThemeManager.resolveThemeResId(nightContext, ThemeManager.THEME_AUTO));

        config.uiMode = (config.uiMode & ~Configuration.UI_MODE_NIGHT_MASK)
                | Configuration.UI_MODE_NIGHT_NO;
        Context dayContext = context.createConfigurationContext(config);
        assertFalse(ThemeManager.isDarkTheme(dayContext, ThemeManager.THEME_AUTO));
        assertEquals(R.style.Theme_NetAnalyzer_Light,
                ThemeManager.resolveThemeResId(dayContext, ThemeManager.THEME_AUTO));
    }

    @Test
    @Config(sdk = Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    public void saveTheme_whenUiModeManagerIsNull_doesNotThrow() {
        Context nullUiModeContext = new ContextWrapper(context) {
            @Override
            public Object getSystemService(String name) {
                if (Context.UI_MODE_SERVICE.equals(name)) {
                    return null;
                }
                return super.getSystemService(name);
            }
        };

        ThemeManager.saveTheme(nullUiModeContext, ThemeManager.THEME_DARK);
        assertEquals(ThemeManager.THEME_DARK, ThemeManager.getSavedTheme(context));
    }
}
