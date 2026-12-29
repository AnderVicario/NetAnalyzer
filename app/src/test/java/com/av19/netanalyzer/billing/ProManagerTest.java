package com.av19.netanalyzer.billing;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.content.Context;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class ProManagerTest {

    private Application context;
    private ProManager proManager;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        context.getSharedPreferences(ProManager.PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit();
        ProManager.resetForTesting();
        proManager = ProManager.getInstance(context);
    }

    @Test
    public void defaultsToFreePlanAndRestrictsFeatures() {
        assertFalse(proManager.isPro());
        for (ProFeature feature : ProFeature.values()) {
            assertFalse("Feature should be locked in Free: " + feature, proManager.hasAccess(feature));
        }
        assertEquals(ProManager.FREE_MAX_HISTORY, proManager.getMaxHistoryCount());
        assertEquals("100", proManager.getEffectiveScanLevel("500"));
        assertEquals("100", proManager.getEffectiveScanLevel("1000"));
        assertEquals("AUTO", proManager.getEffectiveScanMethod("SNMP,TCP"));
        assertEquals("AUTO", proManager.getEffectiveScanMethod(null));
    }

    @Test
    public void playPurchaseActive_unlocksAllFeaturesAndPersistsOffline() {
        proManager.setPlayPurchaseActive(true);

        assertTrue(proManager.isPro());
        assertEquals(Boolean.TRUE, proManager.getIsPro().getValue());
        for (ProFeature feature : ProFeature.values()) {
            assertTrue("Feature should be unlocked in Pro: " + feature, proManager.hasAccess(feature));
        }
        assertEquals(ProManager.PRO_MAX_HISTORY, proManager.getMaxHistoryCount());
        assertEquals("1000", proManager.getEffectiveScanLevel("1000"));
        assertEquals("500", proManager.getEffectiveScanLevel("500"));
        assertEquals("100", proManager.getEffectiveScanLevel("invalid"));
        assertEquals("SNMP,TCP", proManager.getEffectiveScanMethod("SNMP,TCP"));
        assertEquals("AUTO", proManager.getEffectiveScanMethod("   "));

        // Verify persistence across singleton recreation (offline cache)
        ProManager.resetForTesting();
        ProManager reloaded = ProManager.getInstance(context);
        assertTrue(reloaded.isPro());
        assertTrue(reloaded.isPlayPurchaseActive());
    }

    @Test
    public void debugOverride_switchesStateWithoutModifyingPlayPurchase() {
        assertNull(proManager.getDebugProOverride());
        assertFalse(proManager.isPlayPurchaseActive());

        proManager.setDebugProOverride(true);
        assertTrue(proManager.isPro());
        assertEquals(Boolean.TRUE, proManager.getDebugProOverride());
        assertFalse(proManager.isPlayPurchaseActive());

        proManager.setPlayPurchaseActive(true);
        proManager.setDebugProOverride(false);
        assertFalse(proManager.isPro());
        assertEquals(Boolean.FALSE, proManager.getDebugProOverride());
        assertTrue(proManager.isPlayPurchaseActive());

        proManager.setDebugProOverride(null);
        assertNull(proManager.getDebugProOverride());
        assertTrue(proManager.isPro());
    }
}
