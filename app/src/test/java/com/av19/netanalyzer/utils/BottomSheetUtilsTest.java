package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class BottomSheetUtilsTest {

    @Test
    public void computeExtraHorizontalPaddingPx_returnsZeroOnPhones() {
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(360, 1f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(412, 1f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(599, 1f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(Math.round(599 * 2.5f), 2.5f));
    }

    @Test
    public void computeExtraHorizontalPaddingPx_returnsSymmetricPaddingOnTablets() {
        assertEquals(20, BottomSheetUtils.computeExtraHorizontalPaddingPx(600, 1f));
        assertEquals(120, BottomSheetUtils.computeExtraHorizontalPaddingPx(800, 1f));
        assertEquals(320, BottomSheetUtils.computeExtraHorizontalPaddingPx(1200, 1f));

        // Verify with non-unit density (2x)
        assertEquals(40, BottomSheetUtils.computeExtraHorizontalPaddingPx(1200, 2f));
        assertEquals(240, BottomSheetUtils.computeExtraHorizontalPaddingPx(1600, 2f));
    }

    @Test
    public void computeExtraHorizontalPaddingPx_handlesInvalidInputs() {
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(0, 2f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(-100, 2f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(800, 0f));
        assertEquals(0, BottomSheetUtils.computeExtraHorizontalPaddingPx(800, -1f));
    }
}
