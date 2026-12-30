package com.av19.netanalyzer.utils;

import android.app.Dialog;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;

import androidx.annotation.NonNull;

import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.bottomsheet.BottomSheetDialogFragment;

public final class BottomSheetUtils {

    public static final int LARGE_SCREEN_BREAKPOINT_DP = 600;
    public static final int MAX_CONTENT_WIDTH_DP = 560;

    private BottomSheetUtils() {
    }

    public static int computeExtraHorizontalPaddingPx(int containerWidthPx, float density) {
        if (containerWidthPx <= 0 || density <= 0f) {
            return 0;
        }
        float widthDp = containerWidthPx / density;
        if (widthDp < LARGE_SCREEN_BREAKPOINT_DP) {
            return 0;
        }
        int maxContentPx = Math.round(MAX_CONTENT_WIDTH_DP * density);
        return Math.max(0, (containerWidthPx - maxContentPx) / 2);
    }

    public static void configureFullWidth(@NonNull BottomSheetDialogFragment fragment) {
        Dialog dialog = fragment.getDialog();
        if (dialog == null) {
            return;
        }
        Window window = dialog.getWindow();
        if (window != null) {
            window.setFlags(
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS
            );
            window.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        }
        if (dialog instanceof BottomSheetDialog) {
            View sheet = ((BottomSheetDialog) dialog).findViewById(com.google.android.material.R.id.design_bottom_sheet);
            if (sheet != null) {
                BottomSheetBehavior<View> behavior = BottomSheetBehavior.from(sheet);
                behavior.setMaxWidth(ViewGroup.LayoutParams.MATCH_PARENT);
                ViewGroup.LayoutParams lp = sheet.getLayoutParams();
                if (lp != null) {
                    lp.width = ViewGroup.LayoutParams.MATCH_PARENT;
                    sheet.setLayoutParams(lp);
                }
                sheet.requestLayout();
            }
        }
    }

    public static void applyResponsiveContentPadding(@NonNull View contentRoot) {
        final int baseStart = contentRoot.getPaddingStart();
        final int baseEnd = contentRoot.getPaddingEnd();
        final float density = contentRoot.getResources().getDisplayMetrics().density;

        applyPaddingForWidth(contentRoot, baseStart, baseEnd,
                contentRoot.getResources().getDisplayMetrics().widthPixels, density);

        contentRoot.addOnLayoutChangeListener((v, left, top, right, bottom,
                                               oldLeft, oldTop, oldRight, oldBottom) -> {
            int newWidth = right - left;
            int oldWidth = oldRight - oldLeft;
            if (newWidth > 0 && newWidth != oldWidth) {
                applyPaddingForWidth(v, baseStart, baseEnd, newWidth,
                        v.getResources().getDisplayMetrics().density);
            }
        });
    }

    private static void applyPaddingForWidth(
            @NonNull View view,
            int baseStart,
            int baseEnd,
            int widthPx,
            float density
    ) {
        int extra = computeExtraHorizontalPaddingPx(widthPx, density);
        int targetStart = baseStart + extra;
        int targetEnd = baseEnd + extra;
        if (view.getPaddingStart() != targetStart || view.getPaddingEnd() != targetEnd) {
            view.setPaddingRelative(targetStart, view.getPaddingTop(), targetEnd, view.getPaddingBottom());
        }
    }
}
