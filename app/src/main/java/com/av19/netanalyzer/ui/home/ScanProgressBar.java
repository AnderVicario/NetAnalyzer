package com.av19.netanalyzer.ui.home;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Shader;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.ScanState;

/**
 * Slim rounded pill progress bar harmonized with ScanRadarView's violet-to-cyan/teal palette.
 * Pre-allocates Paint/RectF/Shaders so onDraw() performs zero allocations.
 */
public class ScanProgressBar extends View {

    private static final int COLOR_VIOLET = 0xFF8E2DE2;
    private static final int COLOR_CYAN = 0xFF00BBFF;
    private static final int COLOR_TEAL = 0xFF03DAC5;

    private final boolean isLightTheme;
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint tipGlowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private final RectF trackRect = new RectF();
    private final RectF fillRect = new RectF();

    private Shader discoveryShader;
    private Shader portScanShader;

    private float displayProgress = 0f;
    private int targetProgress = 0;
    private ScanState.Phase currentPhase = ScanState.Phase.DISCOVERY;
    private ValueAnimator progressAnimator;

    public ScanProgressBar(Context context) {
        this(context, null);
    }

    public ScanProgressBar(Context context, @Nullable AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public ScanProgressBar(Context context, @Nullable AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        this.isLightTheme = detectLightTheme(context);

        trackPaint.setStyle(Paint.Style.FILL);
        trackPaint.setColor(isLightTheme ? 0x1F5914E4 : 0x26FFFFFF);

        fillPaint.setStyle(Paint.Style.FILL);

        tipGlowPaint.setStyle(Paint.Style.FILL);
        tipGlowPaint.setColor(0x99FFFFFF);
    }

    private boolean detectLightTheme(Context context) {
        TypedValue tv = new TypedValue();
        if (context.getTheme().resolveAttribute(android.R.attr.colorBackground, tv, true)) {
            int color = tv.data;
            double luminance = (0.299 * Color.red(color)
                    + 0.587 * Color.green(color)
                    + 0.114 * Color.blue(color)) / 255.0;
            return luminance > 0.5;
        }
        return false;
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w <= 0 || h <= 0) {
            return;
        }
        trackRect.set(0f, 0f, w, h);
        discoveryShader = new LinearGradient(0f, 0f, w, 0f, COLOR_VIOLET, COLOR_CYAN, Shader.TileMode.CLAMP);
        portScanShader = new LinearGradient(0f, 0f, w, 0f, COLOR_CYAN, COLOR_TEAL, Shader.TileMode.CLAMP);
        fillPaint.setShader(currentPhase == ScanState.Phase.PORT_SCAN ? portScanShader : discoveryShader);
    }

    public void setPhase(@Nullable ScanState.Phase phase) {
        ScanState.Phase resolved = (phase != null) ? phase : ScanState.Phase.DISCOVERY;
        if (this.currentPhase == resolved) {
            return;
        }
        this.currentPhase = resolved;
        fillPaint.setShader(resolved == ScanState.Phase.PORT_SCAN ? portScanShader : discoveryShader);
        invalidate();
    }

    public void setProgress(int percent) {
        int clamped = Math.max(0, Math.min(100, percent));
        if (clamped == targetProgress && progressAnimator != null && progressAnimator.isRunning()) {
            return;
        }
        targetProgress = clamped;
        if (progressAnimator != null) {
            progressAnimator.cancel();
        }
        if (Math.abs(displayProgress - clamped) < 0.25f) {
            displayProgress = clamped;
            invalidate();
            return;
        }
        progressAnimator = ValueAnimator.ofFloat(displayProgress, clamped);
        progressAnimator.setDuration(180L);
        progressAnimator.setInterpolator(new DecelerateInterpolator());
        progressAnimator.addUpdateListener(animation -> {
            displayProgress = (float) animation.getAnimatedValue();
            invalidate();
        });
        progressAnimator.start();
    }

    public void setProgressImmediate(int percent) {
        int clamped = Math.max(0, Math.min(100, percent));
        if (progressAnimator != null) {
            progressAnimator.cancel();
            progressAnimator = null;
        }
        targetProgress = clamped;
        displayProgress = clamped;
        invalidate();
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        if (w <= 0f || h <= 0f) {
            return;
        }
        float radius = h * 0.5f;
        canvas.drawRoundRect(trackRect, radius, radius, trackPaint);

        if (displayProgress <= 0f) {
            return;
        }
        float fillWidth = Math.max(h, w * (displayProgress / 100f));
        fillWidth = Math.min(w, fillWidth);
        fillRect.set(0f, 0f, fillWidth, h);
        canvas.drawRoundRect(fillRect, radius, radius, fillPaint);

        if (displayProgress > 2f && displayProgress < 100f) {
            canvas.drawCircle(fillWidth - radius, radius, radius * 0.55f, tipGlowPaint);
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        if (progressAnimator != null) {
            progressAnimator.cancel();
            progressAnimator = null;
        }
        super.onDetachedFromWindow();
    }
}
