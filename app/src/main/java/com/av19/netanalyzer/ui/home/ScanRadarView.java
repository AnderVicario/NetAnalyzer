package com.av19.netanalyzer.ui.home;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.SweepGradient;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;
import android.view.animation.LinearInterpolator;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.av19.netanalyzer.data.ScanState;

/**
 * Minimalist, hardware-accelerated radar & sonar view rendered behind the Home SCAN button.
 * Harmonizes with the violet-to-cyan button gradient across Light, Dark, and AMOLED themes.
 * All Paint, RectF, Matrix, and object pools are pre-allocated for zero GC churn in onDraw().
 */
public class ScanRadarView extends View {

    // Palette harmonized with drawable/bg_button_gradient.xml (#8E2DE2 -> #5914E4 -> #00BBFF)
    private static final int COLOR_VIOLET = 0xFF8E2DE2;
    private static final int COLOR_INDIGO = 0xFF5914E4;
    private static final int COLOR_CYAN = 0xFF00BBFF;
    private static final int COLOR_TEAL = 0xFF03DAC5;
    private static final int COLOR_GLOW_WHITE = 0xFFE6F9FF;

    private static final int SONAR_COUNT = 3;
    private static final float SONAR_PERIOD_SEC = 2.4f;
    private static final float GOLDEN_ANGLE_RAD = 2.3999632f;

    private static final int MAX_SHOCKWAVES = 4;
    private static final int MAX_BLIPS = 12;

    private static final float DISCOVERY_SWEEP_DEG_PER_SEC = 138f; // ~2.6s/rev
    private static final float PORT_SCAN_SWEEP_DEG_PER_SEC = 175f; // ~1.27x faster
    private static final float INNER_ARC_DEG_PER_SEC = 64f;
    private static final float OUTER_ARC_DEG_PER_SEC = -26f;

    private final boolean isLightTheme;
    private final float density;

    // Pre-allocated paints
    private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sonarPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sweepSectorPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sweepRayPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint innerArcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint outerArcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint progressTrackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint progressArcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shockwavePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint blipCorePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint blipHaloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    // Pre-allocated geometry & matrices
    private final RectF innerArcRect = new RectF();
    private final RectF outerArcRect = new RectF();
    private final RectF progressRect = new RectF();
    private final Matrix sweepMatrix = new Matrix();
    private final Matrix progressMatrix = new Matrix();

    private Shader haloShaderDiscovery;
    private Shader haloShaderPortScan;
    private Shader sweepShaderDiscovery;
    private Shader sweepShaderPortScan;
    private Shader progressShader;

    private float cx;
    private float cy;
    private float buttonRadius;
    private float radarRadius;
    private float sweepInnerRadius;
    private float sweepMidRadius;

    // Fixed object pools (zero allocation per frame / per blip)
    private final Shockwave[] shockwaves = new Shockwave[MAX_SHOCKWAVES];
    private final Blip[] blips = new Blip[MAX_BLIPS];
    private int blipSeedCounter = 0;

    // Animation state
    private ValueAnimator ticker;
    private long lastFrameTimeMs = 0L;
    private boolean scanning = false;
    private ScanState.Phase currentPhase = ScanState.Phase.DISCOVERY;

    private float activeIntensity = 0f;     // 0..1 smooth fade in/out
    private float phaseBlend = 0f;          // 0 = discovery (violet/cyan), 1 = port scan (cyan/teal)
    private float sonarClock = 0f;          // continuous monotonic phase clock
    private float breathClock = 0f;         // breathing halo phase clock
    private float sweepAngleDeg = 225f;     // top-left start looks crisp on launch
    private float innerArcAngleDeg = 0f;
    private float outerArcAngleDeg = 0f;
    private float targetProgress = 0f;
    private float displayProgress = 0f;

    public ScanRadarView(Context context) {
        this(context, null);
    }

    public ScanRadarView(Context context, @Nullable AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public ScanRadarView(Context context, @Nullable AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        this.density = context.getResources().getDisplayMetrics().density;
        this.isLightTheme = detectLightTheme(context);

        for (int i = 0; i < MAX_SHOCKWAVES; i++) {
            shockwaves[i] = new Shockwave();
        }
        for (int i = 0; i < MAX_BLIPS; i++) {
            blips[i] = new Blip();
        }

        configurePaints();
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

    private void configurePaints() {
        haloPaint.setStyle(Paint.Style.FILL);

        sonarPaint.setStyle(Paint.Style.STROKE);

        sweepSectorPaint.setStyle(Paint.Style.STROKE);

        sweepRayPaint.setStyle(Paint.Style.STROKE);
        sweepRayPaint.setStrokeCap(Paint.Cap.ROUND);
        sweepRayPaint.setStrokeWidth(dp(1.8f));

        innerArcPaint.setStyle(Paint.Style.STROKE);
        innerArcPaint.setStrokeCap(Paint.Cap.ROUND);
        innerArcPaint.setStrokeWidth(dp(2.0f));

        outerArcPaint.setStyle(Paint.Style.STROKE);
        outerArcPaint.setStrokeCap(Paint.Cap.ROUND);
        outerArcPaint.setStrokeWidth(dp(1.1f));

        progressTrackPaint.setStyle(Paint.Style.STROKE);
        progressTrackPaint.setStrokeWidth(dp(2.6f));

        progressArcPaint.setStyle(Paint.Style.STROKE);
        progressArcPaint.setStrokeCap(Paint.Cap.ROUND);
        progressArcPaint.setStrokeWidth(dp(3.0f));

        shockwavePaint.setStyle(Paint.Style.STROKE);

        blipCorePaint.setStyle(Paint.Style.FILL);

        blipHaloPaint.setStyle(Paint.Style.STROKE);
        blipHaloPaint.setStrokeWidth(dp(1.4f));
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w <= 0 || h <= 0) {
            return;
        }

        cx = w * 0.5f;
        cy = h * 0.5f;
        float minDim = Math.min(w, h);

        buttonRadius = Math.min(dp(70f), minDim * 0.40f);
        radarRadius = Math.max(buttonRadius + dp(20f), minDim * 0.5f - dp(4f));

        float progressRadius = buttonRadius + dp(5f);
        progressRect.set(cx - progressRadius, cy - progressRadius, cx + progressRadius, cy + progressRadius);

        float innerArcRadius = buttonRadius + dp(12f);
        innerArcRect.set(cx - innerArcRadius, cy - innerArcRadius, cx + innerArcRadius, cy + innerArcRadius);

        float outerArcRadius = radarRadius * 0.89f;
        outerArcRect.set(cx - outerArcRadius, cy - outerArcRadius, cx + outerArcRadius, cy + outerArcRadius);

        sweepInnerRadius = buttonRadius + dp(4f);
        float sweepThickness = Math.max(dp(4f), radarRadius - sweepInnerRadius);
        sweepMidRadius = sweepInnerRadius + sweepThickness * 0.5f;
        sweepSectorPaint.setStrokeWidth(sweepThickness);

        float haloRadius = radarRadius * 0.82f;
        int haloAlphaInner = isLightTheme ? 0x48 : 0x6E;
        int haloAlphaMid = isLightTheme ? 0x20 : 0x36;

        haloShaderDiscovery = new RadialGradient(
                cx, cy, haloRadius,
                new int[]{
                        withAlpha(COLOR_VIOLET, haloAlphaInner),
                        withAlpha(COLOR_INDIGO, haloAlphaMid),
                        withAlpha(COLOR_CYAN, 0x00)
                },
                new float[]{0.45f, 0.72f, 1.0f},
                Shader.TileMode.CLAMP
        );
        haloShaderPortScan = new RadialGradient(
                cx, cy, haloRadius,
                new int[]{
                        withAlpha(COLOR_CYAN, haloAlphaInner),
                        withAlpha(COLOR_TEAL, haloAlphaMid),
                        withAlpha(COLOR_TEAL, 0x00)
                },
                new float[]{0.45f, 0.72f, 1.0f},
                Shader.TileMode.CLAMP
        );

        int tailAlpha1 = isLightTheme ? 0x16 : 0x1A;
        int tailAlpha2 = isLightTheme ? 0x38 : 0x44;
        int leadAlpha = isLightTheme ? 0x52 : 0x66;

        sweepShaderDiscovery = new SweepGradient(
                cx, cy,
                new int[]{
                        Color.TRANSPARENT,
                        Color.TRANSPARENT,
                        withAlpha(COLOR_VIOLET, tailAlpha1),
                        withAlpha(COLOR_CYAN, tailAlpha2),
                        withAlpha(COLOR_CYAN, leadAlpha),
                        Color.TRANSPARENT
                },
                new float[]{0.0f, 0.80f, 0.89f, 0.985f, 0.998f, 1.0f}
        );

        sweepShaderPortScan = new SweepGradient(
                cx, cy,
                new int[]{
                        Color.TRANSPARENT,
                        Color.TRANSPARENT,
                        withAlpha(COLOR_CYAN, tailAlpha1),
                        withAlpha(COLOR_TEAL, tailAlpha2),
                        withAlpha(COLOR_TEAL, leadAlpha),
                        Color.TRANSPARENT
                },
                new float[]{0.0f, 0.80f, 0.89f, 0.985f, 0.998f, 1.0f}
        );

        progressShader = new SweepGradient(
                cx, cy,
                new int[]{COLOR_VIOLET, COLOR_CYAN, COLOR_TEAL, COLOR_VIOLET},
                new float[]{0.0f, 0.45f, 0.80f, 1.0f}
        );
        progressMatrix.setRotate(-90f, cx, cy);
        progressShader.setLocalMatrix(progressMatrix);
        progressArcPaint.setShader(progressShader);
    }

    /**
     * Triggers an immediate launch shockwave and ramps the radar animation into active scanning.
     * Safe to call right on button click before ScanService emits its first SCANNING state.
     */
    public void igniteAndStart() {
        boolean wasIdle = !scanning && activeIntensity < 0.1f;
        scanning = true;
        if (wasIdle) {
            targetProgress = 0f;
            displayProgress = 0f;
            clearBlips();
            spawnShockwave(COLOR_CYAN, COLOR_VIOLET, 0.72f, dp(3.8f));
        }
        ensureTickerRunning();
    }

    /**
     * Ensures the radar is actively animating without replaying the launch shockwave if already active.
     */
    public void startScanning() {
        if (!scanning) {
            scanning = true;
            if (activeIntensity < 0.05f) {
                spawnShockwave(COLOR_CYAN, COLOR_VIOLET, 0.78f, dp(3.0f));
            }
        }
        ensureTickerRunning();
    }

    /**
     * Gracefully fades out the radar. When completed is true, emits a calm teal/cyan completion pulse.
     */
    public void stopScanning(boolean completed) {
        if (completed) {
            targetProgress = 100f;
            spawnShockwave(COLOR_TEAL, COLOR_CYAN, 0.78f, dp(3.4f));
        }
        scanning = false;
        ensureTickerRunning();
    }

    /**
     * Immediately stops all animations and clears transient effects (lifecycle teardown).
     */
    public void stopImmediately() {
        scanning = false;
        activeIntensity = 0f;
        targetProgress = 0f;
        displayProgress = 0f;
        clearShockwaves();
        clearBlips();
        if (ticker != null) {
            ticker.cancel();
            ticker = null;
        }
        lastFrameTimeMs = 0L;
        invalidate();
    }

    public void setProgress(int progressPercent) {
        targetProgress = Math.max(0f, Math.min(100f, progressPercent));
    }

    public void setPhase(@Nullable ScanState.Phase phase) {
        this.currentPhase = (phase != null) ? phase : ScanState.Phase.DISCOVERY;
    }

    /**
     * Spawns a subtle glowing discovery ping near the current sweep angle.
     */
    public void emitDeviceBlip() {
        Blip slot = findFreeBlipSlot();
        if (slot == null) {
            return;
        }
        int seed = ++blipSeedCounter;
        float jitterDeg = ((seed * 37) % 28) - 14f;
        float angleRad = (float) Math.toRadians(sweepAngleDeg - 6f + jitterDeg);

        // Spread normalized radius across the sweep band via golden-angle hash (0.28..0.88)
        float frac = (float) ((seed * 0.61803398875) % 1.0);
        float radiusNorm = 0.28f + frac * 0.60f;

        slot.active = true;
        slot.age = 0f;
        slot.duration = 1.75f;
        slot.angleRad = angleRad;
        slot.radiusNorm = radiusNorm;
        slot.useTeal = (currentPhase == ScanState.Phase.PORT_SCAN);

        ensureTickerRunning();
    }

    @Override
    protected void onDetachedFromWindow() {
        stopImmediately();
        super.onDetachedFromWindow();
    }

    private void ensureTickerRunning() {
        if (ticker != null && ticker.isRunning()) {
            return;
        }
        lastFrameTimeMs = SystemClock.uptimeMillis();
        ticker = ValueAnimator.ofFloat(0f, 1f);
        ticker.setDuration(1000L);
        ticker.setRepeatCount(ValueAnimator.INFINITE);
        ticker.setInterpolator(new LinearInterpolator());
        ticker.addUpdateListener(animation -> onTick());
        ticker.start();
    }

    private void onTick() {
        long now = SystemClock.uptimeMillis();
        float dt = (lastFrameTimeMs > 0L) ? (now - lastFrameTimeMs) / 1000f : 0.016f;
        lastFrameTimeMs = now;
        if (dt <= 0f) {
            dt = 0.016f;
        } else if (dt > 0.05f) {
            dt = 0.05f;
        }

        // Smooth fade in (~280ms) and fade out (~480ms)
        float targetIntensity = scanning ? 1f : 0f;
        float rampSpeed = scanning ? 3.8f : 2.1f;
        if (activeIntensity < targetIntensity) {
            activeIntensity = Math.min(targetIntensity, activeIntensity + dt * rampSpeed);
        } else if (activeIntensity > targetIntensity) {
            activeIntensity = Math.max(targetIntensity, activeIntensity - dt * rampSpeed);
        }

        // Smooth phase color & speed blending
        float targetBlend = (currentPhase == ScanState.Phase.PORT_SCAN) ? 1f : 0f;
        phaseBlend += (targetBlend - phaseBlend) * Math.min(1f, dt * 3.5f);

        // Advance clocks & angles
        sonarClock = (sonarClock + dt) % SONAR_PERIOD_SEC;
        breathClock += dt * 2.6f;

        float sweepSpeed = lerp(DISCOVERY_SWEEP_DEG_PER_SEC, PORT_SCAN_SWEEP_DEG_PER_SEC, phaseBlend);
        sweepAngleDeg = (sweepAngleDeg + sweepSpeed * dt) % 360f;
        innerArcAngleDeg = (innerArcAngleDeg + INNER_ARC_DEG_PER_SEC * dt) % 360f;
        outerArcAngleDeg = (outerArcAngleDeg + OUTER_ARC_DEG_PER_SEC * dt) % 360f;

        // Smooth progress ring interpolation
        displayProgress += (targetProgress - displayProgress) * Math.min(1f, dt * 6f);

        boolean hasActiveShockwaves = updateShockwaves(dt);
        boolean hasActiveBlips = updateBlips(dt);

        invalidate();

        if (!scanning && activeIntensity <= 0.001f && !hasActiveShockwaves && !hasActiveBlips) {
            activeIntensity = 0f;
            if (ticker != null) {
                ticker.cancel();
                ticker = null;
            }
            lastFrameTimeMs = 0L;
        }
    }

    private boolean updateShockwaves(float dt) {
        boolean any = false;
        for (Shockwave sw : shockwaves) {
            if (!sw.active) {
                continue;
            }
            sw.age += dt;
            if (sw.age >= sw.duration) {
                sw.active = false;
            } else {
                any = true;
            }
        }
        return any;
    }

    private boolean updateBlips(float dt) {
        boolean any = false;
        for (Blip b : blips) {
            if (!b.active) {
                continue;
            }
            b.age += dt;
            if (b.age >= b.duration) {
                b.active = false;
            } else {
                any = true;
            }
        }
        return any;
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        super.onDraw(canvas);
        if (radarRadius <= 0f || (activeIntensity <= 0.001f && !hasTransientEffects())) {
            return;
        }

        if (activeIntensity > 0.001f) {
            drawBreathingHalo(canvas);
            drawSonarWaves(canvas);
            drawRadarSweep(canvas);
            drawOrbitingArcs(canvas);
            drawProgressRing(canvas);
        }

        drawBlips(canvas);
        drawShockwaves(canvas);
    }

    private void drawBreathingHalo(Canvas canvas) {
        float breath = 0.5f + 0.5f * (float) Math.sin(breathClock);
        float alphaFactor = activeIntensity * (0.68f + 0.32f * breath);
        float scale = 0.94f + 0.08f * breath;

        canvas.save();
        canvas.scale(scale, scale, cx, cy);
        haloPaint.setShader(phaseBlend > 0.5f ? haloShaderPortScan : haloShaderDiscovery);
        haloPaint.setAlpha(clampAlpha(alphaFactor));
        canvas.drawCircle(cx, cy, radarRadius * 0.82f, haloPaint);
        canvas.restore();
    }

    private void drawSonarWaves(Canvas canvas) {
        float minR = buttonRadius + dp(2f);
        float span = radarRadius - minR;
        float themeAlphaBoost = isLightTheme ? 0.90f : 0.78f;

        for (int i = 0; i < SONAR_COUNT; i++) {
            float rawPhase = (sonarClock / SONAR_PERIOD_SEC + (float) i / SONAR_COUNT) % 1f;
            float easedR = 1f - (float) Math.pow(1f - rawPhase, 1.85);
            float r = minR + span * easedR;

            float fadeIn = Math.min(1f, rawPhase / 0.12f);
            float fadeOut = (float) Math.pow(1f - rawPhase, 2.2);
            float alpha = activeIntensity * themeAlphaBoost * fadeIn * fadeOut;
            if (alpha <= 0.01f) {
                continue;
            }

            int startColor = lerpColor(COLOR_VIOLET, COLOR_CYAN, phaseBlend);
            int endColor = lerpColor(COLOR_CYAN, COLOR_TEAL, phaseBlend);
            int waveColor = lerpColor(startColor, endColor, easedR);

            sonarPaint.setColor(waveColor);
            sonarPaint.setAlpha(clampAlpha(alpha));
            sonarPaint.setStrokeWidth(dp(lerp(2.3f, 0.8f, easedR)));
            canvas.drawCircle(cx, cy, r, sonarPaint);
        }
    }

    private void drawRadarSweep(Canvas canvas) {
        Shader activeShader = phaseBlend > 0.5f ? sweepShaderPortScan : sweepShaderDiscovery;
        sweepMatrix.setRotate(sweepAngleDeg, cx, cy);
        activeShader.setLocalMatrix(sweepMatrix);

        sweepSectorPaint.setShader(activeShader);
        sweepSectorPaint.setAlpha(clampAlpha(activeIntensity));
        canvas.drawCircle(cx, cy, sweepMidRadius, sweepSectorPaint);

        int rayColor = lerpColor(COLOR_CYAN, COLOR_TEAL, phaseBlend);
        float rayAlpha = activeIntensity * (isLightTheme ? 0.78f : 0.85f);
        sweepRayPaint.setColor(rayColor);
        sweepRayPaint.setAlpha(clampAlpha(rayAlpha));

        canvas.save();
        canvas.rotate(sweepAngleDeg, cx, cy);
        canvas.drawLine(cx + sweepInnerRadius, cy, cx + radarRadius, cy, sweepRayPaint);
        canvas.restore();
    }

    private void drawOrbitingArcs(Canvas canvas) {
        int innerColor = lerpColor(COLOR_VIOLET, COLOR_CYAN, phaseBlend);
        innerArcPaint.setColor(innerColor);
        innerArcPaint.setAlpha(clampAlpha(activeIntensity * (isLightTheme ? 0.58f : 0.52f)));

        canvas.drawArc(innerArcRect, innerArcAngleDeg, 54f, false, innerArcPaint);
        canvas.drawArc(innerArcRect, innerArcAngleDeg + 180f, 54f, false, innerArcPaint);

        int outerColor = lerpColor(COLOR_CYAN, COLOR_TEAL, phaseBlend);
        outerArcPaint.setColor(outerColor);
        outerArcPaint.setAlpha(clampAlpha(activeIntensity * (isLightTheme ? 0.34f : 0.28f)));

        for (int i = 0; i < 4; i++) {
            float start = outerArcAngleDeg + i * 90f;
            canvas.drawArc(outerArcRect, start, 28f, false, outerArcPaint);
        }
    }

    private void drawProgressRing(Canvas canvas) {
        progressTrackPaint.setColor(isLightTheme ? 0x1F5914E4 : 0x26FFFFFF);
        progressTrackPaint.setAlpha(clampAlpha(activeIntensity * (isLightTheme ? 0.35f : 0.22f)));
        canvas.drawArc(progressRect, 0f, 360f, false, progressTrackPaint);

        float sweep = Math.max(4f, displayProgress * 3.6f);
        progressArcPaint.setAlpha(clampAlpha(activeIntensity * (isLightTheme ? 0.95f : 0.92f)));
        canvas.drawArc(progressRect, -90f, sweep, false, progressArcPaint);
    }

    private void drawBlips(Canvas canvas) {
        float minR = buttonRadius + dp(12f);
        float maxR = radarRadius - dp(8f);
        float span = Math.max(dp(10f), maxR - minR);

        for (Blip b : blips) {
            if (!b.active) {
                continue;
            }
            float t = b.age / b.duration;
            float r = minR + span * b.radiusNorm;
            float bx = cx + (float) Math.cos(b.angleRad) * r;
            float by = cy + (float) Math.sin(b.angleRad) * r;

            float fade = (float) Math.pow(1f - t, 1.8);
            int color = b.useTeal ? COLOR_TEAL : COLOR_CYAN;

            // Core glowing dot
            blipCorePaint.setColor(t < 0.18f ? COLOR_GLOW_WHITE : color);
            blipCorePaint.setAlpha(clampAlpha(fade * 0.95f));
            canvas.drawCircle(bx, by, dp(lerp(4.0f, 2.1f, t)), blipCorePaint);

            // Expanding ping halo
            blipHaloPaint.setColor(color);
            blipHaloPaint.setAlpha(clampAlpha(fade * 0.65f));
            canvas.drawCircle(bx, by, dp(4.0f + t * 14.0f), blipHaloPaint);
        }
    }

    private void drawShockwaves(Canvas canvas) {
        float minR = buttonRadius;
        float maxR = radarRadius + dp(6f);
        float span = maxR - minR;

        for (Shockwave sw : shockwaves) {
            if (!sw.active) {
                continue;
            }
            float t = sw.age / sw.duration;
            float eased = 1f - (float) Math.pow(1f - t, 2.4);
            float r = minR + span * eased;
            float alpha = (float) Math.pow(1f - t, 1.9);

            shockwavePaint.setColor(lerpColor(sw.startColor, sw.endColor, eased));
            shockwavePaint.setAlpha(clampAlpha(alpha * (isLightTheme ? 0.95f : 0.92f)));
            shockwavePaint.setStrokeWidth(Math.max(dp(0.8f), sw.startWidth * (1f - t * 0.72f)));
            canvas.drawCircle(cx, cy, r, shockwavePaint);
        }
    }

    private void spawnShockwave(int startColor, int endColor, float durationSec, float startWidthPx) {
        Shockwave slot = shockwaves[0];
        for (Shockwave sw : shockwaves) {
            if (!sw.active) {
                slot = sw;
                break;
            }
            if (sw.age > slot.age) {
                slot = sw;
            }
        }
        slot.active = true;
        slot.age = 0f;
        slot.duration = durationSec;
        slot.startColor = startColor;
        slot.endColor = endColor;
        slot.startWidth = startWidthPx;
    }

    private Blip findFreeBlipSlot() {
        Blip oldest = blips[0];
        for (Blip b : blips) {
            if (!b.active) {
                return b;
            }
            if (b.age > oldest.age) {
                oldest = b;
            }
        }
        return oldest;
    }

    private boolean hasTransientEffects() {
        for (Shockwave sw : shockwaves) {
            if (sw.active) return true;
        }
        for (Blip b : blips) {
            if (b.active) return true;
        }
        return false;
    }

    private void clearShockwaves() {
        for (Shockwave sw : shockwaves) {
            sw.active = false;
            sw.age = 0f;
        }
    }

    private void clearBlips() {
        for (Blip b : blips) {
            b.active = false;
            b.age = 0f;
        }
    }

    private float dp(float value) {
        return value * density;
    }

    private static float lerp(float a, float b, float t) {
        return a + (b - a) * t;
    }

    private static int withAlpha(int color, int alpha) {
        return (Math.max(0, Math.min(255, alpha)) << 24) | (color & 0x00FFFFFF);
    }

    private static int clampAlpha(float normalizedAlpha) {
        return Math.max(0, Math.min(255, Math.round(normalizedAlpha * 255f)));
    }

    private static int lerpColor(int start, int end, float t) {
        float clamped = Math.max(0f, Math.min(1f, t));
        int a = Math.round(Color.alpha(start) + (Color.alpha(end) - Color.alpha(start)) * clamped);
        int r = Math.round(Color.red(start) + (Color.red(end) - Color.red(start)) * clamped);
        int g = Math.round(Color.green(start) + (Color.green(end) - Color.green(start)) * clamped);
        int b = Math.round(Color.blue(start) + (Color.blue(end) - Color.blue(start)) * clamped);
        return Color.argb(a, r, g, b);
    }

    private static final class Shockwave {
        boolean active;
        float age;
        float duration;
        int startColor;
        int endColor;
        float startWidth;
    }

    private static final class Blip {
        boolean active;
        float age;
        float duration;
        float angleRad;
        float radiusNorm;
        boolean useTeal;
    }
}
