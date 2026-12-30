package com.av19.netanalyzer.ui.home;

import static com.av19.netanalyzer.utils.OpenRouterApiClient.hasToken;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.AnimatorSet;
import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.OvershootInterpolator;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.service.ScanService;
import com.av19.netanalyzer.ui.main.MainActivity;
import com.av19.netanalyzer.ui.settings.ProUpgradeActivity;
import com.av19.netanalyzer.utils.OpenRouterApiClient;
import com.av19.netanalyzer.utils.PermissionManager;
import com.av19.netanalyzer.utils.PreferencesManager;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.av19.netanalyzer.viewmodel.ScanViewModel;
import com.google.android.material.button.MaterialButton;
import com.google.gson.GsonBuilder;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class HomeFragment extends Fragment implements ImportConfigDialogFragment.ImportListener {

    private ScanViewModel viewModel;
    private boolean isScanning = false;
    private AnimatorSet buttonBreathAnimator;
    private AnimatorSet buttonTapAnimator;
    private int lastBlipDeviceCount = 0;

    private ScanRadarView scanRadarView;
    private MaterialButton btnScan;
    private View scanProgressPanel;
    private TextView tvPhaseLabel;
    private TextView tvProgressCounter;
    private ScanProgressBar scanProgressBar;
    private HorizontalScrollView scrollMethodBadges;
    private LinearLayout methodBadgesContainer;
    private TextView tvPortScanDetail;
    private final Map<String, TextView> methodBadgeViews = new LinkedHashMap<>();
    private boolean isLightTheme = false;

    // Network info UI elements
    private TextView tvIp;
    private TextView tvGateway;
    private TextView tvNet;
    private TextView tvConnection;
    private NetworkInfo currentInfo;
    private TextView tvDevicesCount;
    private TextView tvTimeElapsed;
    private TextView tvHistoryTime;
    private ImageView ivHistoryLock;
    private TextView tvHistoryMoreText;
    private TextView tvHistoryProBadge;
    private ImageView ivHistoryMoreArrow;
    private TextView tvProBadge;
    private ProManager proManager;
    private boolean isProActive = false;
    private Handler timerHandler;
    private Runnable timerRunnable;
    private boolean timerRunning = false;
    private String lastDisplayedErrorMessage = null;

    public HomeFragment() {
        super(R.layout.fragment_home);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        scanRadarView = view.findViewById(R.id.scan_radar_view);
        btnScan = view.findViewById(R.id.btn_scan);
        scanProgressPanel = view.findViewById(R.id.scan_progress_panel);
        tvPhaseLabel = view.findViewById(R.id.tv_phase_label);
        tvProgressCounter = view.findViewById(R.id.tv_progress_counter);
        scanProgressBar = view.findViewById(R.id.scan_progress_bar);
        scrollMethodBadges = view.findViewById(R.id.scroll_method_badges);
        methodBadgesContainer = view.findViewById(R.id.method_badges_container);
        tvPortScanDetail = view.findViewById(R.id.tv_port_scan_detail);
        isLightTheme = detectLightTheme(requireContext());

        // Find network info views
        tvIp = view.findViewById(R.id.tv_ip);
        tvGateway = view.findViewById(R.id.tv_gateway);
        tvNet = view.findViewById(R.id.tv_net);
        tvConnection = view.findViewById(R.id.tv_connection);

        viewModel = new ViewModelProvider(requireActivity()).get(ScanViewModel.class);

        tvDevicesCount = view.findViewById(R.id.tv_devices_count);
        tvTimeElapsed = view.findViewById(R.id.tv_time_elapsed);
        tvHistoryTime = view.findViewById(R.id.tv_history_time);
        ivHistoryLock = view.findViewById(R.id.iv_history_lock);
        tvHistoryMoreText = view.findViewById(R.id.tv_history_more_text);
        tvHistoryProBadge = view.findViewById(R.id.tv_history_pro_badge);
        ivHistoryMoreArrow = view.findViewById(R.id.iv_history_more_arrow);
        tvProBadge = view.findViewById(R.id.tv_pro_badge);
        proManager = ProManager.getInstance(requireContext());
        isProActive = proManager.isPro();
        styleProBadge(tvProBadge);
        styleProBadge(tvHistoryProBadge);
        tvProBadge.setOnClickListener(v ->
                startActivity(ProUpgradeActivity.createIntent(requireContext(), null)));

        OpenRouterApiClient.getInstance(requireContext());

        if (!hasToken()) {
            btnScan.setIcon(null);
        } else {
            btnScan.setIcon(ContextCompat.getDrawable(requireContext(), R.drawable.ic_ai));
        }

        PreferencesManager pm = new PreferencesManager(requireContext());
        List<ScanRecord> history = pm.getScanHistory();
        if (!history.isEmpty()) {
            ScanRecord last = history.get(0);
            updateHistoryCard(last.getTimestamp(), last.getDeviceCount(), last.getDurationSec());
        } else {
            tvHistoryTime.setText(getString(R.string.history_time_default));
            tvDevicesCount.setText("0");
            tvTimeElapsed.setText("0 s");
        }

        // Copiar último escaneo al portapapeles (disponible en Free y Pro)
        view.findViewById(R.id.history_summary_container).setOnClickListener(v -> copyLastScanToClipboard());

        // Abrir historial de escaneos (solo Pro)
        view.findViewById(R.id.history_more).setOnClickListener(v -> {
            if (!requirePro(ProFeature.FULL_HISTORY)) return;
            startActivity(new Intent(requireContext(), ScanHistoryActivity.class));
        });

        // Botones de importar/exportar historial
        ImageButton btnImportHistory = view.findViewById(R.id.btn_import_history);
        ImageButton btnExportHistory = view.findViewById(R.id.btn_export_history);

        btnImportHistory.setOnClickListener(v -> {
            if (!requirePro(ProFeature.EXPORT_IMPORT)) return;
            showImportHistoryDialog();
        });
        btnExportHistory.setOnClickListener(v -> {
            if (!requirePro(ProFeature.EXPORT_IMPORT)) return;
            exportScanHistory();
        });

        updateHistoryFooterUi();
        proManager.getIsPro().observe(getViewLifecycleOwner(), isPro -> {
            isProActive = Boolean.TRUE.equals(isPro);
            tvProBadge.setVisibility(isProActive ? View.VISIBLE : View.GONE);
            float actionAlpha = isProActive ? 1.0f : 0.62f;
            btnImportHistory.setAlpha(actionAlpha);
            btnExportHistory.setAlpha(actionAlpha);
            updateHistoryFooterUi();
        });

        btnScan.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            if (isScanning) {
                playScanStopButtonAnimation();
                stopScan();
            } else {
                if (!PermissionManager.hasLocalNetworkAccess(requireContext())) {
                    SnackbarUtils.showWarning(
                            requireView(),
                            requireContext(),
                            getString(R.string.permissions_local_network_required)
                    );
                    if (getActivity() instanceof MainActivity) {
                        ((MainActivity) getActivity()).showPermissionOnboardingForLocalNetwork();
                    }
                    return;
                }
                lastBlipDeviceCount = 0;
                resetProgressPanelForLaunch();
                playScanLaunchButtonAnimation();
                scanRadarView.igniteAndStart();
                startScan();
            }
        });

        view.findViewById(R.id.more).setOnClickListener(v -> {
            if (currentInfo != null) {
                Intent intent = new Intent(requireContext(), NetworkDetailsActivity.class);
                intent.putExtra("EXTRA_NETWORK_INFO", currentInfo);
                startActivity(intent);
            }
        });

        view.findViewById(R.id.advanced_menu).setOnClickListener(v -> {
            AdvancedSettingsBottomSheet bottomSheet = new AdvancedSettingsBottomSheet();
            bottomSheet.show(getChildFragmentManager(), "AdvancedSettings");
        });

        // Observe state changes
        viewModel.getScanState().observe(getViewLifecycleOwner(), this::updateUi);
    }

    private boolean requirePro(@NonNull ProFeature feature) {
        if (proManager.hasAccess(feature)) {
            return true;
        }
        startActivity(ProUpgradeActivity.createIntent(requireContext(), feature));
        return false;
    }

    private void styleProBadge(@NonNull TextView badge) {
        float density = getResources().getDisplayMetrics().density;
        int fillColor = isLightTheme ? 0x1F6200EE : 0x2903DAC5;
        int strokeColor = isLightTheme ? 0x886200EE : 0xAA03DAC5;
        int textColor = isLightTheme ? 0xFF6200EE : 0xFF03DAC5;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(fillColor);
        bg.setStroke(Math.max(1, Math.round(density)), strokeColor);
        badge.setBackground(bg);
        badge.setTextColor(textColor);
    }

    private void copyLastScanToClipboard() {
        PreferencesManager pm = new PreferencesManager(requireContext());
        List<ScanRecord> history = pm.getScanHistory();
        if (history.isEmpty()) {
            SnackbarUtils.showSuccess(requireView(), requireContext(), getString(R.string.history_none_copy));
            return;
        }

        ScanRecord last = history.get(0);
        String json = new GsonBuilder().setPrettyPrinting().create().toJson(last);

        ClipboardManager clipboard = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            ClipData clip = ClipData.newPlainText("scan_record", json);
            clipboard.setPrimaryClip(clip);
            SnackbarUtils.showSuccess(requireView(), requireContext(), getString(R.string.history_copied_to_clipboard));
        }
    }

    private void updateHistoryFooterUi() {
        if (!isAdded() || tvHistoryMoreText == null) return;
        if (isProActive) {
            ivHistoryLock.setVisibility(View.GONE);
            tvHistoryProBadge.setVisibility(View.GONE);
            tvHistoryMoreText.setAlpha(1.0f);
            ivHistoryMoreArrow.setAlpha(1.0f);
            PreferencesManager pm = new PreferencesManager(requireContext());
            int count = pm.getScanHistory().size();
            if (count > 0) {
                tvHistoryMoreText.setText(getString(R.string.history_more_label_count, count, ProManager.PRO_MAX_HISTORY));
            } else {
                tvHistoryMoreText.setText(R.string.history_more_label);
            }
        } else {
            ivHistoryLock.setVisibility(View.VISIBLE);
            tvHistoryProBadge.setVisibility(View.VISIBLE);
            tvHistoryMoreText.setText(R.string.history_more_label);
            ivHistoryLock.setAlpha(0.85f);
            tvHistoryMoreText.setAlpha(0.85f);
            ivHistoryMoreArrow.setAlpha(0.85f);
        }
    }

    private void updateUi(ScanState state) {
        if (state == null) return;

        updateNetworkInfo(state.getNetworkInfo());

        switch (state.getStatus()) {
            case SCANNING:
                lastDisplayedErrorMessage = null;
                isScanning = true;
                btnScan.setText("STOP");
                updateProgressPanel(state);
                scanRadarView.startScanning();
                scanRadarView.setPhase(state.getPhase());
                scanRadarView.setProgress(state.getProgress());
                startButtonBreathingIfNeeded();

                int currentDeviceCount = state.getDevices().size();
                if (currentDeviceCount > lastBlipDeviceCount) {
                    int burst = Math.min(3, currentDeviceCount - lastBlipDeviceCount);
                    for (int i = 0; i < burst; i++) {
                        scanRadarView.emitDeviceBlip();
                    }
                    lastBlipDeviceCount = currentDeviceCount;
                }

                if (viewModel.getScanStartTime() <= 0) {
                    viewModel.setScanStartTime(System.currentTimeMillis());
                }

                startTimer();
                updateDeviceCount(currentDeviceCount);
                tvHistoryTime.setText(getString(R.string.scanning_in_progress));
                break;

            case COMPLETED:
                lastDisplayedErrorMessage = null;
                boolean wasScanning = isScanning;
                isScanning = false;
                lastBlipDeviceCount = 0;
                viewModel.setScanStartTime(-1);
                btnScan.setText("SCAN");
                hideProgressPanel();
                stopButtonBreathing();
                scanRadarView.stopScanning(wasScanning);
                stopTimer();
                loadLastScanSummary();
                break;

            case ERROR:
                isScanning = false;
                lastBlipDeviceCount = 0;
                btnScan.setText("SCAN");
                hideProgressPanel();
                stopButtonBreathing();
                scanRadarView.stopScanning(false);
                stopTimer();
                viewModel.setScanStartTime(0);
                loadLastScanSummary();
                String errorMessage = state.getErrorMessage();
                if (errorMessage != null && !errorMessage.isEmpty()
                        && !errorMessage.equals(lastDisplayedErrorMessage)) {
                    lastDisplayedErrorMessage = errorMessage;
                    SnackbarUtils.showError(requireView(), requireContext(), errorMessage);
                    if (!PermissionManager.hasLocalNetworkAccess(requireContext())
                            && getActivity() instanceof MainActivity) {
                        ((MainActivity) getActivity()).showPermissionOnboardingForLocalNetwork();
                    }
                }
                break;

            case IDLE:
                lastDisplayedErrorMessage = null;
                isScanning = false;
                lastBlipDeviceCount = 0;
                btnScan.setText("SCAN");
                hideProgressPanel();
                stopButtonBreathing();
                scanRadarView.stopScanning(false);
                stopTimer();
                viewModel.setScanStartTime(0);
                loadLastScanSummary();
                break;
        }
    }

    private void updateNetworkInfo(NetworkInfo info) {
        this.currentInfo = info;
        if (info == null) {
            tvIp.setText("X.X.X.X");
            tvGateway.setText("X.X.X.X");
            tvNet.setText("X.X.X.X/X");
            tvConnection.setText("—");

            tvIp.setTag(R.id.tag_glitch_target, null);
            tvGateway.setTag(R.id.tag_glitch_target, null);
            tvNet.setTag(R.id.tag_glitch_target, null);
            tvConnection.setTag(R.id.tag_glitch_target, null);
            return;
        }

        String newIp = info.getIp() != null ? info.getIp() : "—";
        checkAndApplyGlitch(tvIp, newIp);

        String newGateway = info.getGateway() != null ? info.getGateway() : "—";
        checkAndApplyGlitch(tvGateway, newGateway);

        String newNet = info.getNetworkAddress() != null ?
                info.getNetworkAddress() + "/" + info.getPrefix() : "—";
        checkAndApplyGlitch(tvNet, newNet);

        String newConn = info.getConnectionType() != null ? info.getConnectionType() : "—";
        checkAndApplyGlitch(tvConnection, newConn);
    }

    private void resetProgressPanelForLaunch() {
        methodBadgesContainer.removeAllViews();
        methodBadgeViews.clear();
        scrollMethodBadges.setVisibility(View.VISIBLE);
        tvPortScanDetail.setVisibility(View.GONE);
        tvPhaseLabel.setText(R.string.scan_phase_discovery);
        tvPhaseLabel.setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary));
        tvProgressCounter.setText("0%");
        scanProgressBar.setPhase(ScanState.Phase.DISCOVERY);
        scanProgressBar.setProgressImmediate(0);
        scanProgressPanel.animate().alpha(1f).setDuration(220L).start();
    }

    private void hideProgressPanel() {
        scanProgressPanel.animate().alpha(0f).setDuration(250L).start();
    }

    private void updateProgressPanel(ScanState state) {
        if (scanProgressPanel.getAlpha() < 1f) {
            scanProgressPanel.animate().alpha(1f).setDuration(250L).start();
        }
        int progress = Math.max(0, Math.min(100, state.getProgress()));
        int completed = state.getCompletedUnits();
        int total = state.getTotalUnits();

        scanProgressBar.setPhase(state.getPhase());
        scanProgressBar.setProgress(progress);

        String counterText = (total > 0)
                ? (completed + "/" + total + " · " + progress + "%")
                : (progress + "%");
        tvProgressCounter.setText(counterText);

        if (state.getPhase() == ScanState.Phase.PORT_SCAN) {
            tvPhaseLabel.setText(R.string.scan_phase_port_scan);
            tvPhaseLabel.setTextColor(isLightTheme ? 0xFF00897B : 0xFF03DAC5);
            scrollMethodBadges.setVisibility(View.GONE);
            tvPortScanDetail.setVisibility(View.VISIBLE);

            int openPortsCount = 0;
            for (DeviceInfo d : state.getDevices()) {
                if (d.getOpenPorts() != null) {
                    openPortsCount += d.getOpenPorts().size();
                }
            }
            String host = state.getCurrentHost() != null ? state.getCurrentHost() : "—";
            if (openPortsCount > 0) {
                tvPortScanDetail.setText(getResources().getQuantityString(
                        R.plurals.scan_open_ports_inline, openPortsCount, host, openPortsCount));
            } else {
                tvPortScanDetail.setText(getString(R.string.scan_ports_scanning_host, host));
            }
        } else {
            tvPhaseLabel.setText(R.string.scan_phase_discovery);
            tvPhaseLabel.setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary));
            tvPortScanDetail.setVisibility(View.GONE);
            scrollMethodBadges.setVisibility(View.VISIBLE);
            updateMethodBadges(state.getMethodProgress());
        }
    }

    private void updateMethodBadges(Map<String, Integer> methodProgress) {
        if (methodProgress == null || methodProgress.isEmpty()) {
            return;
        }
        if (!methodBadgeViews.keySet().equals(methodProgress.keySet())) {
            methodBadgesContainer.removeAllViews();
            methodBadgeViews.clear();
            float density = getResources().getDisplayMetrics().density;
            int padH = Math.round(6 * density);
            int padV = Math.round(2 * density);
            int gap = Math.round(4 * density);

            for (String methodName : methodProgress.keySet()) {
                TextView badge = new TextView(requireContext());
                badge.setText(shortMethodLabel(methodName));
                badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f);
                badge.setGravity(Gravity.CENTER);
                badge.setIncludeFontPadding(false);
                badge.setPadding(padH, padV, padH, padV);

                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                );
                lp.setMarginEnd(gap);
                badge.setLayoutParams(lp);

                methodBadgesContainer.addView(badge);
                methodBadgeViews.put(methodName, badge);
            }
        }

        float density = getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        int cornerPx = Math.round(999 * density);

        for (Map.Entry<String, Integer> entry : methodProgress.entrySet()) {
            TextView badge = methodBadgeViews.get(entry.getKey());
            if (badge == null) continue;
            int pct = entry.getValue() != null ? entry.getValue() : 0;

            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(cornerPx);

            if (pct >= 100) {
                bg.setColor(isLightTheme ? 0x2000897B : 0x2203DAC5);
                bg.setStroke(strokePx, isLightTheme ? 0x9900897B : 0xAA03DAC5);
                badge.setTextColor(isLightTheme ? 0xFF00796B : 0xFF03DAC5);
                badge.setTypeface(null, Typeface.BOLD);
                badge.setAlpha(0.90f);
            } else if (pct > 0) {
                bg.setColor(isLightTheme ? 0x1F8E2DE2 : 0x2A8E2DE2);
                bg.setStroke(strokePx, isLightTheme ? 0xCC0097C7 : 0xCC00BBFF);
                badge.setTextColor(isLightTheme ? 0xFF006F96 : 0xFFE6F9FF);
                badge.setTypeface(null, Typeface.BOLD);
                badge.setAlpha(1.0f);
            } else {
                bg.setColor(Color.TRANSPARENT);
                bg.setStroke(strokePx, isLightTheme ? 0x28000000 : 0x33FFFFFF);
                badge.setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurface));
                badge.setTypeface(null, Typeface.NORMAL);
                badge.setAlpha(0.42f);
            }
            badge.setBackground(bg);
        }
    }

    private String shortMethodLabel(String methodName) {
        if ("WS-Discovery".equals(methodName)) return "WSD";
        if ("NetBIOS".equals(methodName)) return "NB";
        if ("MDNS".equals(methodName)) return "mDNS";
        return methodName;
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

    private int resolveThemeColor(int attr) {
        TypedValue tv = new TypedValue();
        if (requireContext().getTheme().resolveAttribute(attr, tv, true)) {
            return tv.data;
        }
        return Color.WHITE;
    }

    private void startScan() {
        viewModel.clearSelectedHistoryScan();
        PreferencesManager pm = new PreferencesManager(requireContext());
        Intent intent = new Intent(requireContext(), ScanService.class);
        intent.putExtra("SCAN_LEVEL", pm.getScanLevel());
        List<String> activeMethods = pm.getActiveMethods();
        String methodStr = activeMethods.contains("AUTO") ? "AUTO" : TextUtils.join(",", activeMethods);
        intent.putExtra("SCAN_METHOD", methodStr);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            requireContext().startForegroundService(intent);
        } else {
            requireContext().startService(intent);
        }
    }

    private void stopScan() {
        Intent intent = new Intent(requireContext(), ScanService.class);
        intent.setAction("STOP_SCAN");
        requireContext().startService(intent);
        viewModel.resetScan();
    }

    private void playScanLaunchButtonAnimation() {
        cancelButtonTapAnimator();
        stopButtonBreathing();

        ObjectAnimator pressX = ObjectAnimator.ofFloat(btnScan, View.SCALE_X, btnScan.getScaleX(), 0.91f);
        ObjectAnimator pressY = ObjectAnimator.ofFloat(btnScan, View.SCALE_Y, btnScan.getScaleY(), 0.91f);
        AnimatorSet press = new AnimatorSet();
        press.playTogether(pressX, pressY);
        press.setDuration(110L);
        press.setInterpolator(new DecelerateInterpolator());

        ObjectAnimator reboundX = ObjectAnimator.ofFloat(btnScan, View.SCALE_X, 0.91f, 1.0f);
        ObjectAnimator reboundY = ObjectAnimator.ofFloat(btnScan, View.SCALE_Y, 0.91f, 1.0f);
        AnimatorSet rebound = new AnimatorSet();
        rebound.playTogether(reboundX, reboundY);
        rebound.setDuration(360L);
        rebound.setInterpolator(new OvershootInterpolator(2.2f));

        buttonTapAnimator = new AnimatorSet();
        buttonTapAnimator.playSequentially(press, rebound);
        buttonTapAnimator.addListener(new AnimatorListenerAdapter() {
            private boolean cancelled = false;

            @Override
            public void onAnimationCancel(Animator animation) {
                cancelled = true;
            }

            @Override
            public void onAnimationEnd(Animator animation) {
                buttonTapAnimator = null;
                if (!cancelled && isScanning && btnScan != null) {
                    startButtonBreathingIfNeeded();
                }
            }
        });
        buttonTapAnimator.start();
    }

    private void playScanStopButtonAnimation() {
        cancelButtonTapAnimator();
        stopButtonBreathing();

        ObjectAnimator pressX = ObjectAnimator.ofFloat(btnScan, View.SCALE_X, btnScan.getScaleX(), 0.94f);
        ObjectAnimator pressY = ObjectAnimator.ofFloat(btnScan, View.SCALE_Y, btnScan.getScaleY(), 0.94f);
        AnimatorSet press = new AnimatorSet();
        press.playTogether(pressX, pressY);
        press.setDuration(90L);
        press.setInterpolator(new DecelerateInterpolator());

        ObjectAnimator settleX = ObjectAnimator.ofFloat(btnScan, View.SCALE_X, 0.94f, 1.0f);
        ObjectAnimator settleY = ObjectAnimator.ofFloat(btnScan, View.SCALE_Y, 0.94f, 1.0f);
        AnimatorSet settle = new AnimatorSet();
        settle.playTogether(settleX, settleY);
        settle.setDuration(220L);
        settle.setInterpolator(new AccelerateDecelerateInterpolator());

        buttonTapAnimator = new AnimatorSet();
        buttonTapAnimator.playSequentially(press, settle);
        buttonTapAnimator.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animation) {
                buttonTapAnimator = null;
            }
        });
        buttonTapAnimator.start();
    }

    private void startButtonBreathingIfNeeded() {
        if ((buttonTapAnimator != null && buttonTapAnimator.isRunning())
                || (buttonBreathAnimator != null && buttonBreathAnimator.isRunning())) {
            return;
        }
        ObjectAnimator breathX = ObjectAnimator.ofFloat(btnScan, View.SCALE_X, 1.0f, 1.025f);
        ObjectAnimator breathY = ObjectAnimator.ofFloat(btnScan, View.SCALE_Y, 1.0f, 1.025f);
        breathX.setRepeatCount(ValueAnimator.INFINITE);
        breathX.setRepeatMode(ValueAnimator.REVERSE);
        breathY.setRepeatCount(ValueAnimator.INFINITE);
        breathY.setRepeatMode(ValueAnimator.REVERSE);

        buttonBreathAnimator = new AnimatorSet();
        buttonBreathAnimator.playTogether(breathX, breathY);
        buttonBreathAnimator.setDuration(1200L);
        buttonBreathAnimator.setInterpolator(new AccelerateDecelerateInterpolator());
        buttonBreathAnimator.start();
    }

    private void stopButtonBreathing() {
        if (buttonBreathAnimator != null) {
            buttonBreathAnimator.cancel();
            buttonBreathAnimator = null;
        }
        if (btnScan != null && (buttonTapAnimator == null || !buttonTapAnimator.isRunning())) {
            btnScan.animate().scaleX(1f).scaleY(1f).setDuration(180L).start();
        }
    }

    private void cancelButtonTapAnimator() {
        if (buttonTapAnimator != null) {
            buttonTapAnimator.cancel();
            buttonTapAnimator = null;
        }
    }

    @Override
    public void onResume() {
        super.onResume();
        if (!isScanning) {
            loadLastScanSummary();
        }
        updateHistoryFooterUi();
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        stopTimer();
        cancelButtonTapAnimator();
        if (buttonBreathAnimator != null) {
            buttonBreathAnimator.cancel();
            buttonBreathAnimator = null;
        }
        if (scanRadarView != null) {
            scanRadarView.stopImmediately();
        }
        methodBadgeViews.clear();
    }

    private void checkAndApplyGlitch(TextView textView, String newText) {
        String lastTarget = (String) textView.getTag(R.id.tag_glitch_target);
        if (newText.equals(lastTarget)) return;
        applyGlitchEffect(textView, newText);
    }

    private void applyGlitchEffect(final TextView textView, final String targetText) {
        textView.setTag(R.id.tag_glitch_target, targetText);
        final int duration = 120;
        final int totalFrames = 4;
        android.animation.ValueAnimator animator = android.animation.ValueAnimator.ofInt(0, totalFrames);
        animator.setDuration(duration);
        animator.setInterpolator(new android.view.animation.LinearInterpolator());
        animator.addUpdateListener(animation -> {
            int frame = (int) animation.getAnimatedValue();
            if (frame == totalFrames) {
                textView.setText(targetText);
            } else {
                textView.setText(generateRandomBinary(targetText.length()));
            }
        });
        animator.start();
    }

    private String generateRandomBinary(int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            sb.append(Math.random() > 0.5 ? "1" : "0");
        }
        return sb.toString();
    }

    private void startTimer() {
        if (timerRunning) return;
        timerRunning = true;
        timerHandler = new Handler(Looper.getMainLooper());
        timerRunnable = new Runnable() {
            @Override
            public void run() {
                if (!timerRunning) return;
                long start = viewModel.getScanStartTime();
                if (start > 0) {
                    long elapsedSeconds = (System.currentTimeMillis() - start) / 1000;
                    tvTimeElapsed.setText(elapsedSeconds + " s");
                    timerHandler.postDelayed(this, 1000);
                }
            }
        };
        timerHandler.post(timerRunnable);
    }

    private void stopTimer() {
        if (timerRunning) {
            timerRunning = false;
            if (timerHandler != null) {
                timerHandler.removeCallbacks(timerRunnable);
            }
        }
    }

    private void updateDeviceCount(int count) {
        tvDevicesCount.setText(String.valueOf(count));
    }

    private void updateHistoryCard(long timestamp, int deviceCount, long durationSeconds) {
        String dateStr = new SimpleDateFormat(getString(R.string.date_format), Locale.getDefault())
                .format(new Date(timestamp));
        tvHistoryTime.setText(dateStr);
        tvDevicesCount.setText(String.valueOf(deviceCount));
        tvTimeElapsed.setText(durationSeconds + " s");
    }

    private void loadLastScanSummary() {
        PreferencesManager pm = new PreferencesManager(requireContext());
        List<ScanRecord> history = pm.getScanHistory();
        if (!history.isEmpty()) {
            ScanRecord last = history.get(0);
            updateHistoryCard(last.getTimestamp(), last.getDeviceCount(), last.getDurationSec());
        } else {
            tvHistoryTime.setText(getString(R.string.history_time_default));
            tvDevicesCount.setText("0");
            tvTimeElapsed.setText("0 s");
        }
        updateHistoryFooterUi();
    }

    private void exportScanHistory() {
        PreferencesManager pm = new PreferencesManager(requireContext());
        String json = pm.exportScanHistory();
        Intent shareIntent = new Intent(Intent.ACTION_SEND);
        shareIntent.setType("text/plain");
        shareIntent.putExtra(Intent.EXTRA_TEXT, json);
        startActivity(Intent.createChooser(shareIntent, getString(R.string.adv_settings_export_title)));
    }

    private void showImportHistoryDialog() {
        ImportConfigDialogFragment dialog = ImportConfigDialogFragment.newInstance(ImportConfigDialogFragment.TYPE_SCAN_HISTORY);
        dialog.setImportListener(this);
        dialog.show(getChildFragmentManager(), "import_scan_history");
    }

    @Override
    public void onImportSuccess() {
        loadLastScanSummary();
        PreferencesManager pm = new PreferencesManager(requireContext());
        List<ScanRecord> history = pm.getScanHistory();
        if (!history.isEmpty()) {
            ScanRecord last = history.get(0);
            ScanRepository.getInstance().selectHistoryScan(last);
        }
    }

    @Override
    public void onImportSuccess(ScanRecord importedRecord) {
        loadLastScanSummary();
        if (importedRecord != null && importedRecord.getDevices() != null) {
            ScanRepository.getInstance().selectHistoryScan(importedRecord);
        } else {
            PreferencesManager pm = new PreferencesManager(requireContext());
            List<ScanRecord> history = pm.getScanHistory();
            if (!history.isEmpty()) {
                ScanRecord last = history.get(0);
                ScanRepository.getInstance().selectHistoryScan(last);
            }
        }
    }
}