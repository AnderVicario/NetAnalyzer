package com.av19.netanalyzer.ui.home;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.ui.base.BaseActivity;
import com.av19.netanalyzer.ui.settings.ProUpgradeActivity;
import com.av19.netanalyzer.utils.PreferencesManager;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.gson.GsonBuilder;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class ScanHistoryActivity extends BaseActivity implements ScanHistoryAdapter.Listener {

    private View rootView;
    private ImageButton btnClearHistory;
    private TextView tvCountSubtitle;
    private RecyclerView recyclerView;
    private LinearLayout emptyContainer;

    private PreferencesManager preferencesManager;
    private ScanRepository scanRepository;
    private ScanHistoryAdapter adapter;

    private final Handler liveTimerHandler = new Handler(Looper.getMainLooper());
    private boolean liveTimerRunning = false;
    private boolean wasScanning = false;
    @Nullable
    private ScanState latestScanState;

    private final Runnable liveTimerRunnable = new Runnable() {
        @Override
        public void run() {
            if (!liveTimerRunning) return;
            updateAdapterLiveState();
            liveTimerHandler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (!ProManager.getInstance(this).hasAccess(ProFeature.FULL_HISTORY)) {
            startActivity(ProUpgradeActivity.createIntent(this, ProFeature.FULL_HISTORY));
            finish();
            return;
        }

        setContentView(R.layout.activity_scan_history);

        rootView = findViewById(R.id.scanHistoryRoot);
        EdgeToEdge.enable(this);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        toolbar.setNavigationOnClickListener(v -> finish());

        btnClearHistory = findViewById(R.id.btnClearHistory);
        tvCountSubtitle = findViewById(R.id.tvHistoryCountSubtitle);
        recyclerView = findViewById(R.id.recyclerViewHistory);
        emptyContainer = findViewById(R.id.emptyHistoryContainer);

        preferencesManager = new PreferencesManager(this);
        scanRepository = ScanRepository.getInstance();

        adapter = new ScanHistoryAdapter(this, this);
        recyclerView.setLayoutManager(new LinearLayoutManager(this));
        recyclerView.setAdapter(adapter);

        btnClearHistory.setOnClickListener(v -> confirmClearAll());

        loadHistory();

        scanRepository.getScanState().observe(this, state -> {
            latestScanState = state;
            boolean scanning = state != null && state.getStatus() == ScanState.Status.SCANNING;
            if (wasScanning && state != null && state.getStatus() == ScanState.Status.COMPLETED) {
                loadHistory();
            }
            wasScanning = scanning;
            if (scanning) {
                startLiveTimer();
            } else {
                stopLiveTimer();
            }
            updateAdapterLiveState();
            updateEmptyAndHeaderUi();
        });

        scanRepository.getSelectedHistoryScan().observe(this, selected -> {
            adapter.setSelectedHistoryTimestamp(selected != null ? selected.getTimestamp() : null);
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (preferencesManager != null) {
            loadHistory();
        }
    }

    @Override
    protected void onDestroy() {
        stopLiveTimer();
        super.onDestroy();
    }

    private void loadHistory() {
        List<ScanRecord> history = preferencesManager.getScanHistory();
        adapter.setRecords(history);
        updateEmptyAndHeaderUi();
    }

    private void updateAdapterLiveState() {
        long startTime = scanRepository.getLiveScanStartTime();
        long elapsedSec = (startTime > 0L)
                ? Math.max(0L, (System.currentTimeMillis() - startTime) / 1000L)
                : 0L;
        adapter.setLiveState(latestScanState, elapsedSec);
    }

    private void updateEmptyAndHeaderUi() {
        int recordCount = adapter.getRecordCount();
        boolean hasItems = adapter.getItemCount() > 0;
        tvCountSubtitle.setText(getString(R.string.scan_history_count_subtitle, recordCount, ProManager.PRO_MAX_HISTORY));
        btnClearHistory.setVisibility(recordCount > 0 ? View.VISIBLE : View.GONE);
        recyclerView.setVisibility(hasItems ? View.VISIBLE : View.GONE);
        emptyContainer.setVisibility(hasItems ? View.GONE : View.VISIBLE);
    }

    private void startLiveTimer() {
        if (liveTimerRunning) return;
        liveTimerRunning = true;
        liveTimerHandler.post(liveTimerRunnable);
    }

    private void stopLiveTimer() {
        if (!liveTimerRunning) return;
        liveTimerRunning = false;
        liveTimerHandler.removeCallbacks(liveTimerRunnable);
    }

    private String formatDate(long timestamp) {
        return new SimpleDateFormat(getString(R.string.date_format), Locale.getDefault())
                .format(new Date(timestamp));
    }

    @Override
    public void onSelectLiveScan() {
        rootView.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
        scanRepository.clearSelectedHistoryScan();
        SnackbarUtils.showSuccess(rootView, this, getString(R.string.history_live_loaded_snackbar));
    }

    @Override
    public void onSelectRecord(@NonNull ScanRecord record) {
        rootView.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
        scanRepository.selectHistoryScan(record);
        String msg = getString(R.string.history_loaded_snackbar, formatDate(record.getTimestamp()));
        SnackbarUtils.showSuccess(rootView, this, msg);
    }

    @Override
    public void onCopyRecordJson(@NonNull ScanRecord record) {
        rootView.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
        String json = new GsonBuilder().setPrettyPrinting().create().toJson(record);
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("scan_record", json));
            SnackbarUtils.showSuccess(rootView, this, getString(R.string.history_record_copied));
        }
    }

    @Override
    public void onDeleteRecord(@NonNull ScanRecord record) {
        String dateStr = formatDate(record.getTimestamp());
        new MaterialAlertDialogBuilder(this, R.style.RoundedDialog)
                .setTitle(R.string.history_delete_dialog_title)
                .setMessage(getString(R.string.history_delete_dialog_message, dateStr))
                .setNegativeButton(R.string.adv_settings_import_btn_negative, null)
                .setPositiveButton(R.string.history_delete_confirm, (dialog, which) -> {
                    boolean deleted = preferencesManager.deleteScanRecord(record.getTimestamp());
                    if (deleted) {
                        ScanRecord selected = scanRepository.getSelectedHistoryScanValue();
                        if (selected != null && selected.getTimestamp() == record.getTimestamp()) {
                            scanRepository.clearSelectedHistoryScan();
                        }
                        loadHistory();
                        SnackbarUtils.showSuccess(rootView, this, getString(R.string.history_record_deleted));
                    }
                })
                .show();
    }

    private void confirmClearAll() {
        int count = adapter.getRecordCount();
        if (count == 0) return;
        new MaterialAlertDialogBuilder(this, R.style.RoundedDialog)
                .setTitle(R.string.history_clear_all_dialog_title)
                .setMessage(getString(R.string.history_clear_all_dialog_message, count))
                .setNegativeButton(R.string.adv_settings_import_btn_negative, null)
                .setPositiveButton(R.string.history_clear_all_confirm, (dialog, which) -> {
                    preferencesManager.clearScanHistory();
                    scanRepository.clearSelectedHistoryScan();
                    loadHistory();
                    SnackbarUtils.showSuccess(rootView, this, getString(R.string.history_cleared_snackbar));
                })
                .show();
    }
}
