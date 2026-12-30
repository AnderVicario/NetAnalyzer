package com.av19.netanalyzer.ui.home;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.recyclerview.widget.RecyclerView;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.google.android.material.card.MaterialCardView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class ScanHistoryAdapter extends RecyclerView.Adapter<ScanHistoryAdapter.ViewHolder> {

    public interface Listener {
        void onSelectLiveScan();

        void onSelectRecord(@NonNull ScanRecord record);

        void onCopyRecordJson(@NonNull ScanRecord record);

        void onDeleteRecord(@NonNull ScanRecord record);
    }

    private final Listener listener;
    private final boolean isLightTheme;
    private final List<ScanRecord> records = new ArrayList<>();
    @Nullable
    private ScanState liveScanState;
    private boolean hasLiveScan = false;
    private long liveElapsedSec = 0L;
    private boolean isLatestLiveCompleted = false;
    @Nullable
    private Long selectedHistoryTimestamp = null;

    public ScanHistoryAdapter(@NonNull Context context, @NonNull Listener listener) {
        this.listener = listener;
        this.isLightTheme = detectLightTheme(context);
    }

    public void setRecords(@NonNull List<ScanRecord> newRecords) {
        records.clear();
        records.addAll(newRecords);
        notifyDataSetChanged();
    }

    public void setLiveState(@Nullable ScanState state, long elapsedSec) {
        this.liveScanState = state;
        this.hasLiveScan = state != null && state.getStatus() == ScanState.Status.SCANNING;
        this.isLatestLiveCompleted = state != null && state.getStatus() == ScanState.Status.COMPLETED;
        this.liveElapsedSec = Math.max(0L, elapsedSec);
        notifyDataSetChanged();
    }

    public void setSelectedHistoryTimestamp(@Nullable Long timestamp) {
        if ((selectedHistoryTimestamp == null && timestamp == null)
                || (selectedHistoryTimestamp != null && selectedHistoryTimestamp.equals(timestamp))) {
            return;
        }
        this.selectedHistoryTimestamp = timestamp;
        notifyDataSetChanged();
    }

    public int getRecordCount() {
        return records.size();
    }

    public boolean hasLiveScan() {
        return hasLiveScan;
    }

    @Override
    public int getItemCount() {
        return records.size() + (hasLiveScan ? 1 : 0);
    }

    @NonNull
    @Override
    public ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_scan_history, parent, false);
        return new ViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull ViewHolder holder, int position) {
        if (hasLiveScan && position == 0) {
            bindLiveScan(holder);
        } else {
            int recordIndex = hasLiveScan ? position - 1 : position;
            bindRecord(holder, records.get(recordIndex), recordIndex);
        }
    }

    private void bindLiveScan(@NonNull ViewHolder holder) {
        Context ctx = holder.itemView.getContext();
        int accentColor = resolveAccentColor();
        boolean isLoaded = selectedHistoryTimestamp == null;

        holder.ivItemIcon.setImageResource(R.drawable.ic_scan);
        holder.ivItemIcon.setColorFilter(accentColor);
        holder.tvItemTitle.setText(R.string.history_live_scan_title);
        holder.tvItemTitle.setTextColor(accentColor);

        int progress = liveScanState != null ? Math.max(0, Math.min(100, liveScanState.getProgress())) : 0;
        holder.tvLiveProgress.setVisibility(View.VISIBLE);
        holder.tvLiveProgress.setText(progress + "%");
        holder.tvLiveProgress.setTextColor(accentColor);

        holder.progressLiveScan.setVisibility(View.VISIBLE);
        holder.progressLiveScan.setProgress(progress);

        holder.btnCopyJson.setVisibility(View.GONE);
        holder.btnDeleteScan.setVisibility(View.GONE);

        NetworkInfo info = liveScanState != null ? liveScanState.getNetworkInfo() : null;
        String meta = buildLiveMetadata(info);
        if (meta != null) {
            holder.tvItemMetadata.setText(meta);
            holder.tvItemMetadata.setVisibility(View.VISIBLE);
        } else {
            holder.tvItemMetadata.setVisibility(View.GONE);
        }

        int deviceCount = (liveScanState != null && liveScanState.getDevices() != null)
                ? liveScanState.getDevices().size() : 0;
        holder.tvItemDevicesCount.setText(String.valueOf(deviceCount));
        holder.tvItemDuration.setText(liveElapsedSec + " s");

        styleStatusBadge(holder.tvItemStatusBadge, isLoaded ? R.string.history_badge_loaded : R.string.history_badge_live, isLoaded);
        holder.cardHistoryItem.setStrokeColor(isLoaded ? accentColor : resolveSubtleStrokeColor());
        holder.cardHistoryItem.setStrokeWidth(Math.round(ctx.getResources().getDisplayMetrics().density));

        holder.cardHistoryItem.setOnClickListener(v -> listener.onSelectLiveScan());
    }

    private void bindRecord(@NonNull ViewHolder holder, @NonNull ScanRecord record, int recordIndex) {
        Context ctx = holder.itemView.getContext();
        int accentColor = resolveAccentColor();
        boolean isLoaded = (selectedHistoryTimestamp != null && selectedHistoryTimestamp == record.getTimestamp())
                || (selectedHistoryTimestamp == null && !hasLiveScan && isLatestLiveCompleted && recordIndex == 0);

        holder.ivItemIcon.setImageResource(R.drawable.ic_document);
        holder.ivItemIcon.setColorFilter(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));

        String formattedDate = new SimpleDateFormat(ctx.getString(R.string.date_format), Locale.getDefault())
                .format(new Date(record.getTimestamp()));
        holder.tvItemTitle.setText(formattedDate);
        holder.tvItemTitle.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnBackground));

        holder.tvLiveProgress.setVisibility(View.GONE);
        holder.progressLiveScan.setVisibility(View.GONE);

        holder.btnCopyJson.setVisibility(View.VISIBLE);
        holder.btnDeleteScan.setVisibility(View.VISIBLE);

        String meta = buildRecordMetadata(ctx, record);
        if (meta != null) {
            holder.tvItemMetadata.setText(meta);
            holder.tvItemMetadata.setVisibility(View.VISIBLE);
        } else {
            holder.tvItemMetadata.setVisibility(View.GONE);
        }

        holder.tvItemDevicesCount.setText(String.valueOf(record.getDeviceCount()));
        holder.tvItemDuration.setText(record.getDurationSec() + " s");

        if (isLoaded) {
            styleStatusBadge(holder.tvItemStatusBadge, R.string.history_badge_loaded, true);
            holder.cardHistoryItem.setStrokeColor(accentColor);
        } else {
            holder.tvItemStatusBadge.setVisibility(View.GONE);
            holder.cardHistoryItem.setStrokeColor(Color.TRANSPARENT);
        }
        holder.cardHistoryItem.setStrokeWidth(Math.round(ctx.getResources().getDisplayMetrics().density));

        holder.cardHistoryItem.setOnClickListener(v -> listener.onSelectRecord(record));
        holder.btnCopyJson.setOnClickListener(v -> listener.onCopyRecordJson(record));
        holder.btnDeleteScan.setOnClickListener(v -> listener.onDeleteRecord(record));
    }

    private void styleStatusBadge(@NonNull TextView badge, int textRes, boolean primaryHighlight) {
        float density = badge.getResources().getDisplayMetrics().density;
        int fillColor;
        int strokeColor;
        int textColor;
        if (primaryHighlight) {
            fillColor = isLightTheme ? 0x1F6200EE : 0x2903DAC5;
            strokeColor = isLightTheme ? 0x886200EE : 0xAA03DAC5;
            textColor = isLightTheme ? 0xFF6200EE : 0xFF03DAC5;
        } else {
            fillColor = isLightTheme ? 0x1A00897B : 0x24BB86FC;
            strokeColor = isLightTheme ? 0x7700897B : 0x88BB86FC;
            textColor = isLightTheme ? 0xFF00796B : 0xFFBB86FC;
        }
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(fillColor);
        bg.setStroke(Math.max(1, Math.round(density)), strokeColor);
        badge.setBackground(bg);
        badge.setTextColor(textColor);
        badge.setText(textRes);
        badge.setVisibility(View.VISIBLE);
    }

    @Nullable
    public static String buildRecordMetadata(@NonNull Context ctx, @NonNull ScanRecord record) {
        List<String> parts = new ArrayList<>();
        boolean hasNetworkLabel = false;
        if (!TextUtils.isEmpty(record.getNetworkName())) {
            parts.add(record.getNetworkName());
            hasNetworkLabel = true;
        }
        if (!TextUtils.isEmpty(record.getNetworkCidr())) {
            parts.add(record.getNetworkCidr());
            hasNetworkLabel = true;
        }
        if (!hasNetworkLabel && !TextUtils.isEmpty(record.getConnectionType())) {
            parts.add(record.getConnectionType());
        }
        if (!TextUtils.isEmpty(record.getScanLevel())) {
            parts.add(ctx.getString(R.string.history_ports_level_format, record.getScanLevel()));
        }
        return parts.isEmpty() ? null : TextUtils.join(" · ", parts);
    }

    @Nullable
    private String buildLiveMetadata(@Nullable NetworkInfo info) {
        if (info == null) return null;
        List<String> parts = new ArrayList<>();
        boolean hasNetworkLabel = false;
        if (!TextUtils.isEmpty(info.getSsid())) {
            parts.add(info.getSsid());
            hasNetworkLabel = true;
        }
        if (!TextUtils.isEmpty(info.getNetworkAddress())) {
            parts.add(info.getNetworkAddress() + "/" + info.getPrefix());
            hasNetworkLabel = true;
        }
        if (!hasNetworkLabel && !TextUtils.isEmpty(info.getConnectionType())) {
            parts.add(info.getConnectionType());
        }
        return parts.isEmpty() ? null : TextUtils.join(" · ", parts);
    }

    private int resolveAccentColor() {
        return isLightTheme ? 0xFF6200EE : 0xFF03DAC5;
    }

    private int resolveSubtleStrokeColor() {
        return isLightTheme ? 0x5500897B : 0x66BB86FC;
    }

    private static boolean detectLightTheme(@NonNull Context context) {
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

    private static int resolveThemeColor(@NonNull Context context, int attr) {
        TypedValue tv = new TypedValue();
        if (context.getTheme().resolveAttribute(attr, tv, true)) {
            return tv.data;
        }
        return Color.WHITE;
    }

    static class ViewHolder extends RecyclerView.ViewHolder {
        final MaterialCardView cardHistoryItem;
        final ImageView ivItemIcon;
        final TextView tvItemTitle;
        final TextView tvItemStatusBadge;
        final TextView tvLiveProgress;
        final ImageButton btnCopyJson;
        final ImageButton btnDeleteScan;
        final TextView tvItemMetadata;
        final ProgressBar progressLiveScan;
        final TextView tvItemDevicesCount;
        final TextView tvItemDuration;

        ViewHolder(@NonNull View itemView) {
            super(itemView);
            cardHistoryItem = itemView.findViewById(R.id.cardHistoryItem);
            ivItemIcon = itemView.findViewById(R.id.ivItemIcon);
            tvItemTitle = itemView.findViewById(R.id.tvItemTitle);
            tvItemStatusBadge = itemView.findViewById(R.id.tvItemStatusBadge);
            tvLiveProgress = itemView.findViewById(R.id.tvLiveProgress);
            btnCopyJson = itemView.findViewById(R.id.btnCopyJson);
            btnDeleteScan = itemView.findViewById(R.id.btnDeleteScan);
            tvItemMetadata = itemView.findViewById(R.id.tvItemMetadata);
            progressLiveScan = itemView.findViewById(R.id.progressLiveScan);
            tvItemDevicesCount = itemView.findViewById(R.id.tvItemDevicesCount);
            tvItemDuration = itemView.findViewById(R.id.tvItemDuration);
        }
    }
}
