package com.av19.netanalyzer.ui.devices;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.LinearSmoothScroller;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.SimpleItemAnimator;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.ui.home.ScanHistoryAdapter;
import com.av19.netanalyzer.viewmodel.ScanViewModel;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class DevicesFragment extends Fragment {

    private ScanViewModel viewModel;
    private RecyclerView recyclerView;
    private TextView emptyView;
    private LinearLayout historyBannerContainer;
    private ImageView historyBannerIcon;
    private TextView historyBannerTitle;
    private TextView historyBannerSubtitle;
    private TextView historyBannerActionPill;
    private ImageView historyBannerCloseButton;
    private LinearLayout searchControlsContainer;
    private LinearLayout searchBarContainer;
    private ImageView searchIcon;
    private EditText searchEditText;
    private ImageView searchClearButton;
    private LinearLayout filterChipsContainer;
    private LinearLayout filterStatusRow;
    private TextView filterResultCount;
    private TextView filterClearAction;
    private LinearLayout emptyFilterView;
    private TextView emptyFilterClearButton;

    private DeviceAdapter adapter;
    private Runnable pendingScrollCheck;
    private boolean isLightTheme;

    private List<DeviceInfo> allDevices = new ArrayList<>();
    private List<DeviceFilter.QuickFilter> renderedFilters = Collections.emptyList();
    private DeviceFilter.QuickFilter activeQuickFilter = DeviceFilter.QuickFilter.ALL;
    private String currentQuery = "";
    @Nullable
    private ScanState latestLiveState;
    @Nullable
    private ScanRecord selectedHistoryRecord;

    public DevicesFragment() {
        super(R.layout.fragment_devices);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        Context ctx = requireContext();
        isLightTheme = detectLightTheme(ctx);

        recyclerView = view.findViewById(R.id.recyclerViewDevices);
        emptyView = view.findViewById(R.id.emptyView);
        historyBannerContainer = view.findViewById(R.id.historyBannerContainer);
        historyBannerIcon = view.findViewById(R.id.historyBannerIcon);
        historyBannerTitle = view.findViewById(R.id.historyBannerTitle);
        historyBannerSubtitle = view.findViewById(R.id.historyBannerSubtitle);
        historyBannerActionPill = view.findViewById(R.id.historyBannerActionPill);
        historyBannerCloseButton = view.findViewById(R.id.historyBannerCloseButton);
        searchControlsContainer = view.findViewById(R.id.searchControlsContainer);
        searchBarContainer = view.findViewById(R.id.searchBarContainer);
        searchIcon = view.findViewById(R.id.searchIcon);
        searchEditText = view.findViewById(R.id.searchEditText);
        searchClearButton = view.findViewById(R.id.searchClearButton);
        filterChipsContainer = view.findViewById(R.id.filterChipsContainer);
        filterStatusRow = view.findViewById(R.id.filterStatusRow);
        filterResultCount = view.findViewById(R.id.filterResultCount);
        filterClearAction = view.findViewById(R.id.filterClearAction);
        emptyFilterView = view.findViewById(R.id.emptyFilterView);
        emptyFilterClearButton = view.findViewById(R.id.emptyFilterClearButton);

        LinearLayoutManager layoutManager = new LinearLayoutManager(ctx);
        recyclerView.setLayoutManager(layoutManager);
        RecyclerView.ItemAnimator itemAnimator = recyclerView.getItemAnimator();
        if (itemAnimator instanceof SimpleItemAnimator) {
            ((SimpleItemAnimator) itemAnimator).setSupportsChangeAnimations(false);
        }
        adapter = new DeviceAdapter(new ArrayList<>());
        adapter.setOnDeviceExpandListener(position -> smoothScrollToExpandedDevice(layoutManager, position));
        adapter.setOnPortClickListener(this::showPortDetails);
        recyclerView.setAdapter(adapter);

        recyclerView.addOnScrollListener(new RecyclerView.OnScrollListener() {
            @Override
            public void onScrollStateChanged(@NonNull RecyclerView rv, int newState) {
                if (newState == RecyclerView.SCROLL_STATE_DRAGGING) {
                    hideKeyboard();
                }
            }
        });

        setupSearchControls(ctx);
        setupHistoryBanner(ctx);

        viewModel = new ViewModelProvider(requireActivity()).get(ScanViewModel.class);
        viewModel.getScanState().observe(getViewLifecycleOwner(), state -> {
            latestLiveState = state;
            renderDevicesState();
        });
        viewModel.getSelectedHistoryScan().observe(getViewLifecycleOwner(), record -> {
            selectedHistoryRecord = record;
            renderDevicesState();
        });
    }

    private void setupHistoryBanner(@NonNull Context ctx) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        int accentColor = isLightTheme ? 0xFF6200EE : 0xFF03DAC5;

        GradientDrawable bannerBg = new GradientDrawable();
        bannerBg.setCornerRadius(12f * density);
        bannerBg.setColor(isLightTheme ? 0x126200EE : 0x1A03DAC5);
        bannerBg.setStroke(strokePx, isLightTheme ? 0x556200EE : 0x6603DAC5);
        historyBannerContainer.setBackground(bannerBg);
        historyBannerIcon.setColorFilter(accentColor);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setCornerRadius(999f * density);
        pillBg.setColor(isLightTheme ? 0x1F6200EE : 0x2903DAC5);
        pillBg.setStroke(strokePx, isLightTheme ? 0x886200EE : 0xAA03DAC5);
        historyBannerActionPill.setBackground(pillBg);
        historyBannerActionPill.setTextColor(accentColor);

        View.OnClickListener clearHistorySelection = v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            viewModel.clearSelectedHistoryScan();
        };
        historyBannerActionPill.setOnClickListener(clearHistorySelection);
        historyBannerCloseButton.setOnClickListener(clearHistorySelection);
    }

    private void setupSearchControls(@NonNull Context ctx) {
        applySearchBarBackground(ctx, false);
        styleAccentActionPill(ctx, emptyFilterClearButton);

        searchEditText.setOnFocusChangeListener((v, hasFocus) -> {
            if (!isAdded()) return;
            applySearchBarBackground(requireContext(), hasFocus);
            searchIcon.setAlpha(hasFocus ? 0.95f : 0.65f);
        });

        searchEditText.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                String nextQuery = s != null ? s.toString() : "";
                if (nextQuery.equals(currentQuery)) {
                    return;
                }
                currentQuery = nextQuery;
                searchClearButton.setVisibility(currentQuery.isEmpty() ? View.GONE : View.VISIBLE);
                applyFilters();
            }
        });

        searchEditText.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                hideKeyboard();
                searchEditText.clearFocus();
                return true;
            }
            return false;
        });

        searchClearButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            searchEditText.setText("");
            searchEditText.requestFocus();
        });

        View.OnClickListener clearAllListener = v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            clearAllFilters();
        };
        filterClearAction.setOnClickListener(clearAllListener);
        emptyFilterClearButton.setOnClickListener(clearAllListener);
    }

    private void clearAllFilters() {
        activeQuickFilter = DeviceFilter.QuickFilter.ALL;
        currentQuery = "";
        searchEditText.setText("");
        searchClearButton.setVisibility(View.GONE);
        searchEditText.clearFocus();
        hideKeyboard();
        rebuildFilterChips(requireContext(), renderedFilters);
        applyFilters();
    }

    private void applySearchBarBackground(@NonNull Context ctx, boolean focused) {
        float density = ctx.getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999 * density);
        int strokePx = Math.max(1, Math.round(density));
        if (focused) {
            bg.setColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface));
            bg.setStroke(strokePx, isLightTheme ? 0x886200EE : 0x8800BBFF);
        } else {
            bg.setColor(resolveThemeColor(ctx, android.R.attr.colorBackground));
            bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
        }
        searchBarContainer.setBackground(bg);
    }

    private void styleAccentActionPill(@NonNull Context ctx, @NonNull TextView view) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999 * density);
        bg.setColor(isLightTheme ? 0x1A6200EE : 0x2600BBFF);
        bg.setStroke(strokePx, isLightTheme ? 0x886200EE : 0xAA00BBFF);
        view.setBackground(bg);
        view.setTextColor(isLightTheme ? 0xFF6200EE : 0xFFB8EEFF);
    }

    private void rebuildFilterChips(@NonNull Context ctx, @NonNull List<DeviceFilter.QuickFilter> filters) {
        filterChipsContainer.removeAllViews();
        float density = ctx.getResources().getDisplayMetrics().density;
        int padH = Math.round(13 * density);
        int padV = Math.round(7 * density);
        int gap = Math.round(7 * density);
        int strokePx = Math.max(1, Math.round(density));

        for (int i = 0; i < filters.size(); i++) {
            final DeviceFilter.QuickFilter filter = filters.get(i);
            boolean active = filter == activeQuickFilter;

            TextView chip = new TextView(ctx);
            chip.setText(labelForFilter(ctx, filter));
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            chip.setTypeface(null, active ? Typeface.BOLD : Typeface.NORMAL);
            chip.setIncludeFontPadding(false);
            chip.setPadding(padH, padV, padH, padV);
            chip.setClickable(true);
            chip.setFocusable(true);

            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(999 * density);
            if (active) {
                bg.setColor(isLightTheme ? 0x1F6200EE : 0x2600BBFF);
                bg.setStroke(strokePx, isLightTheme ? 0xAA6200EE : 0xBB00BBFF);
                chip.setTextColor(isLightTheme ? 0xFF6200EE : 0xFFB8EEFF);
            } else {
                bg.setColor(isLightTheme ? 0x0D000000 : 0x14FFFFFF);
                bg.setStroke(strokePx, isLightTheme ? 0x22000000 : 0x26FFFFFF);
                chip.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            }
            chip.setBackground(bg);

            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
            );
            if (i < filters.size() - 1) {
                lp.setMarginEnd(gap);
            }
            chip.setLayoutParams(lp);

            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (activeQuickFilter == filter) {
                    if (filter == DeviceFilter.QuickFilter.ALL) {
                        return;
                    }
                    activeQuickFilter = DeviceFilter.QuickFilter.ALL;
                } else {
                    activeQuickFilter = filter;
                }
                rebuildFilterChips(requireContext(), renderedFilters);
                applyFilters();
            });

            filterChipsContainer.addView(chip);
        }
    }

    private String labelForFilter(@NonNull Context ctx, @NonNull DeviceFilter.QuickFilter filter) {
        switch (filter) {
            case OPEN_PORTS:
                return ctx.getString(R.string.filter_open_ports);
            case SERVICES:
                return ctx.getString(R.string.filter_services);
            case NETWORK:
                return ctx.getString(R.string.filter_network);
            case MEDIA:
                return ctx.getString(R.string.filter_media);
            case PRINTERS:
                return ctx.getString(R.string.filter_printers);
            case SERVERS_NAS:
                return ctx.getString(R.string.filter_servers);
            case COMPUTERS:
                return ctx.getString(R.string.filter_computers);
            case MOBILE:
                return ctx.getString(R.string.filter_mobile);
            case ALL:
            default:
                return ctx.getString(R.string.filter_all);
        }
    }

    private void hideKeyboard() {
        if (!isAdded() || searchEditText == null) return;
        InputMethodManager imm = (InputMethodManager) requireContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(searchEditText.getWindowToken(), 0);
        }
    }

    @Override
    public void onDestroyView() {
        if (recyclerView != null && pendingScrollCheck != null) {
            recyclerView.removeCallbacks(pendingScrollCheck);
        }
        pendingScrollCheck = null;
        super.onDestroyView();
    }

    private void showPortDetails(@NonNull DeviceUiModel device, @NonNull DeviceUiModel.PortChip portChip) {
        if (!isAdded()) return;
        if (getChildFragmentManager().findFragmentByTag(PortDetailsBottomSheet.TAG) != null) {
            return;
        }
        String ip = device.ip != null ? device.ip : "";
        String title = device.title != null ? device.title : "";
        PortDetailsBottomSheet sheet = PortDetailsBottomSheet.newInstance(ip, title, portChip.port, portChip.serviceName);
        sheet.show(getChildFragmentManager(), PortDetailsBottomSheet.TAG);
    }

    private void smoothScrollToExpandedDevice(LinearLayoutManager layoutManager, int position) {
        if (recyclerView == null || !isAdded()) return;
        if (pendingScrollCheck != null) {
            recyclerView.removeCallbacks(pendingScrollCheck);
            pendingScrollCheck = null;
        }
        final int expectedHeight = adapter.getLastExpandedExpectedHeight();
        recyclerView.post(() -> {
            if (!isAdded() || recyclerView == null || adapter.getExpandedPosition() != position) return;
            scrollToPositionIfNeeded(layoutManager, position, expectedHeight);
        });
        pendingScrollCheck = () -> {
            pendingScrollCheck = null;
            if (!isAdded() || recyclerView == null || adapter.getExpandedPosition() != position) return;
            scrollToPositionIfNeeded(layoutManager, position, 0);
        };
        recyclerView.postDelayed(pendingScrollCheck, 280L);
    }

    private void scrollToPositionIfNeeded(LinearLayoutManager layoutManager, int position, int expectedExpandedHeight) {
        final float density = getResources().getDisplayMetrics().density;
        final int topMarginPx = Math.round(12 * density);
        final int deadZonePx = Math.round(6 * density);
        final int boxStart = recyclerView.getPaddingTop();
        final int boxEnd = recyclerView.getHeight() - recyclerView.getPaddingBottom();

        View child = layoutManager.findViewByPosition(position);
        if (child != null) {
            int viewTop = layoutManager.getDecoratedTop(child);
            int viewBottom = Math.max(layoutManager.getDecoratedBottom(child), viewTop + expectedExpandedHeight);
            boolean fitsOnScreen = viewTop >= boxStart && viewBottom <= boxEnd;
            boolean topAlreadyAligned = viewTop >= boxStart && Math.abs((boxStart + topMarginPx) - viewTop) < deadZonePx;
            if (fitsOnScreen || topAlreadyAligned) {
                return;
            }
        }

        LinearSmoothScroller scroller = new LinearSmoothScroller(requireContext()) {
            @Override
            protected int getVerticalSnapPreference() {
                return SNAP_TO_START;
            }

            @Override
            public int calculateDtToFit(int viewStart, int viewEnd, int boxStartArg, int boxEndArg, int snapPreference) {
                int dt = (boxStartArg + topMarginPx) - viewStart;
                return Math.abs(dt) < deadZonePx ? 0 : dt;
            }

            @Override
            protected float calculateSpeedPerPixel(DisplayMetrics displayMetrics) {
                return 110f / displayMetrics.densityDpi;
            }

            @Override
            protected int calculateTimeForDeceleration(int dx) {
                return Math.max(260, Math.min(420, super.calculateTimeForDeceleration(dx)));
            }
        };
        scroller.setTargetPosition(position);
        layoutManager.startSmoothScroll(scroller);
    }

    private void renderDevicesState() {
        if (!isAdded()) return;
        Context ctx = requireContext();

        if (selectedHistoryRecord != null) {
            historyBannerContainer.setVisibility(View.VISIBLE);
            String dateStr = new SimpleDateFormat(ctx.getString(R.string.date_format), Locale.getDefault())
                    .format(new Date(selectedHistoryRecord.getTimestamp()));
            historyBannerTitle.setText(ctx.getString(R.string.devices_history_banner_title, dateStr));

            String metadata = ScanHistoryAdapter.buildRecordMetadata(ctx, selectedHistoryRecord);
            if (metadata != null) {
                historyBannerSubtitle.setText(metadata);
                historyBannerSubtitle.setVisibility(View.VISIBLE);
            } else {
                historyBannerSubtitle.setVisibility(View.GONE);
            }

            boolean isLiveScanning = latestLiveState != null && latestLiveState.getStatus() == ScanState.Status.SCANNING;
            boolean hasLiveDevices = latestLiveState != null && latestLiveState.getDevices() != null
                    && !latestLiveState.getDevices().isEmpty();
            if (isLiveScanning) {
                historyBannerActionPill.setText(R.string.devices_history_banner_view_live);
                historyBannerActionPill.setVisibility(View.VISIBLE);
                historyBannerCloseButton.setVisibility(View.GONE);
            } else if (hasLiveDevices) {
                historyBannerActionPill.setText(R.string.devices_history_banner_view_latest);
                historyBannerActionPill.setVisibility(View.VISIBLE);
                historyBannerCloseButton.setVisibility(View.GONE);
            } else {
                historyBannerActionPill.setVisibility(View.GONE);
                historyBannerCloseButton.setVisibility(View.VISIBLE);
            }

            List<DeviceInfo> histDevices = selectedHistoryRecord.getDevices();
            allDevices = histDevices != null ? new ArrayList<>(histDevices) : new ArrayList<>();
        } else {
            historyBannerContainer.setVisibility(View.GONE);
            allDevices = (latestLiveState != null && latestLiveState.getDevices() != null)
                    ? new ArrayList<>(latestLiveState.getDevices())
                    : new ArrayList<>();
        }

        if (allDevices.isEmpty()) {
            searchControlsContainer.setVisibility(View.GONE);
            emptyFilterView.setVisibility(View.GONE);
            recyclerView.setVisibility(View.GONE);
            emptyView.setText(selectedHistoryRecord != null ? R.string.devices_history_empty : R.string.empty_devices);
            emptyView.setVisibility(View.VISIBLE);
            renderedFilters = Collections.emptyList();
            return;
        }

        searchControlsContainer.setVisibility(View.VISIBLE);
        emptyView.setVisibility(View.GONE);

        List<DeviceFilter.QuickFilter> available = DeviceFilter.availableFilters(ctx, allDevices);
        if (!available.contains(activeQuickFilter)) {
            activeQuickFilter = DeviceFilter.QuickFilter.ALL;
        }
        if (!available.equals(renderedFilters)) {
            renderedFilters = available;
            rebuildFilterChips(ctx, renderedFilters);
        }

        applyFilters();
    }

    private void applyFilters() {
        if (!isAdded()) return;
        Context ctx = requireContext();
        List<DeviceInfo> filtered = DeviceFilter.filter(ctx, allDevices, currentQuery, activeQuickFilter);
        boolean filterActive = !currentQuery.trim().isEmpty() || activeQuickFilter != DeviceFilter.QuickFilter.ALL;

        if (filterActive) {
            filterResultCount.setText(ctx.getString(R.string.filter_results_count, filtered.size(), allDevices.size()));
            filterStatusRow.setVisibility(View.VISIBLE);
        } else {
            filterStatusRow.setVisibility(View.GONE);
        }

        if (filtered.isEmpty()) {
            recyclerView.setVisibility(View.GONE);
            emptyFilterView.setVisibility(View.VISIBLE);
        } else {
            emptyFilterView.setVisibility(View.GONE);
            recyclerView.setVisibility(View.VISIBLE);
            adapter.updateDevices(filtered);
        }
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
}
