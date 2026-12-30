package com.av19.netanalyzer.ui.devices;

import android.content.ClipData;
import android.content.ClipboardManager;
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
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.graphics.ColorUtils;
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
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.av19.netanalyzer.viewmodel.ScanViewModel;
import com.google.android.material.button.MaterialButton;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class DevicesFragment extends Fragment {

    private static final Set<DeviceFilter.QuickFilter> PRIMARY_QUICK_FILTERS = EnumSet.of(
            DeviceFilter.QuickFilter.ALL,
            DeviceFilter.QuickFilter.OPEN_PORTS,
            DeviceFilter.QuickFilter.WEB,
            DeviceFilter.QuickFilter.REMOTE_ACCESS,
            DeviceFilter.QuickFilter.INFRA,
            DeviceFilter.QuickFilter.SERVICES
    );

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
    private FrameLayout filterSheetButton;
    private ImageView filterSheetIcon;
    private TextView filterActiveBadge;
    private HorizontalScrollView activeTokensScroll;
    private LinearLayout activeTokensContainer;
    private LinearLayout filterChipsContainer;
    private LinearLayout filterStatusRow;
    private TextView filterResultCount;
    private TextView filterCopyIpsAction;
    private TextView filterClearAction;
    private LinearLayout emptyFilterView;
    private MaterialButton emptyFilterClearButton;

    private DeviceAdapter adapter;
    private Runnable pendingScrollCheck;
    private boolean isLightTheme;
    private boolean updatingSearchFromState = false;

    private List<DeviceInfo> allDevices = new ArrayList<>();
    private List<DeviceInfo> currentFilteredDevices = new ArrayList<>();
    private List<DeviceFilter.QuickFilterOption> renderedFilters = Collections.emptyList();
    private DeviceFilterState filterState = new DeviceFilterState();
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
        filterSheetButton = view.findViewById(R.id.filterSheetButton);
        filterSheetIcon = view.findViewById(R.id.filterSheetIcon);
        filterActiveBadge = view.findViewById(R.id.filterActiveBadge);
        activeTokensScroll = view.findViewById(R.id.activeTokensScroll);
        activeTokensContainer = view.findViewById(R.id.activeTokensContainer);
        filterChipsContainer = view.findViewById(R.id.filterChipsContainer);
        filterStatusRow = view.findViewById(R.id.filterStatusRow);
        filterResultCount = view.findViewById(R.id.filterResultCount);
        filterCopyIpsAction = view.findViewById(R.id.filterCopyIpsAction);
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
        filterState = viewModel.getDeviceFilterStateValue().copy();
        syncSearchInputWithState();

        viewModel.getDeviceFilterState().observe(getViewLifecycleOwner(), state -> {
            if (state == null) return;
            if (!state.equals(filterState)) {
                filterState = state.copy();
                syncSearchInputWithState();
                refreshCuratedFilterChips(requireContext());
                applyFilters();
            }
        });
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
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        int surface = resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface);

        GradientDrawable bannerBg = new GradientDrawable();
        bannerBg.setCornerRadius(12f * density);
        bannerBg.setColor(surface);
        bannerBg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 90));
        historyBannerContainer.setBackground(bannerBg);
        historyBannerIcon.setColorFilter(primary);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setCornerRadius(999f * density);
        pillBg.setColor(ColorUtils.setAlphaComponent(primary, 32));
        pillBg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 110));
        historyBannerActionPill.setBackground(pillBg);
        historyBannerActionPill.setTextColor(primary);

        View.OnClickListener clearHistorySelection = v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            viewModel.clearSelectedHistoryScan();
        };
        historyBannerActionPill.setOnClickListener(clearHistorySelection);
        historyBannerCloseButton.setOnClickListener(clearHistorySelection);
    }

    private void setupSearchControls(@NonNull Context ctx) {
        applySearchBarBackground(ctx, false);
        styleFilterBadge(ctx);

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
                if (updatingSearchFromState) {
                    return;
                }
                String nextQuery = s != null ? s.toString() : "";
                if (nextQuery.equals(filterState.getQuery())) {
                    return;
                }
                filterState.setQuery(nextQuery);
                searchClearButton.setVisibility(nextQuery.isEmpty() ? View.GONE : View.VISIBLE);
                pushFilterStateToViewModel();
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

        filterSheetButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            hideKeyboard();
            searchEditText.clearFocus();
            openFilterBottomSheet();
        });

        filterCopyIpsAction.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            copyFilteredIpsToClipboard();
        });

        View.OnClickListener clearAllListener = v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            clearAllFilters();
        };
        filterClearAction.setOnClickListener(clearAllListener);
        emptyFilterClearButton.setOnClickListener(clearAllListener);
    }

    private void openFilterBottomSheet() {
        if (!isAdded()) return;
        if (getChildFragmentManager().findFragmentByTag(DeviceFilterBottomSheet.TAG) != null) {
            return;
        }
        DeviceFilterBottomSheet.newInstance().show(getChildFragmentManager(), DeviceFilterBottomSheet.TAG);
    }

    private void copyFilteredIpsToClipboard() {
        if (!isAdded() || currentFilteredDevices.isEmpty()) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (DeviceInfo device : currentFilteredDevices) {
            String ip = device.getIp();
            if (ip != null && !ip.trim().isEmpty()) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(ip.trim());
            }
        }
        if (sb.length() == 0) {
            return;
        }
        Context ctx = requireContext();
        ClipboardManager clipboard = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("filtered-ips", sb.toString()));
            if (getView() != null) {
                SnackbarUtils.showSuccess(
                        getView(),
                        ctx,
                        ctx.getString(R.string.filter_copy_ips_success, currentFilteredDevices.size())
                );
            }
        }
    }

    private void syncSearchInputWithState() {
        if (searchEditText == null) return;
        String currentText = searchEditText.getText() != null ? searchEditText.getText().toString() : "";
        if (!currentText.equals(filterState.getQuery())) {
            updatingSearchFromState = true;
            searchEditText.setText(filterState.getQuery());
            searchEditText.setSelection(filterState.getQuery().length());
            updatingSearchFromState = false;
        }
        searchClearButton.setVisibility(filterState.getQuery().isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void pushFilterStateToViewModel() {
        if (viewModel != null) {
            viewModel.setDeviceFilterState(filterState);
        }
    }

    private void clearAllFilters() {
        filterState.resetAll();
        syncSearchInputWithState();
        searchEditText.clearFocus();
        hideKeyboard();
        pushFilterStateToViewModel();
        refreshCuratedFilterChips(requireContext());
        applyFilters();
    }

    private void applySearchBarBackground(@NonNull Context ctx, boolean focused) {
        float density = ctx.getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999 * density);
        int strokePx = Math.max(1, Math.round(density));
        bg.setColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface));
        if (focused) {
            int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
            bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 140));
        } else {
            bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
        }
        searchBarContainer.setBackground(bg);
    }

    private void styleFilterBadge(@NonNull Context ctx) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(primary);
        filterActiveBadge.setBackground(bg);
        filterActiveBadge.setTextColor(isLightTheme ? Color.WHITE : 0xFF121212);
    }

    private void rebuildActiveTokenChips(@NonNull Context ctx) {
        activeTokensContainer.removeAllViews();
        List<ActiveChipSpec> specs = collectActiveChipSpecs(ctx);
        if (specs.isEmpty()) {
            activeTokensScroll.setVisibility(View.GONE);
            return;
        }
        activeTokensScroll.setVisibility(View.VISIBLE);

        float density = ctx.getResources().getDisplayMetrics().density;
        int padH = Math.round(10 * density);
        int padV = Math.round(5 * density);
        int gap = Math.round(6 * density);
        int strokePx = Math.max(1, Math.round(density));
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        int error = isLightTheme
                ? resolveThemeColor(ctx, androidx.appcompat.R.attr.colorError)
                : 0xFFFF8A80;

        for (int i = 0; i < specs.size(); i++) {
            ActiveChipSpec spec = specs.get(i);
            TextView chip = new TextView(ctx);
            chip.setText(spec.label + "  ×");
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            chip.setTypeface(spec.monospace ? Typeface.MONOSPACE : Typeface.DEFAULT, Typeface.BOLD);
            chip.setIncludeFontPadding(false);
            chip.setPadding(padH, padV, padH, padV);
            chip.setClickable(true);
            chip.setFocusable(true);

            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(999f * density);
            if (spec.negative) {
                bg.setColor(ColorUtils.setAlphaComponent(error, 32));
                bg.setStroke(strokePx, ColorUtils.setAlphaComponent(error, 130));
                chip.setTextColor(error);
            } else {
                bg.setColor(ColorUtils.setAlphaComponent(primary, 30));
                bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 120));
                chip.setTextColor(primary);
            }
            chip.setBackground(bg);

            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
            );
            if (i < specs.size() - 1) {
                lp.setMarginEnd(gap);
            }
            chip.setLayoutParams(lp);

            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                spec.onRemove.run();
            });
            activeTokensContainer.addView(chip);
        }
    }

    @NonNull
    private List<ActiveChipSpec> collectActiveChipSpecs(@NonNull Context ctx) {
        List<ActiveChipSpec> specs = new ArrayList<>();

        for (DeviceQueryParser.QueryToken token : DeviceQueryParser.parse(filterState.getQuery())) {
            if (!token.isStructuredOperator()) continue;
            boolean negative = token.negated || token.type == DeviceQueryParser.TokenType.PORT_EXCLUDE;
            specs.add(new ActiveChipSpec(token.formatBadgeLabel(), true, negative, () -> {
                String updated = DeviceQueryParser.removeRawToken(filterState.getQuery(), token.rawToken);
                filterState.setQuery(updated);
                syncSearchInputWithState();
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }

        if (!filterState.getIncludePortsExpr().isEmpty()) {
            String modeSuffix = filterState.getPortMatchMode() == DeviceFilterState.PortMatchMode.ALL ? " (AND)" : "";
            specs.add(new ActiveChipSpec(
                    ctx.getString(R.string.filter_chip_ports_prefix, filterState.getIncludePortsExpr()) + modeSuffix,
                    true,
                    false,
                    () -> {
                        filterState.setIncludePortsExpr("");
                        pushFilterStateToViewModel();
                        applyFilters();
                    }
            ));
        }
        if (!filterState.getExcludePortsExpr().isEmpty()) {
            specs.add(new ActiveChipSpec(
                    ctx.getString(R.string.filter_chip_exclude_ports_prefix, filterState.getExcludePortsExpr()),
                    true,
                    true,
                    () -> {
                        filterState.setExcludePortsExpr("");
                        pushFilterStateToViewModel();
                        applyFilters();
                    }
            ));
        }
        if (filterState.getPortCountRange() != DeviceFilterState.PortCountRange.ANY) {
            specs.add(new ActiveChipSpec(
                    ctx.getString(R.string.filter_port_count_chip, labelForPortCount(ctx, filterState.getPortCountRange())),
                    false,
                    false,
                    () -> {
                        filterState.setPortCountRange(DeviceFilterState.PortCountRange.ANY);
                        pushFilterStateToViewModel();
                        applyFilters();
                    }
            ));
        }
        for (DeviceFilterState.ProtocolEvidence proto : new ArrayList<>(filterState.getProtocols())) {
            specs.add(new ActiveChipSpec(labelForProtocol(ctx, proto), false, false, () -> {
                filterState.getProtocols().remove(proto);
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        for (DeviceFilterState.IdentityFilter idFilter : new ArrayList<>(filterState.getIdentityFilters())) {
            specs.add(new ActiveChipSpec(labelForIdentity(ctx, idFilter), false, false, () -> {
                filterState.getIdentityFilters().remove(idFilter);
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        if (!filterState.getIpFilter().isEmpty()) {
            specs.add(new ActiveChipSpec("ip:" + filterState.getIpFilter(), true, false, () -> {
                filterState.setIpFilter("");
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        if (!filterState.getWorkgroup().isEmpty()) {
            specs.add(new ActiveChipSpec("wg:" + filterState.getWorkgroup(), true, false, () -> {
                filterState.setWorkgroup("");
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        for (DeviceUiModel.RoleType role : new ArrayList<>(filterState.getRoles())) {
            specs.add(new ActiveChipSpec(labelForRole(ctx, role), false, false, () -> {
                filterState.getRoles().remove(role);
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        for (DeviceFilterState.DeviceCategory cat : new ArrayList<>(filterState.getCategories())) {
            specs.add(new ActiveChipSpec(labelForCategory(ctx, cat), false, false, () -> {
                filterState.getCategories().remove(cat);
                pushFilterStateToViewModel();
                applyFilters();
            }));
        }
        if (filterState.getSortOrder() != DeviceFilterState.SortOrder.IP_ASC) {
            specs.add(new ActiveChipSpec(
                    ctx.getString(R.string.filter_sort_chip_prefix, labelForSort(ctx, filterState.getSortOrder())),
                    false,
                    false,
                    () -> {
                        filterState.setSortOrder(DeviceFilterState.SortOrder.IP_ASC);
                        pushFilterStateToViewModel();
                        applyFilters();
                    }
            ));
        }
        return specs;
    }

    private void rebuildFilterChips(@NonNull Context ctx, @NonNull List<DeviceFilter.QuickFilterOption> filters) {
        filterChipsContainer.removeAllViews();
        float density = ctx.getResources().getDisplayMetrics().density;
        int padH = Math.round(13 * density);
        int padV = Math.round(7 * density);
        int gap = Math.round(7 * density);
        int strokePx = Math.max(1, Math.round(density));

        for (int i = 0; i < filters.size(); i++) {
            final DeviceFilter.QuickFilterOption option = filters.get(i);
            final DeviceFilter.QuickFilter filter = option.filter;
            boolean active = (filter == DeviceFilter.QuickFilter.ALL)
                    ? filterState.getQuickFilters().isEmpty()
                    : filterState.getQuickFilters().contains(filter);

            TextView chip = new TextView(ctx);
            String baseLabel = labelForFilter(ctx, filter);
            String text = filter == DeviceFilter.QuickFilter.ALL
                    ? baseLabel + " (" + option.count + ")"
                    : baseLabel + " (" + option.count + ")";
            chip.setText(text);
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            chip.setTypeface(null, active ? Typeface.BOLD : Typeface.NORMAL);
            chip.setIncludeFontPadding(false);
            chip.setPadding(padH, padV, padH, padV);
            chip.setClickable(true);
            chip.setFocusable(true);

            int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(999 * density);
            if (active) {
                bg.setColor(ColorUtils.setAlphaComponent(primary, 36));
                bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 140));
                chip.setTextColor(primary);
            } else {
                bg.setColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface));
                bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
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
                if (filter == DeviceFilter.QuickFilter.ALL && filterState.getQuickFilters().isEmpty()) {
                    return;
                }
                filterState.toggleQuickFilter(filter);
                pushFilterStateToViewModel();
                refreshCuratedFilterChips(requireContext());
                applyFilters();
            });

            filterChipsContainer.addView(chip);
        }
    }

    private String labelForFilter(@NonNull Context ctx, @NonNull DeviceFilter.QuickFilter filter) {
        switch (filter) {
            case OPEN_PORTS:
                return ctx.getString(R.string.filter_open_ports);
            case REMOTE_ACCESS:
                return ctx.getString(R.string.filter_remote_access);
            case WEB:
                return ctx.getString(R.string.filter_web);
            case CLEARTEXT:
                return ctx.getString(R.string.filter_cleartext);
            case SNMP:
                return "SNMP";
            case PRIVATE_MAC:
                return ctx.getString(R.string.filter_identity_private_mac);
            case UNIDENTIFIED:
                return ctx.getString(R.string.filter_identity_unidentified);
            case NO_PORTS:
                return ctx.getString(R.string.filter_no_ports);
            case INFRA:
                return ctx.getString(R.string.filter_cat_infra);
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

    private String labelForPortCount(@NonNull Context ctx, @NonNull DeviceFilterState.PortCountRange range) {
        switch (range) {
            case ZERO:
                return ctx.getString(R.string.filter_port_count_zero);
            case ONE_TO_TWO:
                return ctx.getString(R.string.filter_port_count_1_2);
            case THREE_TO_FIVE:
                return ctx.getString(R.string.filter_port_count_3_5);
            case MORE_THAN_FIVE:
                return ctx.getString(R.string.filter_port_count_gt5);
            case ANY:
            default:
                return ctx.getString(R.string.filter_port_count_any);
        }
    }

    private String labelForProtocol(@NonNull Context ctx, @NonNull DeviceFilterState.ProtocolEvidence proto) {
        switch (proto) {
            case SNMP:
                return "SNMP";
            case SNMP_WEAK:
                return ctx.getString(R.string.filter_proto_snmp_weak);
            case MDNS:
                return "mDNS";
            case SSDP:
                return "SSDP / UPnP";
            case WSD_ONVIF:
                return "WSD / ONVIF";
            case NETBIOS:
                return "NetBIOS / SMB";
            case RDNS:
                return "Reverse DNS";
            case WEB_UI:
            default:
                return ctx.getString(R.string.filter_proto_web_ui);
        }
    }

    private String labelForIdentity(@NonNull Context ctx, @NonNull DeviceFilterState.IdentityFilter filter) {
        switch (filter) {
            case HAS_HOSTNAME:
                return ctx.getString(R.string.filter_identity_hostname);
            case UNIDENTIFIED:
                return ctx.getString(R.string.filter_identity_unidentified);
            case PRIVATE_MAC_LAA:
                return ctx.getString(R.string.filter_identity_private_mac);
            case CONFIRMED_OS:
                return ctx.getString(R.string.filter_identity_confirmed_os);
            case TTL_ONLY_OS:
            default:
                return ctx.getString(R.string.filter_identity_ttl_os);
        }
    }

    private String labelForRole(@NonNull Context ctx, @NonNull DeviceUiModel.RoleType role) {
        switch (role) {
            case CURRENT:
                return ctx.getString(R.string.role_badge_current);
            case GATEWAY:
                return ctx.getString(R.string.role_badge_gateway);
            case DNS:
            default:
                return ctx.getString(R.string.role_badge_dns);
        }
    }

    private String labelForCategory(@NonNull Context ctx, @NonNull DeviceFilterState.DeviceCategory cat) {
        switch (cat) {
            case INFRA_NETWORK:
                return ctx.getString(R.string.filter_cat_infra);
            case SERVERS_NAS:
                return ctx.getString(R.string.filter_cat_servers_nas);
            case CAMERAS:
                return ctx.getString(R.string.filter_cat_cameras);
            case PRINTERS:
                return ctx.getString(R.string.filter_printers);
            case COMPUTERS:
                return ctx.getString(R.string.filter_computers);
            case MEDIA:
                return ctx.getString(R.string.filter_media);
            case MOBILE:
            default:
                return ctx.getString(R.string.filter_mobile);
        }
    }

    private String labelForSort(@NonNull Context ctx, @NonNull DeviceFilterState.SortOrder order) {
        switch (order) {
            case OPEN_PORTS_DESC:
                return ctx.getString(R.string.filter_sort_ports_desc);
            case NAME_ASC:
                return ctx.getString(R.string.filter_sort_name);
            case VENDOR_ASC:
                return ctx.getString(R.string.filter_sort_vendor);
            case IP_ASC:
            default:
                return ctx.getString(R.string.filter_sort_ip);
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
            currentFilteredDevices = Collections.emptyList();
            return;
        }

        searchControlsContainer.setVisibility(View.VISIBLE);
        emptyView.setVisibility(View.GONE);

        refreshCuratedFilterChips(ctx);
        applyFilters();
    }

    private void refreshCuratedFilterChips(@NonNull Context ctx) {
        if (allDevices.isEmpty()) {
            return;
        }
        List<DeviceFilter.QuickFilterOption> available = DeviceFilter.availableAuditorFilters(ctx, allDevices);
        List<DeviceFilter.QuickFilterOption> curated = new ArrayList<>();
        for (DeviceFilter.QuickFilterOption option : available) {
            if (PRIMARY_QUICK_FILTERS.contains(option.filter)
                    || filterState.getQuickFilters().contains(option.filter)) {
                curated.add(option);
            }
        }
        if (!curated.equals(renderedFilters)) {
            renderedFilters = curated;
            rebuildFilterChips(ctx, renderedFilters);
        }
    }

    private void applyFilters() {
        if (!isAdded()) return;
        Context ctx = requireContext();
        DeviceFilter.FilterResult result = DeviceFilter.filter(ctx, allDevices, filterState);
        currentFilteredDevices = result.devices;

        int sheetCount = filterState.countSheetFilters();
        if (sheetCount > 0) {
            filterActiveBadge.setText(String.valueOf(sheetCount));
            filterActiveBadge.setVisibility(View.VISIBLE);
            filterSheetIcon.setColorFilter(resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary));
        } else {
            filterActiveBadge.setVisibility(View.GONE);
            filterSheetIcon.setColorFilter(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
        }

        rebuildActiveTokenChips(ctx);

        boolean filterActive = filterState.hasActiveFiltersOrSort();
        if (filterActive) {
            filterResultCount.setText(ctx.getString(R.string.filter_results_count, result.devices.size(), allDevices.size()));
            filterCopyIpsAction.setVisibility(result.devices.isEmpty() ? View.GONE : View.VISIBLE);
            filterStatusRow.setVisibility(View.VISIBLE);
        } else {
            filterCopyIpsAction.setVisibility(View.GONE);
            filterStatusRow.setVisibility(View.GONE);
        }

        if (result.devices.isEmpty()) {
            recyclerView.setVisibility(View.GONE);
            emptyFilterView.setVisibility(View.VISIBLE);
        } else {
            emptyFilterView.setVisibility(View.GONE);
            recyclerView.setVisibility(View.VISIBLE);
            adapter.updateFilteredDevices(result);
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

    private static final class ActiveChipSpec {
        final String label;
        final boolean monospace;
        final boolean negative;
        final Runnable onRemove;

        ActiveChipSpec(String label, boolean monospace, boolean negative, Runnable onRemove) {
            this.label = label;
            this.monospace = monospace;
            this.negative = negative;
            this.onRemove = onRemove;
        }
    }
}
