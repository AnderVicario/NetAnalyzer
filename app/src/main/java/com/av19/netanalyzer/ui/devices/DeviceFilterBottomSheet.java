package com.av19.netanalyzer.ui.devices;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.HapticFeedbackConstants;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.core.graphics.ColorUtils;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.ViewModelProvider;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.utils.BottomSheetUtils;
import com.av19.netanalyzer.viewmodel.ScanViewModel;
import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.bottomsheet.BottomSheetDialogFragment;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class DeviceFilterBottomSheet extends BottomSheetDialogFragment {

    public static final String TAG = "DeviceFilterBottomSheet";

    private ScanViewModel viewModel;
    private DeviceFilterState draftState = new DeviceFilterState();
    private List<DeviceInfo> allDevices = Collections.emptyList();
    private List<DeviceFilter.PortFrequency> portFrequencies = Collections.emptyList();
    private List<String> workgroups = Collections.emptyList();
    private Map<DeviceFilterState.ProtocolEvidence, Integer> protocolCounts = Collections.emptyMap();
    private Map<DeviceFilterState.IdentityFilter, Integer> identityCounts = Collections.emptyMap();

    private boolean isLightTheme;
    private boolean updatingIpProgrammatically = false;

    private LinearLayout portModeContainer;
    private TextView portModeAny;
    private TextView portModeAll;
    private LinearLayout includePortsRow;
    private TextView includePortsValue;
    private ImageView includePortsClear;
    private LinearLayout excludePortsRow;
    private TextView excludePortsValue;
    private ImageView excludePortsClear;
    private ChipGroup portCountGroup;

    private LinearLayout protocolsToggleRow;
    private TextView protocolsBadge;
    private ImageView protocolsChevron;
    private LinearLayout protocolsContent;
    private ChipGroup protocolsGroup;

    private LinearLayout identityToggleRow;
    private TextView identityBadge;
    private ImageView identityChevron;
    private LinearLayout identityContent;
    private ChipGroup identityGroup;
    private EditText ipInput;
    private LinearLayout workgroupSection;
    private ChipGroup workgroupGroup;

    private LinearLayout rolesCategoriesToggleRow;
    private TextView rolesCategoriesBadge;
    private ImageView rolesCategoriesChevron;
    private LinearLayout rolesCategoriesContent;
    private ChipGroup rolesGroup;
    private ChipGroup categoriesGroup;

    private ChipGroup sortGroup;
    private MaterialButton resetButton;
    private MaterialButton applyButton;

    @NonNull
    public static DeviceFilterBottomSheet newInstance() {
        return new DeviceFilterBottomSheet();
    }

    @Override
    public void onStart() {
        super.onStart();
        BottomSheetUtils.configureFullWidth(this);
        if (getDialog() instanceof BottomSheetDialog) {
            BottomSheetDialog dialog = (BottomSheetDialog) getDialog();
            View sheet = dialog.findViewById(com.google.android.material.R.id.design_bottom_sheet);
            if (sheet != null) {
                BottomSheetBehavior<View> behavior = BottomSheetBehavior.from(sheet);
                behavior.setSkipCollapsed(true);
                behavior.setState(BottomSheetBehavior.STATE_EXPANDED);
            }
        }
    }

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        return inflater.inflate(R.layout.bottom_sheet_device_filters, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        BottomSheetUtils.applyResponsiveContentPadding(view);
        Context ctx = requireContext();
        isLightTheme = detectLightTheme(ctx);

        viewModel = new ViewModelProvider(requireActivity()).get(ScanViewModel.class);
        draftState = viewModel.getDeviceFilterStateValue().copy();
        allDevices = resolveCurrentDevices();
        portFrequencies = DeviceFilter.computePortFrequencies(ctx, allDevices);
        workgroups = DeviceFilter.availableWorkgroups(allDevices);
        protocolCounts = DeviceFilter.countProtocols(ctx, allDevices);
        identityCounts = DeviceFilter.countIdentityFilters(allDevices);

        View footer = view.findViewById(R.id.filterSheetFooter);
        ViewCompat.setOnApplyWindowInsetsListener(view, (v, windowInsets) -> {
            Insets systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.navigationBars());
            int baseBottom = Math.round(12 * getResources().getDisplayMetrics().density);
            footer.setPadding(footer.getPaddingLeft(), footer.getPaddingTop(),
                    footer.getPaddingRight(), baseBottom + systemBars.bottom);
            return windowInsets;
        });

        portModeContainer = view.findViewById(R.id.filterPortModeContainer);
        portModeAny = view.findViewById(R.id.filterPortModeAny);
        portModeAll = view.findViewById(R.id.filterPortModeAll);
        includePortsRow = view.findViewById(R.id.filterIncludePortsRow);
        includePortsValue = view.findViewById(R.id.filterIncludePortsValue);
        includePortsClear = view.findViewById(R.id.filterIncludePortsClear);
        excludePortsRow = view.findViewById(R.id.filterExcludePortsRow);
        excludePortsValue = view.findViewById(R.id.filterExcludePortsValue);
        excludePortsClear = view.findViewById(R.id.filterExcludePortsClear);
        portCountGroup = view.findViewById(R.id.filterPortCountGroup);

        protocolsToggleRow = view.findViewById(R.id.filterProtocolsToggleRow);
        protocolsBadge = view.findViewById(R.id.filterProtocolsBadge);
        protocolsChevron = view.findViewById(R.id.filterProtocolsChevron);
        protocolsContent = view.findViewById(R.id.filterProtocolsContent);
        protocolsGroup = view.findViewById(R.id.filterProtocolsGroup);

        identityToggleRow = view.findViewById(R.id.filterIdentityToggleRow);
        identityBadge = view.findViewById(R.id.filterIdentityBadge);
        identityChevron = view.findViewById(R.id.filterIdentityChevron);
        identityContent = view.findViewById(R.id.filterIdentityContent);
        identityGroup = view.findViewById(R.id.filterIdentityGroup);
        ipInput = view.findViewById(R.id.filterIpInput);
        workgroupSection = view.findViewById(R.id.filterWorkgroupSection);
        workgroupGroup = view.findViewById(R.id.filterWorkgroupGroup);

        rolesCategoriesToggleRow = view.findViewById(R.id.filterRolesCategoriesToggleRow);
        rolesCategoriesBadge = view.findViewById(R.id.filterRolesCategoriesBadge);
        rolesCategoriesChevron = view.findViewById(R.id.filterRolesCategoriesChevron);
        rolesCategoriesContent = view.findViewById(R.id.filterRolesCategoriesContent);
        rolesGroup = view.findViewById(R.id.filterRolesGroup);
        categoriesGroup = view.findViewById(R.id.filterCategoriesGroup);

        sortGroup = view.findViewById(R.id.filterSortGroup);
        resetButton = view.findViewById(R.id.filterSheetResetButton);
        applyButton = view.findViewById(R.id.filterSheetApplyButton);

        styleInputBox(ctx, ipInput);

        bindPortSelectorRows(ctx);
        bindPortModePills(ctx);
        bindIpInput();
        setupCollapsibleSections(ctx);
        renderAllChipGroups(ctx);
        refreshSectionBadges(ctx);
        updateApplyCount();

        resetButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            draftState.resetSheetFiltersOnly();
            syncIpInputFromDraft();
            refreshPortSelectorRows(requireContext());
            bindPortModePills(requireContext());
            renderAllChipGroups(requireContext());
            refreshSectionBadges(requireContext());
            updateApplyCount();
        });

        applyButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            viewModel.setDeviceFilterState(draftState.copy());
            dismiss();
        });
    }

    @NonNull
    private List<DeviceInfo> resolveCurrentDevices() {
        ScanRecord hist = viewModel.getSelectedHistoryScan().getValue();
        if (hist != null && hist.getDevices() != null) {
            return hist.getDevices();
        }
        ScanState live = viewModel.getScanState().getValue();
        if (live != null && live.getDevices() != null) {
            return live.getDevices();
        }
        return Collections.emptyList();
    }

    private void bindPortSelectorRows(@NonNull Context ctx) {
        refreshPortSelectorRows(ctx);

        includePortsRow.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            showPortPickerDialog(false);
        });
        includePortsClear.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            draftState.setIncludePortsExpr("");
            refreshPortSelectorRows(requireContext());
            updateApplyCount();
        });

        excludePortsRow.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            showPortPickerDialog(true);
        });
        excludePortsClear.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            draftState.setExcludePortsExpr("");
            refreshPortSelectorRows(requireContext());
            updateApplyCount();
        });
    }

    private void refreshPortSelectorRows(@NonNull Context ctx) {
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        int error = resolveSemanticErrorColor(ctx);

        String inc = draftState.getIncludePortsExpr();
        boolean hasInc = !inc.isEmpty();
        portModeContainer.setVisibility(hasInc ? View.VISIBLE : View.GONE);
        styleSelectorRow(ctx, includePortsRow, hasInc ? PillState.ACTIVE : PillState.INACTIVE);
        includePortsClear.setVisibility(hasInc ? View.VISIBLE : View.GONE);
        if (hasInc) {
            includePortsValue.setText(ctx.getString(R.string.filter_include_ports_value, inc));
            includePortsValue.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            includePortsValue.setTextColor(primary);
            includePortsValue.setAlpha(1f);
        } else {
            includePortsValue.setText(R.string.filter_include_ports_hint);
            includePortsValue.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
            includePortsValue.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            includePortsValue.setAlpha(0.68f);
        }

        String exc = draftState.getExcludePortsExpr();
        boolean hasExc = !exc.isEmpty();
        styleSelectorRow(ctx, excludePortsRow, hasExc ? PillState.EXCLUDED : PillState.INACTIVE);
        excludePortsClear.setVisibility(hasExc ? View.VISIBLE : View.GONE);
        if (hasExc) {
            excludePortsValue.setText(ctx.getString(R.string.filter_exclude_ports_value, exc));
            excludePortsValue.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            excludePortsValue.setTextColor(error);
            excludePortsValue.setAlpha(1f);
        } else {
            excludePortsValue.setText(R.string.filter_exclude_ports_hint);
            excludePortsValue.setTypeface(Typeface.DEFAULT, Typeface.NORMAL);
            excludePortsValue.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            excludePortsValue.setAlpha(0.68f);
        }
    }

    private void showPortPickerDialog(boolean excludeMode) {
        if (!isAdded()) return;
        Context ctx = requireContext();
        View dialogView = LayoutInflater.from(ctx).inflate(R.layout.dialog_port_picker, null);

        TextView titleView = dialogView.findViewById(R.id.portPickerTitle);
        TextView subtitleView = dialogView.findViewById(R.id.portPickerSubtitle);
        EditText portInput = dialogView.findViewById(R.id.portPickerInput);
        LinearLayout detectedSection = dialogView.findViewById(R.id.portPickerDetectedSection);
        EditText searchInput = dialogView.findViewById(R.id.portPickerSearchInput);
        ChipGroup chipGroup = dialogView.findViewById(R.id.portPickerChipGroup);
        MaterialButton clearBtn = dialogView.findViewById(R.id.portPickerClearButton);
        MaterialButton cancelBtn = dialogView.findViewById(R.id.portPickerCancelButton);
        MaterialButton applyBtn = dialogView.findViewById(R.id.portPickerApplyButton);

        styleInputBox(ctx, portInput);
        styleInputBox(ctx, searchInput);

        titleView.setText(excludeMode ? R.string.filter_port_picker_exclude_title : R.string.filter_port_picker_include_title);
        subtitleView.setText(excludeMode ? R.string.filter_port_picker_exclude_subtitle : R.string.filter_port_picker_include_subtitle);
        portInput.setHint(excludeMode ? R.string.filter_exclude_ports_hint : R.string.filter_include_ports_hint);

        String initialExpr = excludeMode ? draftState.getExcludePortsExpr() : draftState.getIncludePortsExpr();
        portInput.setText(initialExpr);
        portInput.setSelection(initialExpr.length());

        final boolean[] syncingFromChip = {false};
        final PillState activeStyle = excludeMode ? PillState.EXCLUDED : PillState.ACTIVE;

        Runnable renderChips = () -> {
            chipGroup.removeAllViews();
            String currentExpr = portInput.getText() != null ? portInput.getText().toString() : "";
            String filterText = searchInput.getText() != null
                    ? searchInput.getText().toString().trim().toLowerCase(Locale.ROOT)
                    : "";

            for (DeviceFilter.PortFrequency pf : portFrequencies) {
                String svc = pf.serviceName != null ? pf.serviceName : "";
                if (!filterText.isEmpty()) {
                    String portStr = String.valueOf(pf.port);
                    if (!portStr.contains(filterText) && !svc.toLowerCase(Locale.ROOT).contains(filterText)) {
                        continue;
                    }
                }
                boolean selected = PortMatcher.containsExactPort(currentExpr, pf.port);
                String label = !svc.isEmpty()
                        ? pf.port + " · " + svc + " (" + pf.count + ")"
                        : pf.port + " (" + pf.count + ")";

                TextView chip = createChip(ctx, label, selected ? activeStyle : PillState.INACTIVE, true);
                chip.setOnClickListener(v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                    String exprNow = portInput.getText() != null ? portInput.getText().toString() : "";
                    boolean currentlySelected = PortMatcher.containsExactPort(exprNow, pf.port);
                    String nextExpr = PortMatcher.togglePortInExpression(exprNow, pf.port, !currentlySelected);
                    syncingFromChip[0] = true;
                    portInput.setText(nextExpr);
                    portInput.setSelection(nextExpr.length());
                    syncingFromChip[0] = false;
                    stylePill(ctx, chip, !currentlySelected ? activeStyle : PillState.INACTIVE);
                    chip.setTypeface(Typeface.MONOSPACE, !currentlySelected ? Typeface.BOLD : Typeface.NORMAL);
                });
                chipGroup.addView(chip);
            }
        };

        if (portFrequencies.isEmpty()) {
            detectedSection.setVisibility(View.GONE);
        } else {
            detectedSection.setVisibility(View.VISIBLE);
            searchInput.setVisibility(portFrequencies.size() > 10 ? View.VISIBLE : View.GONE);
            renderChips.run();
        }

        portInput.addTextChangedListener(new SimpleTextWatcher() {
            @Override
            public void afterTextChanged(Editable s) {
                if (syncingFromChip[0] || portFrequencies.isEmpty()) return;
                renderChips.run();
            }
        });

        searchInput.addTextChangedListener(new SimpleTextWatcher() {
            @Override
            public void afterTextChanged(Editable s) {
                if (portFrequencies.isEmpty()) return;
                renderChips.run();
            }
        });

        AlertDialog dialog = new MaterialAlertDialogBuilder(ctx, R.style.RoundedDialog)
                .setView(dialogView)
                .create();

        clearBtn.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            portInput.setText("");
        });
        cancelBtn.setOnClickListener(v -> dialog.dismiss());
        applyBtn.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            String result = portInput.getText() != null ? portInput.getText().toString().trim() : "";
            if (excludeMode) {
                draftState.setExcludePortsExpr(result);
            } else {
                draftState.setIncludePortsExpr(result);
            }
            refreshPortSelectorRows(requireContext());
            updateApplyCount();
            dialog.dismiss();
        });

        dialog.show();
    }

    private void setupCollapsibleSections(@NonNull Context ctx) {
        boolean protoOpen = !draftState.getProtocols().isEmpty();
        setSectionExpanded(protocolsContent, protocolsChevron, protoOpen, false);
        protocolsToggleRow.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            boolean next = protocolsContent.getVisibility() != View.VISIBLE;
            setSectionExpanded(protocolsContent, protocolsChevron, next, true);
        });

        boolean identityOpen = !draftState.getIdentityFilters().isEmpty()
                || !draftState.getIpFilter().isEmpty()
                || !draftState.getWorkgroup().isEmpty();
        setSectionExpanded(identityContent, identityChevron, identityOpen, false);
        identityToggleRow.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            boolean next = identityContent.getVisibility() != View.VISIBLE;
            setSectionExpanded(identityContent, identityChevron, next, true);
        });

        boolean rolesCatOpen = !draftState.getRoles().isEmpty() || !draftState.getCategories().isEmpty();
        setSectionExpanded(rolesCategoriesContent, rolesCategoriesChevron, rolesCatOpen, false);
        rolesCategoriesToggleRow.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            boolean next = rolesCategoriesContent.getVisibility() != View.VISIBLE;
            setSectionExpanded(rolesCategoriesContent, rolesCategoriesChevron, next, true);
        });

        styleCountBadge(ctx, protocolsBadge);
        styleCountBadge(ctx, identityBadge);
        styleCountBadge(ctx, rolesCategoriesBadge);
    }

    private void setSectionExpanded(
            @NonNull View content,
            @NonNull ImageView chevron,
            boolean expanded,
            boolean animate
    ) {
        content.setVisibility(expanded ? View.VISIBLE : View.GONE);
        if (animate) {
            chevron.animate().rotation(expanded ? 90f : 0f).setDuration(180L).start();
        } else {
            chevron.setRotation(expanded ? 90f : 0f);
        }
    }

    private void refreshSectionBadges(@NonNull Context ctx) {
        int protoCount = draftState.getProtocols().size();
        bindCountBadge(protocolsBadge, protoCount);

        int idCount = draftState.getIdentityFilters().size()
                + (draftState.getIpFilter().isEmpty() ? 0 : 1)
                + (draftState.getWorkgroup().isEmpty() ? 0 : 1);
        bindCountBadge(identityBadge, idCount);

        int rcCount = draftState.getRoles().size() + draftState.getCategories().size();
        bindCountBadge(rolesCategoriesBadge, rcCount);
    }

    private void bindCountBadge(@NonNull TextView badge, int count) {
        if (count > 0) {
            badge.setText(String.valueOf(count));
            badge.setVisibility(View.VISIBLE);
        } else {
            badge.setVisibility(View.GONE);
        }
    }

    private void bindIpInput() {
        syncIpInputFromDraft();
        ipInput.addTextChangedListener(new SimpleTextWatcher() {
            @Override
            public void afterTextChanged(Editable s) {
                if (updatingIpProgrammatically) return;
                draftState.setIpFilter(s != null ? s.toString() : "");
                if (isAdded()) {
                    refreshSectionBadges(requireContext());
                    updateApplyCount();
                }
            }
        });
    }

    private void syncIpInputFromDraft() {
        updatingIpProgrammatically = true;
        ipInput.setText(draftState.getIpFilter());
        updatingIpProgrammatically = false;
    }

    private void bindPortModePills(@NonNull Context ctx) {
        boolean isAll = draftState.getPortMatchMode() == DeviceFilterState.PortMatchMode.ALL;
        stylePill(ctx, portModeAny, !isAll ? PillState.ACTIVE : PillState.INACTIVE);
        stylePill(ctx, portModeAll, isAll ? PillState.ACTIVE : PillState.INACTIVE);

        portModeAny.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            draftState.setPortMatchMode(DeviceFilterState.PortMatchMode.ANY);
            bindPortModePills(requireContext());
            updateApplyCount();
        });
        portModeAll.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            draftState.setPortMatchMode(DeviceFilterState.PortMatchMode.ALL);
            bindPortModePills(requireContext());
            updateApplyCount();
        });
    }

    private void renderAllChipGroups(@NonNull Context ctx) {
        renderPortCountChips(ctx);
        renderProtocolChips(ctx);
        renderIdentityChips(ctx);
        renderWorkgroupChips(ctx);
        renderRoleChips(ctx);
        renderCategoryChips(ctx);
        renderSortChips(ctx);
    }

    private void renderPortCountChips(@NonNull Context ctx) {
        portCountGroup.removeAllViews();
        for (DeviceFilterState.PortCountRange range : DeviceFilterState.PortCountRange.values()) {
            boolean active = draftState.getPortCountRange() == range;
            TextView chip = createChip(ctx, labelForPortCount(ctx, range),
                    active ? PillState.ACTIVE : PillState.INACTIVE, false);
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                draftState.setPortCountRange(range);
                renderPortCountChips(requireContext());
                updateApplyCount();
            });
            portCountGroup.addView(chip);
        }
    }

    private void renderProtocolChips(@NonNull Context ctx) {
        protocolsGroup.removeAllViews();
        for (DeviceFilterState.ProtocolEvidence proto : DeviceFilterState.ProtocolEvidence.values()) {
            boolean active = draftState.getProtocols().contains(proto);
            int count = protocolCounts.getOrDefault(proto, 0);
            String label = labelForProtocol(ctx, proto) + " (" + count + ")";
            TextView chip = createChip(ctx, label, active ? PillState.ACTIVE : PillState.INACTIVE, false);
            if (!active && count == 0) {
                chip.setAlpha(0.45f);
            }
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (draftState.getProtocols().contains(proto)) {
                    draftState.getProtocols().remove(proto);
                } else {
                    draftState.getProtocols().add(proto);
                }
                renderProtocolChips(requireContext());
                refreshSectionBadges(requireContext());
                updateApplyCount();
            });
            protocolsGroup.addView(chip);
        }
    }

    private void renderIdentityChips(@NonNull Context ctx) {
        identityGroup.removeAllViews();
        for (DeviceFilterState.IdentityFilter filter : DeviceFilterState.IdentityFilter.values()) {
            boolean active = draftState.getIdentityFilters().contains(filter);
            int count = identityCounts.getOrDefault(filter, 0);
            String label = labelForIdentity(ctx, filter) + " (" + count + ")";
            TextView chip = createChip(ctx, label, active ? PillState.ACTIVE : PillState.INACTIVE, false);
            if (!active && count == 0) {
                chip.setAlpha(0.45f);
            }
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (draftState.getIdentityFilters().contains(filter)) {
                    draftState.getIdentityFilters().remove(filter);
                } else {
                    draftState.getIdentityFilters().add(filter);
                }
                renderIdentityChips(requireContext());
                refreshSectionBadges(requireContext());
                updateApplyCount();
            });
            identityGroup.addView(chip);
        }
    }

    private void renderWorkgroupChips(@NonNull Context ctx) {
        workgroupGroup.removeAllViews();
        if (workgroups.isEmpty()) {
            workgroupSection.setVisibility(View.GONE);
            return;
        }
        workgroupSection.setVisibility(View.VISIBLE);
        for (String wg : workgroups) {
            boolean active = wg.equalsIgnoreCase(draftState.getWorkgroup());
            TextView chip = createChip(ctx, wg, active ? PillState.ACTIVE : PillState.INACTIVE, true);
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (wg.equalsIgnoreCase(draftState.getWorkgroup())) {
                    draftState.setWorkgroup("");
                } else {
                    draftState.setWorkgroup(wg);
                }
                renderWorkgroupChips(requireContext());
                refreshSectionBadges(requireContext());
                updateApplyCount();
            });
            workgroupGroup.addView(chip);
        }
    }

    private void renderRoleChips(@NonNull Context ctx) {
        rolesGroup.removeAllViews();
        for (DeviceUiModel.RoleType role : DeviceUiModel.RoleType.values()) {
            boolean active = draftState.getRoles().contains(role);
            TextView chip = createChip(ctx, labelForRole(ctx, role),
                    active ? PillState.ACTIVE : PillState.INACTIVE, false);
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (draftState.getRoles().contains(role)) {
                    draftState.getRoles().remove(role);
                } else {
                    draftState.getRoles().add(role);
                }
                renderRoleChips(requireContext());
                refreshSectionBadges(requireContext());
                updateApplyCount();
            });
            rolesGroup.addView(chip);
        }
    }

    private void renderCategoryChips(@NonNull Context ctx) {
        categoriesGroup.removeAllViews();
        for (DeviceFilterState.DeviceCategory cat : DeviceFilterState.DeviceCategory.values()) {
            boolean active = draftState.getCategories().contains(cat);
            TextView chip = createChip(ctx, labelForCategory(ctx, cat),
                    active ? PillState.ACTIVE : PillState.INACTIVE, false);
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                if (draftState.getCategories().contains(cat)) {
                    draftState.getCategories().remove(cat);
                } else {
                    draftState.getCategories().add(cat);
                }
                renderCategoryChips(requireContext());
                refreshSectionBadges(requireContext());
                updateApplyCount();
            });
            categoriesGroup.addView(chip);
        }
    }

    private void renderSortChips(@NonNull Context ctx) {
        sortGroup.removeAllViews();
        for (DeviceFilterState.SortOrder order : DeviceFilterState.SortOrder.values()) {
            boolean active = draftState.getSortOrder() == order;
            TextView chip = createChip(ctx, labelForSort(ctx, order),
                    active ? PillState.ACTIVE : PillState.INACTIVE, false);
            chip.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                draftState.setSortOrder(order);
                renderSortChips(requireContext());
                updateApplyCount();
            });
            sortGroup.addView(chip);
        }
    }

    private void updateApplyCount() {
        if (!isAdded()) return;
        Context ctx = requireContext();
        int count = DeviceFilter.filter(ctx, allDevices, draftState).devices.size();
        applyButton.setText(ctx.getString(R.string.filter_sheet_apply_count, count));
    }

    private enum PillState {
        INACTIVE,
        ACTIVE,
        EXCLUDED
    }

    private TextView createChip(@NonNull Context ctx, @NonNull String label, @NonNull PillState state, boolean monospace) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int padH = Math.round(12 * density);
        int padV = Math.round(7 * density);

        TextView chip = new TextView(ctx);
        chip.setText(label);
        chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        chip.setIncludeFontPadding(false);
        chip.setPadding(padH, padV, padH, padV);
        chip.setClickable(true);
        chip.setFocusable(true);
        if (monospace) {
            chip.setTypeface(Typeface.MONOSPACE, state != PillState.INACTIVE ? Typeface.BOLD : Typeface.NORMAL);
        } else {
            chip.setTypeface(null, state != PillState.INACTIVE ? Typeface.BOLD : Typeface.NORMAL);
        }
        stylePill(ctx, chip, state);
        return chip;
    }

    private void stylePill(@NonNull Context ctx, @NonNull TextView view, @NonNull PillState state) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        int error = resolveSemanticErrorColor(ctx);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);

        if (state == PillState.ACTIVE) {
            bg.setColor(ColorUtils.setAlphaComponent(primary, 36));
            bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 140));
            view.setTextColor(primary);
        } else if (state == PillState.EXCLUDED) {
            bg.setColor(ColorUtils.setAlphaComponent(error, 34));
            bg.setStroke(strokePx, ColorUtils.setAlphaComponent(error, 140));
            view.setTextColor(error);
        } else {
            bg.setColor(resolveThemeColor(ctx, android.R.attr.colorBackground));
            bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
            view.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
        }
        view.setBackground(bg);
    }

    private void styleSelectorRow(@NonNull Context ctx, @NonNull View row, @NonNull PillState state) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        int error = resolveSemanticErrorColor(ctx);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(12f * density);
        if (state == PillState.ACTIVE) {
            bg.setColor(ColorUtils.setAlphaComponent(primary, 24));
            bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 130));
        } else if (state == PillState.EXCLUDED) {
            bg.setColor(ColorUtils.setAlphaComponent(error, 24));
            bg.setStroke(strokePx, ColorUtils.setAlphaComponent(error, 130));
        } else {
            bg.setColor(resolveThemeColor(ctx, android.R.attr.colorBackground));
            bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
        }
        row.setBackground(bg);
    }

    private void styleCountBadge(@NonNull Context ctx, @NonNull TextView badge) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(ColorUtils.setAlphaComponent(primary, 34));
        badge.setBackground(bg);
        badge.setTextColor(primary);
    }

    private int resolveSemanticErrorColor(@NonNull Context ctx) {
        return isLightTheme
                ? resolveThemeColor(ctx, androidx.appcompat.R.attr.colorError)
                : 0xFFFF8A80;
    }

    private void styleInputBox(@NonNull Context ctx, @NonNull EditText editText) {
        float density = ctx.getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(12f * density);
        bg.setColor(resolveThemeColor(ctx, android.R.attr.colorBackground));
        bg.setStroke(Math.max(1, Math.round(density)), resolveThemeColor(ctx, R.attr.colorBackground10));
        editText.setBackground(bg);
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
                return ctx.getString(R.string.filter_proto_web_ui);
            default:
                return proto.name();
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
                return ctx.getString(R.string.filter_identity_ttl_os);
            default:
                return filter.name();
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

    private abstract static class SimpleTextWatcher implements TextWatcher {
        @Override
        public void beforeTextChanged(CharSequence s, int start, int count, int after) {
        }

        @Override
        public void onTextChanged(CharSequence s, int start, int before, int count) {
        }
    }
}
