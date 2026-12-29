package com.av19.netanalyzer.ui.home;

import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.ImageButton;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.ui.settings.ProUpgradeActivity;
import com.av19.netanalyzer.utils.PreferencesManager;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.bottomsheet.BottomSheetDialogFragment;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class AdvancedSettingsBottomSheet extends BottomSheetDialogFragment
        implements MethodConfigDialogFragment.ConfigSaveListener, ImportConfigDialogFragment.ImportListener {

    private PreferencesManager pm;
    private ProManager proManager;
    private List<MaterialButton> methodButtons;
    private MaterialButton btnAuto;
    private MaterialButton btnPorts500;
    private MaterialButton btnPorts1000;
    private ImageButton btnImport;
    private ImageButton btnExport;
    private MaterialButtonToggleGroup groupPorts;
    private boolean updatingPortsSelection = false;

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        pm = new PreferencesManager(requireContext());
        proManager = ProManager.getInstance(requireContext());
    }

    @Override
    public void onStart() {
        super.onStart();
        if (getDialog() != null && getDialog().getWindow() != null) {
            Window window = getDialog().getWindow();
            window.setFlags(WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS);
        }
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.layout_advanced_settings, container, false);

        ViewCompat.setOnApplyWindowInsetsListener(v, (view, windowInsets) -> {
            Insets systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.navigationBars());
            int basePaddingBottom = (int) (24 * getResources().getDisplayMetrics().density);
            view.setPadding(view.getPaddingLeft(), view.getPaddingTop(),
                    view.getPaddingRight(), basePaddingBottom + systemBars.bottom);
            return windowInsets;
        });

        btnAuto = v.findViewById(R.id.btn_method_auto);
        MaterialButton btnArp = v.findViewById(R.id.btn_method_arp);
        MaterialButton btnTcp = v.findViewById(R.id.btn_method_tcp);
        MaterialButton btnIcmp = v.findViewById(R.id.btn_method_icmp);
        MaterialButton btnMdns = v.findViewById(R.id.btn_method_mdns);
        MaterialButton btnSsdp = v.findViewById(R.id.btn_method_ssdp);
        MaterialButton btnNetbios = v.findViewById(R.id.btn_method_netbios);
        MaterialButton btnWsd = v.findViewById(R.id.btn_method_wsd);
        MaterialButton btnSnmp = v.findViewById(R.id.btn_method_snmp);
        MaterialButton btnRdns = v.findViewById(R.id.btn_method_rdns);
        btnImport = v.findViewById(R.id.btn_import);
        btnExport = v.findViewById(R.id.btn_export);
        btnPorts500 = v.findViewById(R.id.btn_ports_500);
        btnPorts1000 = v.findViewById(R.id.btn_ports_1000);
        groupPorts = v.findViewById(R.id.toggle_group_ports);

        methodButtons = Arrays.asList(btnArp, btnTcp, btnIcmp, btnMdns, btnSsdp, btnNetbios, btnWsd, btnSnmp, btnRdns);

        // Tooltips
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            btnTcp.setTooltipText(getString(R.string.adv_settings_long_press));
            btnIcmp.setTooltipText(getString(R.string.adv_settings_long_press));
            btnMdns.setTooltipText(getString(R.string.adv_settings_long_press));
            btnSsdp.setTooltipText(getString(R.string.adv_settings_long_press));
            btnNetbios.setTooltipText(getString(R.string.adv_settings_long_press));
            btnWsd.setTooltipText(getString(R.string.adv_settings_long_press));
            btnSnmp.setTooltipText(getString(R.string.adv_settings_long_press));
            btnRdns.setTooltipText(getString(R.string.adv_settings_long_press));
        }

        // AUTO listener
        btnAuto.setOnClickListener(vw -> {
            if (btnAuto.isChecked()) {
                for (MaterialButton btn : methodButtons) {
                    btn.setChecked(false);
                }
            } else {
                boolean anyChecked = false;
                for (MaterialButton btn : methodButtons) {
                    if (btn.isChecked()) {
                        anyChecked = true;
                        break;
                    }
                }
                if (!anyChecked) btnAuto.setChecked(true);
            }
        });

        // Manual method listener
        View.OnClickListener clickListener = vw -> {
            MaterialButton btn = (MaterialButton) vw;
            if (!proManager.hasAccess(ProFeature.MANUAL_METHOD_TUNING)) {
                btn.setChecked(false);
                btnAuto.setChecked(true);
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.MANUAL_METHOD_TUNING));
                return;
            }
            if (btn.isChecked()) {
                if (btn.getId() == R.id.btn_method_arp) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && !isRootAvailable()) {
                        SnackbarUtils.showWarning(requireView(), requireContext(),
                                getString(R.string.adv_settings_arp_warning));
                    }
                }
                if (btnAuto.isChecked()) btnAuto.setChecked(false);
            } else {
                boolean anyChecked = false;
                for (MaterialButton b : methodButtons) {
                    if (b.isChecked()) {
                        anyChecked = true;
                        break;
                    }
                }
                if (!anyChecked && !btnAuto.isChecked()) {
                    btnAuto.setChecked(true);
                }
            }
        };

        // Long‑click: ahora mostramos el DialogFragment
        View.OnLongClickListener longClickListener = vw -> {
            if (!proManager.hasAccess(ProFeature.MANUAL_METHOD_TUNING)) {
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.MANUAL_METHOD_TUNING));
                return true;
            }
            MaterialButton btn = (MaterialButton) vw;
            String methodName = getMethodNameFromButton(btn);
            MethodConfigDialogFragment dialogFrag = MethodConfigDialogFragment.newInstance(methodName);
            dialogFrag.show(getChildFragmentManager(), MethodConfigDialogFragment.class.getSimpleName());
            return true;
        };

        for (MaterialButton btn : methodButtons) {
            btn.setOnClickListener(clickListener);
        }
        btnTcp.setOnLongClickListener(longClickListener);
        btnIcmp.setOnLongClickListener(longClickListener);
        btnMdns.setOnLongClickListener(longClickListener);
        btnSsdp.setOnLongClickListener(longClickListener);
        btnNetbios.setOnLongClickListener(longClickListener);
        btnWsd.setOnLongClickListener(longClickListener);
        btnSnmp.setOnLongClickListener(longClickListener);
        btnRdns.setOnLongClickListener(longClickListener);

        // Export / Import (solo ajustes avanzados)
        btnExport.setOnClickListener(view -> {
            if (!proManager.hasAccess(ProFeature.EXPORT_IMPORT)) {
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.EXPORT_IMPORT));
                return;
            }
            String json = pm.exportAdvancedSettings();
            Intent shareIntent = new Intent(Intent.ACTION_SEND);
            shareIntent.setType("text/plain");
            shareIntent.putExtra(Intent.EXTRA_TEXT, json);
            startActivity(Intent.createChooser(shareIntent, getString(R.string.adv_settings_export_title)));
        });

        btnImport.setOnClickListener(view -> {
            if (!proManager.hasAccess(ProFeature.EXPORT_IMPORT)) {
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.EXPORT_IMPORT));
                return;
            }
            ImportConfigDialogFragment dialog = ImportConfigDialogFragment.newInstance(ImportConfigDialogFragment.TYPE_ADVANCED_SETTINGS);
            dialog.show(getChildFragmentManager(), "import_config");
        });

        groupPorts.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if (updatingPortsSelection || !isChecked) {
                return;
            }
            if ((checkedId == R.id.btn_ports_500 || checkedId == R.id.btn_ports_1000)
                    && !proManager.hasAccess(ProFeature.DEEP_PORT_SCAN)) {
                updatingPortsSelection = true;
                groupPorts.check(R.id.btn_ports_100);
                updatingPortsSelection = false;
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.DEEP_PORT_SCAN));
            }
        });

        // Load saved selection and observe Pro state
        updateProUi(proManager.isPro());
        proManager.getIsPro().observe(getViewLifecycleOwner(), isPro ->
                updateProUi(Boolean.TRUE.equals(isPro)));

        v.findViewById(R.id.btn_save_config).setOnClickListener(view -> {
            saveConfiguration();
            pm.println();
            dismiss();
        });

        return v;
    }

    @Override
    public void onConfigSaved(String methodName) {
        // Actualmente no hace falta hacer nada porque PreferencesManager ya se actualiza solo.
    }

    private void updateProUi(boolean isPro) {
        if (!isAdded()) return;
        float methodAlpha = isPro ? 1.0f : 0.72f;
        for (MaterialButton btn : methodButtons) {
            btn.setAlpha(methodAlpha);
        }
        float ioAlpha = isPro ? 1.0f : 0.62f;
        btnImport.setAlpha(ioAlpha);
        btnExport.setAlpha(ioAlpha);

        if (isPro) {
            btnPorts500.setIcon(null);
            btnPorts1000.setIcon(null);
            btnPorts500.setAlpha(1.0f);
            btnPorts1000.setAlpha(1.0f);
        } else {
            int iconSize = Math.round(14 * getResources().getDisplayMetrics().density);
            btnPorts500.setIcon(ContextCompat.getDrawable(requireContext(), R.drawable.ic_lock));
            btnPorts500.setIconSize(iconSize);
            btnPorts500.setIconGravity(MaterialButton.ICON_GRAVITY_TEXT_END);
            btnPorts500.setIconPadding(Math.round(4 * getResources().getDisplayMetrics().density));
            btnPorts1000.setIcon(ContextCompat.getDrawable(requireContext(), R.drawable.ic_lock));
            btnPorts1000.setIconSize(iconSize);
            btnPorts1000.setIconGravity(MaterialButton.ICON_GRAVITY_TEXT_END);
            btnPorts1000.setIconPadding(Math.round(4 * getResources().getDisplayMetrics().density));
            btnPorts500.setAlpha(0.78f);
            btnPorts1000.setAlpha(0.78f);
        }
        loadSavedSelection();
    }

    private void loadSavedSelection() {
        boolean isPro = proManager.isPro();
        List<String> activeMethods = isPro ? pm.getActiveMethods() : Arrays.asList("AUTO");
        boolean autoSelected = activeMethods.contains("AUTO") || !isPro;

        btnAuto.setChecked(autoSelected);
        for (MaterialButton btn : methodButtons) {
            String methodName = getMethodNameFromButton(btn);
            boolean checked = isPro && activeMethods.contains(methodName);
            btn.setChecked(checked);
        }

        String level = proManager.getEffectiveScanLevel(pm.getScanLevel());
        int portId = R.id.btn_ports_100;
        if ("500".equals(level)) portId = R.id.btn_ports_500;
        else if ("1000".equals(level)) portId = R.id.btn_ports_1000;
        updatingPortsSelection = true;
        groupPorts.check(portId);
        updatingPortsSelection = false;
    }

    private void saveConfiguration() {
        if (!proManager.isPro()) {
            pm.setActiveMethods(Arrays.asList("AUTO"));
            pm.setScanLevel("100");
            return;
        }
        List<String> selectedMethods = new ArrayList<>();
        if (btnAuto.isChecked()) {
            selectedMethods.add("AUTO");
        } else {
            for (MaterialButton btn : methodButtons) {
                if (btn.isChecked()) {
                    selectedMethods.add(getMethodNameFromButton(btn));
                }
            }
        }
        pm.setActiveMethods(selectedMethods);
        pm.setScanLevel(getPortsFromId(groupPorts.getCheckedButtonId()));
    }

    private String getMethodNameFromButton(MaterialButton btn) {
        int id = btn.getId();
        if (id == R.id.btn_method_arp) return "ARP";
        if (id == R.id.btn_method_tcp) return "TCP";
        if (id == R.id.btn_method_icmp) return "ICMP";
        if (id == R.id.btn_method_mdns) return "MDNS";
        if (id == R.id.btn_method_ssdp) return "SSDP";
        if (id == R.id.btn_method_netbios) return "NETBIOS";
        if (id == R.id.btn_method_wsd) return "WSD";
        if (id == R.id.btn_method_snmp) return "SNMP";
        if (id == R.id.btn_method_rdns) return "RDNS";
        return "AUTO";
    }

    private String getPortsFromId(int id) {
        if (id == R.id.btn_ports_500) return "500";
        if (id == R.id.btn_ports_1000) return "1000";
        return "100";
    }

    private boolean isRootAvailable() {
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su/xbin", "/su/bin/su"};
        for (String path : paths) {
            if (new java.io.File(path).exists()) return true;
        }
        return false;
    }

    @Override
    public void onImportSuccess() {
        loadSavedSelection();
    }
}