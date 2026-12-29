package com.av19.netanalyzer.ui.settings;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.BillingManager;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.utils.PermissionManager;
import com.av19.netanalyzer.utils.SnackbarUtils;

import java.util.ArrayList;
import java.util.List;

public class SettingsFragment extends Fragment implements SettingsAdapter.OnSettingClickListener {

    private static final String KEY_PRO = "pro_plan";
    private static final String KEY_PERMISSIONS = "permissions";
    private static final String KEY_ABOUT = "about";

    private RecyclerView recyclerView;
    private SettingsAdapter adapter;
    private List<SettingsItem> settingsList;
    private SharedPreferences prefs;
    private ProManager proManager;
    private BillingManager billingManager;
    private boolean isProActive = false;
    private String currentProPrice = ProManager.FALLBACK_PRICE;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_settings, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        prefs = requireContext().getSharedPreferences("MiAppPrefs", Context.MODE_PRIVATE);
        proManager = ProManager.getInstance(requireContext());
        billingManager = BillingManager.getInstance(requireContext());
        isProActive = proManager.isPro();
        String price = billingManager.getFormattedPrice().getValue();
        if (price != null && !price.trim().isEmpty()) {
            currentProPrice = price;
        }
        initViews(view);
        setupSettings();
        observeProState();
    }

    @Override
    public void onResume() {
        super.onResume();
        refreshPermissionsSummary();
    }

    private void initViews(View view) {
        recyclerView = view.findViewById(R.id.recyclerViewSettings);
        recyclerView.setLayoutManager(new LinearLayoutManager(requireContext()));
    }

    private void setupSettings() {
        settingsList = new ArrayList<>();

        String currentTheme = prefs.getString("tema", "auto");
        String currentLanguage = prefs.getString("idioma", "es");
        String versionName = getVersionName();

        int themeIndex = getIndexForTheme(currentTheme);
        int languageIndex = getIndexForLanguage(currentLanguage);

        // Item Pro (NAVIGATION)
        settingsList.add(new SettingsItem(
                R.drawable.ic_pro,
                getString(R.string.settings_pro_title),
                getProSubtitle(),
                SettingsItem.Type.NAVIGATION,
                (String) null,
                KEY_PRO
        ));

        // Item Tema (INFO con opciones)
        SettingsItem themeItem = new SettingsItem(
                R.drawable.ic_theme,
                getString(R.string.settings_theme),
                getThemeOptionText(themeIndex),
                SettingsItem.Type.INFO,
                new String[]{
                        getString(R.string.settings_theme_default),
                        getString(R.string.settings_theme_light),
                        getString(R.string.settings_theme_dark),
                        getString(R.string.settings_theme_amoled)
                },
                new String[]{"auto", "light", "dark", "amoled"},
                "tema",
                themeIndex
        );
        themeItem.setLockedOptions(new boolean[]{false, false, false, !isProActive});
        settingsList.add(themeItem);

        // Item Idioma (INFO con opciones)
        settingsList.add(new SettingsItem(
                R.drawable.ic_language,
                getString(R.string.settings_language),
                getLanguageOptionText(languageIndex),
                SettingsItem.Type.INFO,
                new String[]{
                        getString(R.string.settings_language_spanish),
                        getString(R.string.settings_language_basque),
                        getString(R.string.settings_language_english)
                },
                new String[]{"es", "eu", "en"},
                "idioma",
                languageIndex
        ));

        // Item Permisos (NAVIGATION)
        settingsList.add(new SettingsItem(
                R.drawable.ic_permissions,
                getString(R.string.settings_permissions_section),
                getPermissionsSummary(),
                SettingsItem.Type.NAVIGATION,
                (String) null,
                KEY_PERMISSIONS
        ));

        // Item Acerca de (NAVIGATION)
        settingsList.add(new SettingsItem(
                R.drawable.ic_about,
                getString(R.string.settings_about),
                getString(R.string.version, versionName),
                SettingsItem.Type.NAVIGATION,
                (String) null,
                KEY_ABOUT
        ));

        adapter = new SettingsAdapter(settingsList, this, requireContext());
        recyclerView.setAdapter(adapter);
    }

    private String getProSubtitle() {
        return isProActive
                ? getString(R.string.settings_pro_subtitle_active)
                : getString(R.string.settings_pro_subtitle_free, currentProPrice);
    }

    private void observeProState() {
        proManager.getIsPro().observe(getViewLifecycleOwner(), isPro -> {
            isProActive = Boolean.TRUE.equals(isPro);
            refreshProUi();
        });
        billingManager.getFormattedPrice().observe(getViewLifecycleOwner(), price -> {
            if (price != null && !price.trim().isEmpty()) {
                currentProPrice = price;
                refreshProUi();
            }
        });
    }

    private void refreshProUi() {
        if (!isAdded() || settingsList == null || adapter == null) return;
        for (int i = 0; i < settingsList.size(); i++) {
            SettingsItem item = settingsList.get(i);
            if (KEY_PRO.equals(item.getSettingKey())) {
                String subtitle = getProSubtitle();
                if (!subtitle.equals(item.getSubtitle())) {
                    item.setSubtitle(subtitle);
                    adapter.notifyItemChanged(i);
                }
            } else if ("tema".equals(item.getSettingKey())) {
                boolean wasLocked = item.isOptionLocked(3);
                boolean shouldLock = !isProActive;
                if (wasLocked != shouldLock) {
                    item.setLockedOptions(new boolean[]{false, false, false, shouldLock});
                    adapter.notifyItemChanged(i);
                }
            }
        }
    }

    private String getPermissionsSummary() {
        Context ctx = requireContext();
        List<PermissionManager.PermissionGroup> groups =
                PermissionManager.getVisiblePermissionGroups(Build.VERSION.SDK_INT, PermissionManager.getTargetSdk(ctx));
        int grantedCount = 0;
        for (PermissionManager.PermissionGroup group : groups) {
            if (PermissionManager.isGroupGranted(ctx, group)) {
                grantedCount++;
            }
        }
        return getString(R.string.settings_permissions_summary, grantedCount, groups.size());
    }

    private void refreshPermissionsSummary() {
        if (!isAdded() || settingsList == null || adapter == null) return;
        String summary = getPermissionsSummary();
        for (int i = 0; i < settingsList.size(); i++) {
            SettingsItem item = settingsList.get(i);
            if (KEY_PERMISSIONS.equals(item.getSettingKey())) {
                if (!summary.equals(item.getSubtitle())) {
                    item.setSubtitle(summary);
                    adapter.notifyItemChanged(i);
                }
                return;
            }
        }
    }

    private String getVersionName() {
        try {
            PackageInfo pInfo = requireContext().getPackageManager().getPackageInfo(requireContext().getPackageName(), 0);
            return pInfo.versionName != null ? pInfo.versionName : "1.0.0";
        } catch (PackageManager.NameNotFoundException e) {
            return "1.0.0";
        }
    }

    private int getIndexForTheme(String theme) {
        switch (theme) {
            case "auto":
                return 0;
            case "light":
                return 1;
            case "dark":
                return 2;
            case "amoled":
                return 3;
            default:
                return 0;
        }
    }

    private int getIndexForLanguage(String language) {
        switch (language) {
            case "es":
                return 0;
            case "eu":
                return 1;
            case "en":
                return 2;
            default:
                return 0;
        }
    }

    private String getThemeOptionText(int index) {
        switch (index) {
            case 1:
                return getString(R.string.settings_theme_light);
            case 2:
                return getString(R.string.settings_theme_dark);
            case 3:
                return getString(R.string.settings_theme_amoled);
            default:
                return getString(R.string.settings_theme_default);
        }
    }

    private String getLanguageOptionText(int index) {
        switch (index) {
            case 1:
                return getString(R.string.settings_language_basque);
            case 2:
                return getString(R.string.settings_language_english);
            default:
                return getString(R.string.settings_language_spanish);
        }
    }

    @Override
    public void onSettingClicked(SettingsItem item, int position) {
        String key = item.getSettingKey();
        if (KEY_PRO.equals(key)) {
            startActivity(ProUpgradeActivity.createIntent(requireContext(), null));
        } else if (KEY_PERMISSIONS.equals(key)) {
            startActivity(new Intent(requireContext(), PermissionsActivity.class));
        } else if (KEY_ABOUT.equals(key)) {
            startActivity(new Intent(requireContext(), AboutActivity.class));
        }
    }

    @Override
    public void onLockedOptionClicked(SettingsItem item, int optionIndex) {
        if ("tema".equals(item.getSettingKey()) && optionIndex == 3) {
            startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.AMOLED_THEME));
        }
    }

    @Override
    public void onOptionSelected(SettingsItem item, int optionIndex) {
        String settingKey = item.getSettingKey();
        String value = item.getOptionValues()[optionIndex];

        if ("tema".equals(settingKey)) {
            if (getActivity() instanceof AppCompatActivity) {
                SettingsOperations.setAppTheme((AppCompatActivity) getActivity(), value);
            }
        } else if ("idioma".equals(settingKey)) {
            if (getActivity() instanceof AppCompatActivity) {
                SettingsOperations.setLanguageChange((AppCompatActivity) getActivity(), value);
            }
        }
    }

    @Override
    public void onSwitchChanged(SettingsItem item, boolean isChecked, int position) {
        String key = item.getSettingKey();
        if (key != null) {
            prefs.edit().putBoolean(key, isChecked).apply();
        }
    }

    @Override
    public void onKeyChanged(SettingsItem item, String newValue) {
        String key = item.getSettingKey();
        if (key != null) {
            prefs.edit().putString(key, newValue).apply();
            int msgRes = newValue.isEmpty() ? R.string.settings_key_cleared : R.string.settings_key_saved;
            SnackbarUtils.showSuccess(requireView(), requireContext(), getString(msgRes));
        }
    }
}
