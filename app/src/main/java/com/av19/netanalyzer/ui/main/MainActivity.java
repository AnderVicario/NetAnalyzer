package com.av19.netanalyzer.ui.main;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;

import androidx.activity.EdgeToEdge;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.BillingManager;
import com.av19.netanalyzer.ui.base.BaseActivity;
import com.av19.netanalyzer.ui.devices.DevicesFragment;
import com.av19.netanalyzer.ui.home.HomeFragment;
import com.av19.netanalyzer.ui.settings.SettingsFragment;
import com.av19.netanalyzer.utils.PermissionManager;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.bottomnavigation.BottomNavigationView;

import java.util.List;

public class MainActivity extends BaseActivity implements PermissionOnboardingDialogFragment.Listener {

    private static final String TAG_PERMISSION_ONBOARDING = "permission_onboarding";
    private BottomNavigationView bottomNavigationView;
    private ActivityResultLauncher<String[]> permissionLauncher;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        setupWindow();
        BillingManager.getInstance(this).startConnection();

        permissionLauncher = registerForActivityResult(
                new ActivityResultContracts.RequestMultiplePermissions(),
                result -> {
                    PermissionManager.setOnboardingCompleted(this, true);
                    View root = findViewById(R.id.main);
                    if (PermissionManager.hasAllRuntimePermissions(this)) {
                        SnackbarUtils.showSuccess(root, this, getString(R.string.permissions_granted_all));
                    } else {
                        SnackbarUtils.showWarning(root, this, getString(R.string.permissions_partial_warning));
                    }
                }
        );

        bottomNavigationView = findViewById(R.id.bottom_navigation);

        // Fragment inicial
        if (savedInstanceState == null) {
            loadFragment(new HomeFragment());
            if ((!PermissionManager.hasAllRuntimePermissions(this)
                    && !PermissionManager.hasCompletedOnboarding(this))
                    || !PermissionManager.hasLocalNetworkAccess(this)) {
                showPermissionOnboarding(PermissionManager.isLocalNetworkBlockedByAppOp(this));
            }
        }

        bottomNavigationView.setOnItemSelectedListener(item -> {
            Fragment selectedFragment = null;

            if (item.getItemId() == R.id.nav_home) {
                selectedFragment = new HomeFragment();
            } else if (item.getItemId() == R.id.nav_devices) {
                selectedFragment = new DevicesFragment();
            } else if (item.getItemId() == R.id.nav_settings) {
                selectedFragment = new SettingsFragment();
            }

            return loadFragment(selectedFragment);
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        BillingManager.getInstance(this).refreshPurchases();
    }

    private void setupWindow() {
        EdgeToEdge.enable(this);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, 0);
            return insets;
        });
        Window window = getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
    }

    private boolean loadFragment(Fragment fragment) {
        if (fragment == null) return false;

        getSupportFragmentManager()
                .beginTransaction()
                .replace(R.id.fragment_container, fragment)
                .commit();

        return true;
    }

    public void showPermissionOnboardingForLocalNetwork() {
        showPermissionOnboarding(true);
    }

    private void showPermissionOnboarding(boolean showSettingsButton) {
        if (getSupportFragmentManager().findFragmentByTag(TAG_PERMISSION_ONBOARDING) != null) {
            return;
        }
        PermissionOnboardingDialogFragment dialog =
                PermissionOnboardingDialogFragment.newInstance(showSettingsButton);
        dialog.show(getSupportFragmentManager(), TAG_PERMISSION_ONBOARDING);
    }

    public void requestMissingPermissions() {
        List<String> missing = PermissionManager.getMissingRuntimePermissions(this);
        if (missing.isEmpty()) {
            PermissionManager.setOnboardingCompleted(this, true);
            return;
        }
        if (missing.size() == 1
                && PermissionManager.PERMISSION_ACCESS_LOCAL_NETWORK.equals(missing.get(0))
                && PermissionManager.isLocalNetworkBlockedByAppOp(this)) {
            View root = findViewById(R.id.main);
            SnackbarUtils.showWarning(root, this, getString(R.string.settings_perm_local_network_compat_blocked));
            openAppPermissionSettings();
            return;
        }
        permissionLauncher.launch(missing.toArray(new String[0]));
    }

    public void openAppPermissionSettings() {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        intent.setData(Uri.fromParts("package", getPackageName(), null));
        startActivity(intent);
    }

    @Override
    public void onAcceptPermissions() {
        requestMissingPermissions();
    }

    @Override
    public void onOpenSettings() {
        openAppPermissionSettings();
    }
}
