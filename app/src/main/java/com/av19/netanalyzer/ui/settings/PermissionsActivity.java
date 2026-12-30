package com.av19.netanalyzer.ui.settings;

import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.Nullable;
import androidx.appcompat.widget.SwitchCompat;
import androidx.core.app.ActivityCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.ui.base.BaseActivity;
import com.av19.netanalyzer.utils.PermissionManager;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.appbar.MaterialToolbar;

import java.util.ArrayList;
import java.util.List;

public class PermissionsActivity extends BaseActivity {

    private View rootView;
    private final List<PermissionCardHolder> cardHolders = new ArrayList<>();
    private ActivityResultLauncher<String[]> permissionLauncher;

    @Nullable
    private PermissionManager.PermissionGroup pendingGroup;
    @Nullable
    private String pendingTitle;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_permissions);

        rootView = findViewById(R.id.permissionsRoot);
        EdgeToEdge.enable(this);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        toolbar.setNavigationOnClickListener(v -> finish());

        permissionLauncher = registerForActivityResult(
                new ActivityResultContracts.RequestMultiplePermissions(),
                result -> {
                    PermissionManager.PermissionGroup group = pendingGroup;
                    String title = pendingTitle;
                    pendingGroup = null;
                    pendingTitle = null;

                    refreshPermissionCards();

                    if (group == null) return;
                    if (PermissionManager.isGroupGranted(this, group)) {
                        SnackbarUtils.showSuccess(
                                rootView,
                                this,
                                getString(R.string.settings_perm_granted_snackbar, title)
                        );
                    } else {
                        String[] perms = PermissionManager.getPermissionsForGroup(group);
                        boolean blockedByOs = false;
                        for (String perm : perms) {
                            if (!ActivityCompat.shouldShowRequestPermissionRationale(this, perm)) {
                                blockedByOs = true;
                                break;
                            }
                        }
                        if (blockedByOs) {
                            SnackbarUtils.showWarning(
                                    rootView,
                                    this,
                                    getString(R.string.settings_perm_open_system_settings, title)
                            );
                            openAppPermissionSettings();
                        }
                    }
                }
        );

        LinearLayout container = findViewById(R.id.permissionsContainer);
        LayoutInflater inflater = LayoutInflater.from(this);
        List<PermissionManager.PermissionGroup> visibleGroups =
                PermissionManager.getVisiblePermissionGroups(Build.VERSION.SDK_INT, PermissionManager.getTargetSdk(this));

        for (PermissionManager.PermissionGroup group : visibleGroups) {
            if (container.getChildCount() > 0) {
                container.addView(createDivider());
            }
            View card = inflater.inflate(R.layout.item_permission_card, container, false);
            ImageView ivIcon = card.findViewById(R.id.ivPermIcon);
            TextView tvTitle = card.findViewById(R.id.tvPermTitle);
            TextView tvStatus = card.findViewById(R.id.tvPermStatus);
            TextView tvDesc = card.findViewById(R.id.tvPermDesc);
            SwitchCompat switchPerm = card.findViewById(R.id.switchPerm);

            String title = getPermissionTitle(group);
            ivIcon.setImageResource(getPermissionIcon(group));
            tvTitle.setText(title);
            tvDesc.setText(getPermissionDescription(group));

            PermissionCardHolder holder = new PermissionCardHolder(group, title, tvStatus, switchPerm);
            cardHolders.add(holder);

            card.setOnClickListener(v -> switchPerm.toggle());
            bindCardState(holder);
            container.addView(card);
        }

        View btnSystemSettings = findViewById(R.id.btnOpenSystemSettings);
        btnSystemSettings.setOnClickListener(v -> openAppPermissionSettings());
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshPermissionCards();
    }

    private void refreshPermissionCards() {
        for (PermissionCardHolder holder : cardHolders) {
            bindCardState(holder);
        }
    }

    private void bindCardState(PermissionCardHolder holder) {
        boolean granted = PermissionManager.isGroupGranted(this, holder.group);
        boolean compatBlocked = holder.group == PermissionManager.PermissionGroup.LOCAL_NETWORK
                && PermissionManager.isLocalNetworkBlockedByAppOp(this);
        int statusRes = granted
                ? R.string.settings_perm_status_granted
                : (compatBlocked ? R.string.settings_perm_status_blocked : R.string.settings_perm_status_denied);
        holder.tvStatus.setText(statusRes);
        if (granted) {
            holder.tvStatus.setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary));
            holder.tvStatus.setAlpha(1.0f);
        } else {
            holder.tvStatus.setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurface));
            holder.tvStatus.setAlpha(compatBlocked ? 0.85f : 0.62f);
        }

        holder.switchView.setOnCheckedChangeListener(null);
        holder.switchView.setChecked(granted);
        holder.switchView.setOnCheckedChangeListener((buttonView, isChecked) -> {
            // Revert visually to real OS state until user grants or revokes in Android settings
            holder.switchView.setOnCheckedChangeListener(null);
            holder.switchView.setChecked(granted);
            bindCardState(holder);

            if (isChecked) {
                if (compatBlocked) {
                    SnackbarUtils.showWarning(
                            rootView,
                            this,
                            getString(R.string.settings_perm_local_network_compat_blocked)
                    );
                    openAppPermissionSettings();
                } else {
                    pendingGroup = holder.group;
                    pendingTitle = holder.title;
                    permissionLauncher.launch(PermissionManager.getPermissionsForGroup(holder.group));
                }
            } else {
                SnackbarUtils.showWarning(
                        rootView,
                        this,
                        getString(R.string.settings_perm_revoke_in_system, holder.title)
                );
                openAppPermissionSettings();
            }
        });
    }

    private View createDivider() {
        float density = getResources().getDisplayMetrics().density;
        View divider = new View(this);
        divider.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.max(1, Math.round(density))
        ));
        divider.setBackgroundColor(resolveThemeColor(android.R.attr.colorBackground));
        return divider;
    }

    private int resolveThemeColor(int attr) {
        TypedValue tv = new TypedValue();
        if (getTheme().resolveAttribute(attr, tv, true)) {
            return tv.data;
        }
        return Color.WHITE;
    }

    private void openAppPermissionSettings() {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        intent.setData(Uri.fromParts("package", getPackageName(), null));
        startActivity(intent);
    }

    private int getPermissionIcon(PermissionManager.PermissionGroup group) {
        switch (group) {
            case LOCATION:
                return R.drawable.ic_location;
            case NEARBY_WIFI:
                return R.drawable.ic_wifi_nearby;
            case NOTIFICATIONS:
                return R.drawable.ic_notification;
            case LOCAL_NETWORK:
            default:
                return R.drawable.ic_router;
        }
    }

    private String getPermissionTitle(PermissionManager.PermissionGroup group) {
        switch (group) {
            case LOCATION:
                return getString(R.string.perm_location_title);
            case NEARBY_WIFI:
                return getString(R.string.perm_nearby_title);
            case NOTIFICATIONS:
                return getString(R.string.perm_notifications_title);
            case LOCAL_NETWORK:
            default:
                return getString(R.string.perm_local_network_title);
        }
    }

    private String getPermissionDescription(PermissionManager.PermissionGroup group) {
        switch (group) {
            case LOCATION:
                return getString(R.string.perm_location_desc);
            case NEARBY_WIFI:
                return getString(R.string.perm_nearby_desc);
            case NOTIFICATIONS:
                return getString(R.string.perm_notifications_desc);
            case LOCAL_NETWORK:
            default:
                return getString(R.string.perm_local_network_desc);
        }
    }

    private static final class PermissionCardHolder {
        final PermissionManager.PermissionGroup group;
        final String title;
        final TextView tvStatus;
        final SwitchCompat switchView;

        PermissionCardHolder(PermissionManager.PermissionGroup group, String title,
                             TextView tvStatus, SwitchCompat switchView) {
            this.group = group;
            this.title = title;
            this.tvStatus = tvStatus;
            this.switchView = switchView;
        }
    }
}
