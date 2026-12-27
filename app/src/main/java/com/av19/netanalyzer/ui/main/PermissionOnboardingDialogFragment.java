package com.av19.netanalyzer.ui.main;

import android.app.Dialog;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.DialogFragment;
import androidx.fragment.app.Fragment;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.utils.PermissionManager;

public class PermissionOnboardingDialogFragment extends DialogFragment {

    private static final String ARG_SHOW_SETTINGS = "show_settings";

    private Listener listener;

    public interface Listener {
        void onAcceptPermissions();

        void onOpenSettings();
    }

    public static PermissionOnboardingDialogFragment newInstance(boolean showSettingsButton) {
        PermissionOnboardingDialogFragment frag = new PermissionOnboardingDialogFragment();
        Bundle args = new Bundle();
        args.putBoolean(ARG_SHOW_SETTINGS, showSettingsButton);
        frag.setArguments(args);
        return frag;
    }

    public void setListener(@Nullable Listener listener) {
        this.listener = listener;
    }

    @Override
    public void onAttach(@NonNull Context context) {
        super.onAttach(context);
        if (listener == null) {
            Fragment parent = getParentFragment();
            if (parent instanceof Listener) {
                listener = (Listener) parent;
            } else if (context instanceof Listener) {
                listener = (Listener) context;
            }
        }
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setStyle(DialogFragment.STYLE_NO_TITLE, android.R.style.Theme_DeviceDefault_Dialog);
        setCancelable(false);
    }

    @NonNull
    @Override
    public Dialog onCreateDialog(@Nullable Bundle savedInstanceState) {
        Dialog dialog = super.onCreateDialog(savedInstanceState);
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
        }
        return dialog;
    }

    @Override
    public void onStart() {
        super.onStart();
        Dialog dialog = getDialog();
        if (dialog != null && dialog.getWindow() != null) {
            int screenWidth = getResources().getDisplayMetrics().widthPixels;
            dialog.getWindow().setLayout(
                    (int) (screenWidth * 0.92),
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
        }
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        View root = inflater.inflate(R.layout.dialog_permissions_onboarding, container, false);

        int sdkInt = Build.VERSION.SDK_INT;
        View rowNearby = root.findViewById(R.id.row_perm_nearby);
        View rowLocalNetwork = root.findViewById(R.id.row_perm_local_network);
        View rowNotifications = root.findViewById(R.id.row_perm_notifications);

        rowNearby.setVisibility(sdkInt >= PermissionManager.API_ANDROID_13 ? View.VISIBLE : View.GONE);
        rowNotifications.setVisibility(sdkInt >= PermissionManager.API_ANDROID_13 ? View.VISIBLE : View.GONE);
        rowLocalNetwork.setVisibility(
                PermissionManager.requiresLocalNetworkRuntimePermission(
                        sdkInt,
                        PermissionManager.getTargetSdk(requireContext())
                ) ? View.VISIBLE : View.GONE
        );

        boolean showSettings = getArguments() != null && getArguments().getBoolean(ARG_SHOW_SETTINGS, false);
        Button btnOpenSettings = root.findViewById(R.id.btn_open_settings);
        btnOpenSettings.setVisibility(showSettings ? View.VISIBLE : View.GONE);
        btnOpenSettings.setOnClickListener(v -> {
            dismiss();
            if (listener != null) {
                listener.onOpenSettings();
            }
        });

        Button btnAccept = root.findViewById(R.id.btn_accept_permissions);
        btnAccept.setOnClickListener(v -> {
            dismiss();
            if (listener != null) {
                listener.onAcceptPermissions();
            }
        });

        return root;
    }
}
