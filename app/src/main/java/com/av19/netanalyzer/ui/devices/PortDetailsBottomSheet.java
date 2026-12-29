package com.av19.netanalyzer.ui.devices;

import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.HapticFeedbackConstants;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.probe.HttpHeadersProbe;
import com.av19.netanalyzer.probe.PortProbe;
import com.av19.netanalyzer.probe.PortProbeRegistry;
import com.av19.netanalyzer.probe.PortProbeResult;
import com.av19.netanalyzer.probe.SshAuthMethodsProbe;
import com.av19.netanalyzer.probe.TelnetProbe;
import com.av19.netanalyzer.ui.settings.ProUpgradeActivity;
import com.av19.netanalyzer.utils.NetUtils;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.bottomsheet.BottomSheetDialogFragment;
import com.google.android.material.button.MaterialButton;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

public class PortDetailsBottomSheet extends BottomSheetDialogFragment {

    public static final String TAG = "PortDetailsBottomSheet";

    private static final String ARG_IP = "arg_ip";
    private static final String ARG_DEVICE_TITLE = "arg_device_title";
    private static final String ARG_PORT = "arg_port";
    private static final String ARG_SERVICE_NAME = "arg_service_name";

    private String hostIp = "";
    private String deviceTitle = "";
    private int port = 0;
    @Nullable
    private String serviceName;
    @Nullable
    private String detectedScheme;
    @Nullable
    private String currentBrowserUrl;
    @Nullable
    private String lastFormattedOutput;
    @Nullable
    private PortProbe activeProbe;

    private ExecutorService probeExecutor;
    private final AtomicInteger probeGeneration = new AtomicInteger(0);

    private View rootView;
    private LinearLayout browserContainer;
    private TextView browserUrlText;
    private LinearLayout probeSection;
    private TextView probeHeader;
    private TextView probeBadge;
    private ImageButton copyButton;
    private ImageButton retryButton;
    private LinearLayout pathRow;
    private TextView pathLabel;
    private EditText pathInput;
    private LinearLayout loadingRow;
    private LinearLayout tlsSummaryContainer;
    private TextView tlsSummaryLabel;
    private TextView tlsSummaryText;
    private LinearLayout terminalContainer;
    private TextView outputText;
    private TextView errorText;
    private LinearLayout probeLockedContainer;
    private TextView probeLockedBadge;
    private TextView probeLockedText;
    private MaterialButton unlockProButton;
    private ProManager proManager;
    private boolean probeStartedForPro = false;
    private boolean isLightTheme;

    @NonNull
    public static PortDetailsBottomSheet newInstance(
            @NonNull String ip,
            @NonNull String deviceTitle,
            int port,
            @Nullable String serviceName
    ) {
        PortDetailsBottomSheet sheet = new PortDetailsBottomSheet();
        Bundle args = new Bundle();
        args.putString(ARG_IP, ip);
        args.putString(ARG_DEVICE_TITLE, deviceTitle);
        args.putInt(ARG_PORT, port);
        args.putString(ARG_SERVICE_NAME, serviceName);
        sheet.setArguments(args);
        return sheet;
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Bundle args = getArguments();
        if (args != null) {
            hostIp = args.getString(ARG_IP, "");
            deviceTitle = args.getString(ARG_DEVICE_TITLE, "");
            port = args.getInt(ARG_PORT, 0);
            serviceName = args.getString(ARG_SERVICE_NAME);
        }
    }

    @Override
    public void onStart() {
        super.onStart();
        if (getDialog() != null && getDialog().getWindow() != null) {
            Window window = getDialog().getWindow();
            window.setFlags(
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS
            );
        }
    }

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        return inflater.inflate(R.layout.bottom_sheet_port_details, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        rootView = view;
        Context ctx = requireContext();
        isLightTheme = detectLightTheme(ctx);
        probeExecutor = Executors.newSingleThreadExecutor();

        ViewCompat.setOnApplyWindowInsetsListener(view, (v, windowInsets) -> {
            Insets systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.navigationBars());
            int basePaddingBottom = Math.round(24 * getResources().getDisplayMetrics().density);
            v.setPadding(v.getPaddingLeft(), v.getPaddingTop(),
                    v.getPaddingRight(), basePaddingBottom + systemBars.bottom);
            return windowInsets;
        });

        TextView titleView = view.findViewById(R.id.portDetailsTitle);
        TextView subtitleView = view.findViewById(R.id.portDetailsSubtitle);
        ImageButton closeButton = view.findViewById(R.id.portDetailsCloseButton);
        TextView descriptionView = view.findViewById(R.id.portDetailsDescription);
        browserContainer = view.findViewById(R.id.portDetailsBrowserContainer);
        LinearLayout browserLinkArea = view.findViewById(R.id.portDetailsBrowserLinkArea);
        browserUrlText = view.findViewById(R.id.portDetailsBrowserUrl);
        MaterialButton openBrowserButton = view.findViewById(R.id.portDetailsOpenBrowserButton);
        probeSection = view.findViewById(R.id.portDetailsProbeSection);
        probeHeader = view.findViewById(R.id.portDetailsProbeHeader);
        probeBadge = view.findViewById(R.id.portDetailsProbeBadge);
        copyButton = view.findViewById(R.id.portDetailsCopyButton);
        retryButton = view.findViewById(R.id.portDetailsRetryButton);
        pathRow = view.findViewById(R.id.portDetailsPathRow);
        pathLabel = view.findViewById(R.id.portDetailsPathLabel);
        pathInput = view.findViewById(R.id.portDetailsPathInput);
        MaterialButton probeGoButton = view.findViewById(R.id.portDetailsProbeGoButton);
        loadingRow = view.findViewById(R.id.portDetailsLoadingRow);
        tlsSummaryContainer = view.findViewById(R.id.portDetailsTlsSummaryContainer);
        tlsSummaryLabel = view.findViewById(R.id.portDetailsTlsSummaryLabel);
        tlsSummaryText = view.findViewById(R.id.portDetailsTlsSummaryText);
        terminalContainer = view.findViewById(R.id.portDetailsTerminalContainer);
        outputText = view.findViewById(R.id.portDetailsOutputText);
        errorText = view.findViewById(R.id.portDetailsErrorText);
        probeLockedContainer = view.findViewById(R.id.portDetailsProbeLockedContainer);
        probeLockedBadge = view.findViewById(R.id.portDetailsProbeLockedBadge);
        probeLockedText = view.findViewById(R.id.portDetailsProbeLockedText);
        unlockProButton = view.findViewById(R.id.portDetailsUnlockProButton);
        proManager = ProManager.getInstance(ctx);

        // Styled rounded cards matching app theme
        applyCardBackground(ctx, browserContainer, 14f,
                isLightTheme ? 0x106200EE : 0x1800BBFF,
                isLightTheme ? 0x336200EE : 0x4400BBFF);
        applyCardBackground(ctx, pathRow, 12f,
                isLightTheme ? 0x0C000000 : 0x14FFFFFF,
                isLightTheme ? 0x22000000 : 0x28FFFFFF);
        applyCardBackground(ctx, tlsSummaryContainer, 12f,
                isLightTheme ? 0x1200897B : 0x1A03DAC5,
                isLightTheme ? 0x4400897B : 0x5503DAC5);
        applyCardBackground(ctx, terminalContainer, 12f,
                resolveThemeColor(ctx, R.attr.colorTerminal),
                isLightTheme ? 0x22000000 : 0x2AFFFFFF);
        applyCardBackground(ctx, probeLockedContainer, 14f,
                isLightTheme ? 0x106200EE : 0x1A8E2DE2,
                isLightTheme ? 0x556200EE : 0x66BB86FC);
        applyCardBackground(ctx, probeLockedBadge, 999f,
                isLightTheme ? 0x1F6200EE : 0x29BB86FC,
                isLightTheme ? 0x776200EE : 0x88BB86FC);
        probeLockedBadge.setTextColor(isLightTheme ? 0xFF6200EE : 0xFFBB86FC);

        // Header
        if (serviceName != null && !serviceName.trim().isEmpty()) {
            titleView.setText(getString(R.string.port_details_title_with_service, port, serviceName));
        } else {
            titleView.setText(getString(R.string.port_details_title_format, port));
        }
        String endpoint = formatEndpoint(hostIp, port);
        if (deviceTitle != null && !deviceTitle.trim().isEmpty() && !deviceTitle.equals(hostIp)) {
            subtitleView.setText(deviceTitle + " · " + endpoint);
        } else {
            subtitleView.setText(endpoint);
        }

        closeButton.setOnClickListener(v -> dismiss());

        // Descriptions from assets/top1000.txt (4th field, split on '|')
        List<String> descriptions = NetUtils.getPortDescriptions(ctx, "top1000.txt", port);
        if (descriptions.isEmpty()) {
            descriptionView.setText(R.string.port_details_description_empty);
            descriptionView.setAlpha(0.65f);
        } else if (descriptions.size() == 1) {
            descriptionView.setText(descriptions.get(0));
            descriptionView.setAlpha(0.92f);
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < descriptions.size(); i++) {
                if (i > 0) sb.append('\n');
                sb.append("• ").append(descriptions.get(i));
            }
            descriptionView.setText(sb.toString());
            descriptionView.setAlpha(0.92f);
        }

        // Direct browser link for web ports
        if (PortProbeRegistry.isWebPort(port, serviceName) && !hostIp.trim().isEmpty()) {
            updateBrowserLink("/");
            browserContainer.setVisibility(View.VISIBLE);
        } else {
            browserContainer.setVisibility(View.GONE);
        }

        View.OnClickListener openBrowserListener = v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            openCurrentUrlInBrowser();
        };
        browserLinkArea.setOnClickListener(openBrowserListener);
        openBrowserButton.setOnClickListener(openBrowserListener);

        copyButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            copyOutputToClipboard();
        });

        retryButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            hideKeyboard();
            runActiveProbe();
        });

        probeGoButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            hideKeyboard();
            runActiveProbe();
        });

        pathInput.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_GO || actionId == EditorInfo.IME_ACTION_DONE) {
                hideKeyboard();
                runActiveProbe();
                return true;
            }
            return false;
        });

        unlockProButton.setOnClickListener(v ->
                startActivity(ProUpgradeActivity.createIntent(requireContext(), ProFeature.LIVE_PORT_PROBES)));

        // Extensible live probe (gated to Pro)
        activeProbe = PortProbeRegistry.findProbe(port, serviceName);
        if (activeProbe != null && !hostIp.trim().isEmpty()) {
            configureProbeSection(activeProbe);
            probeSection.setVisibility(View.VISIBLE);
            probeStartedForPro = false;
            proManager.getIsPro().observe(getViewLifecycleOwner(), isPro ->
                    updateProbeAccessUi(Boolean.TRUE.equals(isPro)));
        } else {
            probeSection.setVisibility(View.GONE);
        }
    }

    private void updateProbeAccessUi(boolean isPro) {
        if (activeProbe == null) return;
        if (isPro) {
            probeLockedContainer.setVisibility(View.GONE);
            pathRow.setVisibility(View.VISIBLE);
            copyButton.setVisibility(View.VISIBLE);
            retryButton.setVisibility(View.VISIBLE);
            if (!probeStartedForPro) {
                probeStartedForPro = true;
                runActiveProbe();
            }
        } else {
            probeStartedForPro = false;
            probeGeneration.incrementAndGet();
            pathRow.setVisibility(View.GONE);
            copyButton.setVisibility(View.GONE);
            retryButton.setVisibility(View.GONE);
            probeBadge.setVisibility(View.GONE);
            loadingRow.setVisibility(View.GONE);
            tlsSummaryContainer.setVisibility(View.GONE);
            terminalContainer.setVisibility(View.GONE);
            errorText.setVisibility(View.GONE);

            int lockedMsgRes = isSshProbe()
                    ? R.string.port_details_probe_locked_ssh
                    : (isTelnetProbe() ? R.string.port_details_probe_locked_telnet : R.string.port_details_probe_locked_http);
            probeLockedText.setText(lockedMsgRes);
            probeLockedContainer.setVisibility(View.VISIBLE);
        }
    }

    private void configureProbeSection(@NonNull PortProbe probe) {
        if (SshAuthMethodsProbe.PROBE_ID.equals(probe.getId())) {
            probeHeader.setText(R.string.port_details_ssh_auth_header);
            pathRow.setVisibility(View.VISIBLE);
            pathLabel.setText(R.string.port_details_ssh_user_label);
            pathInput.setText("");
            pathInput.setHint(R.string.port_details_ssh_user_hint);
            pathInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            tlsSummaryLabel.setText(R.string.port_details_ssh_host_key_label);
        } else if (TelnetProbe.PROBE_ID.equals(probe.getId())) {
            probeHeader.setText(R.string.port_details_telnet_header);
            pathRow.setVisibility(View.VISIBLE);
            pathLabel.setText(R.string.port_details_telnet_cmd_label);
            pathInput.setText("");
            pathInput.setHint(R.string.port_details_telnet_cmd_hint);
            pathInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            tlsSummaryLabel.setText(R.string.port_details_telnet_summary_label);
        } else {
            probeHeader.setText(R.string.port_details_http_headers_header);
            pathRow.setVisibility(View.VISIBLE);
            pathLabel.setText(R.string.port_details_path_label);
            pathInput.setText("/");
            pathInput.setHint("/");
            pathInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            tlsSummaryLabel.setText(R.string.port_details_tls_cert_label);
        }
    }

    private boolean isSshProbe() {
        return activeProbe != null && SshAuthMethodsProbe.PROBE_ID.equals(activeProbe.getId());
    }

    private boolean isTelnetProbe() {
        return activeProbe != null && TelnetProbe.PROBE_ID.equals(activeProbe.getId());
    }

    @Override
    public void onDestroyView() {
        probeGeneration.incrementAndGet();
        if (probeExecutor != null) {
            probeExecutor.shutdownNow();
            probeExecutor = null;
        }
        rootView = null;
        super.onDestroyView();
    }

    private void updateBrowserLink(@Nullable String path) {
        if (hostIp.trim().isEmpty()) {
            return;
        }
        currentBrowserUrl = HttpHeadersProbe.buildBrowserUrl(hostIp, port, serviceName, detectedScheme, path);
        browserUrlText.setText(currentBrowserUrl);
    }

    private void openCurrentUrlInBrowser() {
        if (currentBrowserUrl == null || currentBrowserUrl.isEmpty() || !isAdded()) {
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(currentBrowserUrl));
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            if (rootView != null) {
                SnackbarUtils.showError(rootView, requireContext(), getString(R.string.port_details_no_browser));
            }
        }
    }

    private void copyOutputToClipboard() {
        if (lastFormattedOutput == null || lastFormattedOutput.isEmpty() || !isAdded()) {
            return;
        }
        ClipboardManager clipboard = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            String labelSuffix = isSshProbe() ? "ssh-auth" : (isTelnetProbe() ? "telnet" : "headers");
            ClipData clip = ClipData.newPlainText("port-" + port + "-" + labelSuffix, lastFormattedOutput);
            clipboard.setPrimaryClip(clip);
            if (rootView != null) {
                int msgRes = (isSshProbe() || isTelnetProbe())
                        ? R.string.port_details_copied_generic
                        : R.string.port_details_copied;
                SnackbarUtils.showSuccess(rootView, requireContext(), getString(msgRes));
            }
        }
    }

    private void runActiveProbe() {
        if (activeProbe == null || probeExecutor == null || probeExecutor.isShutdown() || !isAdded()) {
            return;
        }

        final String rawParam = pathInput.getText() != null ? pathInput.getText().toString() : "";
        final boolean sshMode = isSshProbe();
        final boolean telnetMode = isTelnetProbe();
        final String probeParam;
        if (sshMode || telnetMode) {
            String trimmed = rawParam.trim();
            probeParam = trimmed.isEmpty() ? null : trimmed;
        } else {
            String normalizedPath = HttpHeadersProbe.normalizePath(rawParam);
            if (!normalizedPath.equals(rawParam)) {
                pathInput.setText(normalizedPath);
                pathInput.setSelection(normalizedPath.length());
            }
            if (browserContainer.getVisibility() == View.VISIBLE) {
                updateBrowserLink(normalizedPath);
            }
            probeParam = normalizedPath;
        }

        final int generation = probeGeneration.incrementAndGet();
        final PortProbe probe = activeProbe;
        final String targetHost = hostIp;
        final int targetPort = port;
        final String targetService = serviceName;

        // Loading UI state
        lastFormattedOutput = null;
        copyButton.setEnabled(false);
        copyButton.setAlpha(0.4f);
        retryButton.setEnabled(false);
        retryButton.setAlpha(0.4f);
        probeBadge.setVisibility(View.GONE);
        tlsSummaryContainer.setVisibility(View.GONE);
        terminalContainer.setVisibility(View.GONE);
        errorText.setVisibility(View.GONE);
        loadingRow.setVisibility(View.VISIBLE);

        probeExecutor.execute(() -> {
            PortProbeResult result = probe.probe(targetHost, targetPort, targetService, probeParam);
            if (!isAdded()) {
                return;
            }
            View v = getView();
            if (v == null) {
                return;
            }
            v.post(() -> {
                if (!isAdded() || getView() == null || probeGeneration.get() != generation) {
                    return;
                }
                bindProbeResult(result, (sshMode || telnetMode) ? null : probeParam);
            });
        });
    }

    private void bindProbeResult(@NonNull PortProbeResult result, @Nullable String normalizedPath) {
        Context ctx = requireContext();
        loadingRow.setVisibility(View.GONE);
        retryButton.setEnabled(true);
        retryButton.setAlpha(1f);

        if (result.success) {
            if (result.scheme != null && !result.scheme.isEmpty()) {
                detectedScheme = result.scheme;
                updateBrowserLink(normalizedPath);
                browserContainer.setVisibility(View.VISIBLE);
            }

            String formatted = result.formatOutput();
            lastFormattedOutput = formatted;
            outputText.setText(formatted);
            terminalContainer.setVisibility(View.VISIBLE);
            copyButton.setEnabled(!formatted.isEmpty());
            copyButton.setAlpha(formatted.isEmpty() ? 0.4f : 1f);

            if (result.summary != null && !result.summary.isEmpty()) {
                tlsSummaryText.setText(result.summary);
                tlsSummaryContainer.setVisibility(View.VISIBLE);
            } else {
                tlsSummaryContainer.setVisibility(View.GONE);
            }

            String badgeLabel = buildBadgeLabel(result);
            if (badgeLabel != null) {
                probeBadge.setText(badgeLabel);
                styleStatusBadge(ctx, probeBadge, result.statusCode);
                probeBadge.setVisibility(View.VISIBLE);
            } else {
                probeBadge.setVisibility(View.GONE);
            }
            errorText.setVisibility(View.GONE);
        } else {
            lastFormattedOutput = null;
            copyButton.setEnabled(false);
            copyButton.setAlpha(0.4f);
            terminalContainer.setVisibility(View.GONE);
            tlsSummaryContainer.setVisibility(View.GONE);
            probeBadge.setVisibility(View.GONE);
            String err = result.errorMessage != null ? result.errorMessage : "";
            int errRes = isSshProbe()
                    ? R.string.port_details_ssh_probe_failed
                    : (isTelnetProbe() ? R.string.port_details_telnet_probe_failed : R.string.port_details_probe_failed);
            errorText.setText(getString(errRes, err));
            errorText.setVisibility(View.VISIBLE);
        }
    }

    @Nullable
    private static String buildBadgeLabel(@NonNull PortProbeResult result) {
        if (result.methodUsed != null && result.statusCode != null) {
            return result.methodUsed + " · " + result.statusCode;
        }
        if (result.methodUsed != null) {
            return result.methodUsed;
        }
        if (result.statusCode != null) {
            return String.valueOf(result.statusCode);
        }
        return null;
    }

    private void styleStatusBadge(@NonNull Context ctx, @NonNull TextView badge, @Nullable Integer statusCode) {
        float density = ctx.getResources().getDisplayMetrics().density;
        int strokePx = Math.max(1, Math.round(density));
        int fillColor;
        int strokeColor;
        int textColor;

        if (statusCode == null || (statusCode >= 200 && statusCode < 300)) {
            fillColor = isLightTheme ? 0x2000897B : 0x2403DAC5;
            strokeColor = isLightTheme ? 0x8800897B : 0xAA03DAC5;
            textColor = isLightTheme ? 0xFF00695C : 0xFF03DAC5;
        } else if (statusCode >= 300 && statusCode < 400) {
            fillColor = isLightTheme ? 0x1F0097C7 : 0x2600BBFF;
            strokeColor = isLightTheme ? 0x990097C7 : 0xBB00BBFF;
            textColor = isLightTheme ? 0xFF006F96 : 0xFFB8EEFF;
        } else {
            fillColor = isLightTheme ? 0x1FFF8F00 : 0x26FFBB55;
            strokeColor = isLightTheme ? 0x99FF8F00 : 0xAAFFBB55;
            textColor = isLightTheme ? 0xFFE65100 : 0xFFFFD180;
        }

        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(fillColor);
        bg.setStroke(strokePx, strokeColor);
        badge.setBackground(bg);
        badge.setTextColor(textColor);
    }

    private void applyCardBackground(
            @NonNull Context ctx,
            @NonNull View target,
            float radiusDp,
            int fillColor,
            int strokeColor
    ) {
        float density = ctx.getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(radiusDp * density);
        bg.setColor(fillColor);
        bg.setStroke(Math.max(1, Math.round(density)), strokeColor);
        target.setBackground(bg);
    }

    private void hideKeyboard() {
        if (!isAdded() || pathInput == null) return;
        InputMethodManager imm = (InputMethodManager) requireContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(pathInput.getWindowToken(), 0);
        }
    }

    private static String formatEndpoint(String ip, int port) {
        if (ip == null || ip.trim().isEmpty()) {
            return ":" + port;
        }
        String trimmed = ip.trim();
        if (trimmed.contains(":") && !trimmed.startsWith("[")) {
            return "[" + trimmed + "]:" + port;
        }
        return trimmed + ":" + port;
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
        return Color.BLACK;
    }
}
