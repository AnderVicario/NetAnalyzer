package com.av19.netanalyzer.ui.settings;

import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.appcompat.widget.SwitchCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.av19.netanalyzer.BuildConfig;
import com.av19.netanalyzer.R;
import com.av19.netanalyzer.billing.BillingManager;
import com.av19.netanalyzer.billing.ProFeature;
import com.av19.netanalyzer.billing.ProManager;
import com.av19.netanalyzer.ui.base.BaseActivity;
import com.av19.netanalyzer.utils.SnackbarUtils;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;

public class ProUpgradeActivity extends BaseActivity implements BillingManager.PurchaseEventListener {

    private static final String EXTRA_HIGHLIGHT_FEATURE = "extra_highlight_feature";

    private ProManager proManager;
    private BillingManager billingManager;
    @Nullable
    private ProFeature highlightFeature;

    private View rootView;
    private TextView tvHeroTitle;
    private TextView tvHeroPrice;
    private TextView tvHeroSubtitle;
    private ImageView ivActiveCheck;
    private LinearLayout actionsContainer;
    private LinearLayout featuresContainer;
    private MaterialButton btnBuy;
    private MaterialButton btnRestore;
    private String currentPrice = ProManager.FALLBACK_PRICE;
    private boolean currentProcessing = false;
    private boolean currentIsPro = false;

    @NonNull
    public static Intent createIntent(@NonNull Context context, @Nullable ProFeature highlightFeature) {
        Intent intent = new Intent(context, ProUpgradeActivity.class);
        if (highlightFeature != null) {
            intent.putExtra(EXTRA_HIGHLIGHT_FEATURE, highlightFeature.name());
        }
        return intent;
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_pro_upgrade);

        rootView = findViewById(R.id.proUpgradeRoot);
        EdgeToEdge.enable(this);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        toolbar.setNavigationOnClickListener(v -> finish());

        proManager = ProManager.getInstance(this);
        billingManager = BillingManager.getInstance(this);

        String highlightName = getIntent().getStringExtra(EXTRA_HIGHLIGHT_FEATURE);
        if (highlightName != null) {
            try {
                highlightFeature = ProFeature.valueOf(highlightName);
            } catch (IllegalArgumentException ignored) {
                highlightFeature = null;
            }
        }

        tvHeroTitle = findViewById(R.id.tvProHeroTitle);
        tvHeroPrice = findViewById(R.id.tvProHeroPrice);
        tvHeroSubtitle = findViewById(R.id.tvProHeroSubtitle);
        ivActiveCheck = findViewById(R.id.ivProActiveCheck);
        actionsContainer = findViewById(R.id.proActionsContainer);
        featuresContainer = findViewById(R.id.proFeaturesContainer);
        btnBuy = findViewById(R.id.btnProBuy);
        btnRestore = findViewById(R.id.btnProRestore);

        buildFeatureRows();
        setupDebugCardIfNeeded();

        btnBuy.setOnClickListener(v -> billingManager.launchPurchaseFlow(this));
        btnRestore.setOnClickListener(v -> billingManager.restorePurchases());

        billingManager.startConnection();

        proManager.getIsPro().observe(this, isPro -> {
            currentIsPro = Boolean.TRUE.equals(isPro);
            renderState();
        });
        billingManager.getFormattedPrice().observe(this, price -> {
            if (price != null && !price.trim().isEmpty()) {
                currentPrice = price;
                renderState();
            }
        });
        billingManager.getIsProcessing().observe(this, processing -> {
            currentProcessing = Boolean.TRUE.equals(processing);
            renderState();
        });
    }

    @Override
    protected void onStart() {
        super.onStart();
        billingManager.setPurchaseEventListener(this);
    }

    @Override
    protected void onStop() {
        billingManager.setPurchaseEventListener(null);
        super.onStop();
    }

    private void renderState() {
        if (currentIsPro) {
            tvHeroTitle.setText(R.string.pro_hero_title_active);
            tvHeroSubtitle.setText(R.string.pro_hero_subtitle_active);
            tvHeroPrice.setVisibility(View.GONE);
            ivActiveCheck.setVisibility(View.VISIBLE);
            actionsContainer.setVisibility(View.GONE);
        } else {
            tvHeroTitle.setText(R.string.pro_hero_title_free);
            tvHeroPrice.setText(currentPrice);
            tvHeroPrice.setVisibility(View.VISIBLE);
            tvHeroSubtitle.setText(R.string.pro_hero_subtitle_free);
            ivActiveCheck.setVisibility(View.GONE);
            actionsContainer.setVisibility(View.VISIBLE);

            btnBuy.setEnabled(!currentProcessing);
            btnRestore.setEnabled(!currentProcessing);
            btnBuy.setText(currentProcessing
                    ? getString(R.string.pro_cta_processing)
                    : getString(R.string.pro_cta_buy));
        }
    }

    private void buildFeatureRows() {
        featuresContainer.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(this);
        addFeatureRow(inflater, ProFeature.DEEP_PORT_SCAN, R.drawable.ic_scan,
                R.string.pro_feature_deep_ports_title, R.string.pro_feature_deep_ports_desc);
        addFeatureRow(inflater, ProFeature.LIVE_PORT_PROBES, R.drawable.ic_probe,
                R.string.pro_feature_probes_title, R.string.pro_feature_probes_desc);
        addFeatureRow(inflater, ProFeature.MANUAL_METHOD_TUNING, R.drawable.ic_advanced,
                R.string.pro_feature_methods_title, R.string.pro_feature_methods_desc);
        addFeatureRow(inflater, ProFeature.EXPORT_IMPORT, R.drawable.ic_export,
                R.string.pro_feature_export_title, R.string.pro_feature_export_desc);
        addFeatureRow(inflater, ProFeature.FULL_HISTORY, R.drawable.ic_document,
                R.string.pro_feature_history_title, R.string.pro_feature_history_desc);
        addFeatureRow(inflater, ProFeature.AMOLED_THEME, R.drawable.ic_theme,
                R.string.pro_feature_amoled_title, R.string.pro_feature_amoled_desc);
    }

    private void addFeatureRow(
            @NonNull LayoutInflater inflater,
            @NonNull ProFeature feature,
            @DrawableRes int iconRes,
            @StringRes int titleRes,
            @StringRes int descRes
    ) {
        if (featuresContainer.getChildCount() > 0) {
            featuresContainer.addView(createDivider());
        }

        View row = inflater.inflate(R.layout.item_pro_feature, featuresContainer, false);
        View highlightBar = row.findViewById(R.id.viewFeatureHighlightBar);
        ImageView icon = row.findViewById(R.id.ivFeatureIcon);
        TextView title = row.findViewById(R.id.tvFeatureTitle);
        TextView desc = row.findViewById(R.id.tvFeatureDesc);

        icon.setImageResource(iconRes);
        title.setText(titleRes);
        desc.setText(descRes);

        if (feature == highlightFeature) {
            int primaryColor = resolveThemeColor(androidx.appcompat.R.attr.colorPrimary);
            highlightBar.setVisibility(View.VISIBLE);
            icon.setColorFilter(primaryColor);
            icon.setAlpha(1.0f);
            title.setTypeface(null, Typeface.BOLD);
            title.setTextColor(primaryColor);
        }

        featuresContainer.addView(row);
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

    private void setupDebugCardIfNeeded() {
        View debugSection = findViewById(R.id.proDebugSection);
        if (!BuildConfig.DEBUG) {
            debugSection.setVisibility(View.GONE);
            return;
        }
        debugSection.setVisibility(View.VISIBLE);

        SwitchCompat switchDebug = findViewById(R.id.switchDebugPro);
        switchDebug.setChecked(proManager.isPro());
        switchDebug.setOnCheckedChangeListener((buttonView, isChecked) ->
                proManager.setDebugProOverride(isChecked));
    }

    @Override
    public void onPurchaseEvent(@NonNull BillingManager.EventType eventType, @Nullable String debugMessage) {
        switch (eventType) {
            case PURCHASE_SUCCESS:
                SnackbarUtils.showSuccess(rootView, this, getString(R.string.pro_event_purchase_success));
                break;
            case PURCHASE_PENDING:
                SnackbarUtils.showWarning(rootView, this, getString(R.string.pro_event_purchase_pending));
                break;
            case RESTORE_SUCCESS:
                SnackbarUtils.showSuccess(rootView, this, getString(R.string.pro_event_restore_success));
                break;
            case RESTORE_EMPTY:
                SnackbarUtils.showWarning(rootView, this, getString(R.string.pro_event_restore_empty));
                break;
            case ALREADY_OWNED:
                SnackbarUtils.showSuccess(rootView, this, getString(R.string.pro_event_already_owned));
                break;
            case BILLING_UNAVAILABLE:
                SnackbarUtils.showWarning(rootView, this, getString(R.string.pro_event_unavailable));
                break;
            case ERROR:
                SnackbarUtils.showError(rootView, this, getString(R.string.pro_event_error));
                break;
            case USER_CANCELED:
            default:
                break;
        }
    }

    private int resolveThemeColor(int attr) {
        TypedValue tv = new TypedValue();
        if (getTheme().resolveAttribute(attr, tv, true)) {
            return tv.data;
        }
        return Color.WHITE;
    }
}
