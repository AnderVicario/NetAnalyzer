package com.av19.netanalyzer.ui.settings;

import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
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
import androidx.core.content.ContextCompat;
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
    private LinearLayout heroCard;
    private ImageView ivHeroIcon;
    private TextView tvHeroBadge;
    private TextView tvHeroTitle;
    private TextView tvHeroPrice;
    private TextView tvHeroSubtitle;
    private LinearLayout featuresContainer;
    private MaterialButton btnBuy;
    private MaterialButton btnRestore;
    private boolean isLightTheme;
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
        isLightTheme = detectLightTheme(this);

        String highlightName = getIntent().getStringExtra(EXTRA_HIGHLIGHT_FEATURE);
        if (highlightName != null) {
            try {
                highlightFeature = ProFeature.valueOf(highlightName);
            } catch (IllegalArgumentException ignored) {
                highlightFeature = null;
            }
        }

        heroCard = findViewById(R.id.proHeroCard);
        ivHeroIcon = findViewById(R.id.ivProHeroIcon);
        tvHeroBadge = findViewById(R.id.tvProHeroBadge);
        tvHeroTitle = findViewById(R.id.tvProHeroTitle);
        tvHeroPrice = findViewById(R.id.tvProHeroPrice);
        tvHeroSubtitle = findViewById(R.id.tvProHeroSubtitle);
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
            int accentColor = isLightTheme ? 0xFF00796B : 0xFF03DAC5;
            applyRoundedBackground(heroCard, 18f,
                    isLightTheme ? 0x1600897B : 0x1F03DAC5,
                    isLightTheme ? 0x6600897B : 0x7703DAC5);
            ivHeroIcon.setColorFilter(accentColor);
            applyBadgeBackground(tvHeroBadge,
                    isLightTheme ? 0x2400897B : 0x2903DAC5,
                    isLightTheme ? 0x8800897B : 0x9903DAC5,
                    accentColor);
            tvHeroTitle.setText(R.string.pro_hero_title_active);
            tvHeroPrice.setVisibility(View.GONE);
            tvHeroSubtitle.setText(R.string.pro_hero_subtitle_active);
            btnBuy.setVisibility(View.GONE);
            btnRestore.setVisibility(View.GONE);
        } else {
            int primaryColor = resolveThemeColor(androidx.appcompat.R.attr.colorPrimary);
            applyRoundedBackground(heroCard, 18f,
                    isLightTheme ? 0x106200EE : 0x1A8E2DE2,
                    isLightTheme ? 0x446200EE : 0x55BB86FC);
            ivHeroIcon.setColorFilter(primaryColor);
            applyBadgeBackground(tvHeroBadge,
                    isLightTheme ? 0x1F6200EE : 0x29BB86FC,
                    isLightTheme ? 0x776200EE : 0x88BB86FC,
                    primaryColor);
            tvHeroTitle.setText(R.string.pro_hero_title_free);
            tvHeroPrice.setText(currentPrice);
            tvHeroPrice.setVisibility(View.VISIBLE);
            tvHeroSubtitle.setText(R.string.pro_hero_subtitle_free);

            btnBuy.setVisibility(View.VISIBLE);
            btnRestore.setVisibility(View.VISIBLE);
            btnBuy.setEnabled(!currentProcessing);
            btnRestore.setEnabled(!currentProcessing);
            btnBuy.setText(currentProcessing
                    ? getString(R.string.pro_cta_processing)
                    : getString(R.string.pro_cta_buy));
        }
    }

    private void buildFeatureRows() {
        featuresContainer.removeAllViews();
        addFeatureRow(ProFeature.DEEP_PORT_SCAN, R.drawable.ic_scan,
                R.string.pro_feature_deep_ports_title, R.string.pro_feature_deep_ports_desc);
        addFeatureRow(ProFeature.LIVE_PORT_PROBES, R.drawable.ic_probe,
                R.string.pro_feature_probes_title, R.string.pro_feature_probes_desc);
        addFeatureRow(ProFeature.MANUAL_METHOD_TUNING, R.drawable.ic_advanced,
                R.string.pro_feature_methods_title, R.string.pro_feature_methods_desc);
        addFeatureRow(ProFeature.EXPORT_IMPORT, R.drawable.ic_export,
                R.string.pro_feature_export_title, R.string.pro_feature_export_desc);
        addFeatureRow(ProFeature.FULL_HISTORY, R.drawable.ic_document,
                R.string.pro_feature_history_title, R.string.pro_feature_history_desc);
        addFeatureRow(ProFeature.AMOLED_THEME, R.drawable.ic_theme,
                R.string.pro_feature_amoled_title, R.string.pro_feature_amoled_desc);
    }

    private void addFeatureRow(
            @NonNull ProFeature feature,
            @DrawableRes int iconRes,
            @StringRes int titleRes,
            @StringRes int descRes
    ) {
        float density = getResources().getDisplayMetrics().density;
        boolean highlighted = feature == highlightFeature;

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        int pad = Math.round(14 * density);
        card.setPadding(pad, pad, pad, pad);

        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
        );
        cardLp.bottomMargin = Math.round(10 * density);
        card.setLayoutParams(cardLp);

        if (highlighted) {
            applyRoundedBackground(card, 14f,
                    isLightTheme ? 0x166200EE : 0x24BB86FC,
                    isLightTheme ? 0x996200EE : 0xBB03DAC5);
        } else {
            applyRoundedBackground(card, 14f,
                    resolveThemeColor(com.google.android.material.R.attr.colorSurface),
                    resolveThemeColor(R.attr.colorBackground10));
        }

        ImageView icon = new ImageView(this);
        int iconSize = Math.round(24 * density);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(iconSize, iconSize);
        iconLp.setMarginEnd(Math.round(14 * density));
        icon.setLayoutParams(iconLp);
        icon.setImageDrawable(ContextCompat.getDrawable(this, iconRes));
        icon.setColorFilter(highlighted
                ? resolveThemeColor(androidx.appcompat.R.attr.colorPrimary)
                : resolveThemeColor(com.google.android.material.R.attr.colorOnSurface));
        card.addView(icon);

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);
        textCol.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView title = new TextView(this);
        title.setText(titleRes);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnBackground));
        textCol.addView(title);

        TextView desc = new TextView(this);
        desc.setText(descRes);
        desc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        desc.setAlpha(0.75f);
        desc.setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurface));
        LinearLayout.LayoutParams descLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
        );
        descLp.topMargin = Math.round(2 * density);
        desc.setLayoutParams(descLp);
        textCol.addView(desc);

        card.addView(textCol);
        featuresContainer.addView(card);
    }

    private void setupDebugCardIfNeeded() {
        LinearLayout debugCard = findViewById(R.id.proDebugCard);
        if (!BuildConfig.DEBUG) {
            debugCard.setVisibility(View.GONE);
            return;
        }
        debugCard.setVisibility(View.VISIBLE);
        applyRoundedBackground(debugCard, 14f,
                isLightTheme ? 0x18FFC107 : 0x1AFFBB55,
                isLightTheme ? 0x66FFC107 : 0x66FFBB55);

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

    private void applyRoundedBackground(@NonNull View target, float radiusDp, int fillColor, int strokeColor) {
        float density = getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(radiusDp * density);
        bg.setColor(fillColor);
        bg.setStroke(Math.max(1, Math.round(density)), strokeColor);
        target.setBackground(bg);
    }

    private void applyBadgeBackground(@NonNull TextView badge, int fillColor, int strokeColor, int textColor) {
        float density = getResources().getDisplayMetrics().density;
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(999f * density);
        bg.setColor(fillColor);
        bg.setStroke(Math.max(1, Math.round(density)), strokeColor);
        badge.setBackground(bg);
        badge.setTextColor(textColor);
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

    private int resolveThemeColor(int attr) {
        TypedValue tv = new TypedValue();
        if (getTheme().resolveAttribute(attr, tv, true)) {
            return tv.data;
        }
        return Color.WHITE;
    }
}
