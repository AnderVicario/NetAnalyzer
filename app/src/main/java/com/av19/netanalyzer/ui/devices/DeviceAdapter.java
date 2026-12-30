package com.av19.netanalyzer.ui.devices;

import static com.av19.netanalyzer.utils.NetUtils.compareIps;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.text.TextPaint;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.animation.DecelerateInterpolator;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.graphics.ColorUtils;
import androidx.recyclerview.widget.RecyclerView;

import com.av19.netanalyzer.R;
import com.av19.netanalyzer.data.DeviceInfo;
import com.google.android.material.chip.ChipGroup;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class DeviceAdapter extends RecyclerView.Adapter<DeviceAdapter.DeviceViewHolder> {

    public interface OnDeviceExpandListener {
        void onDeviceExpanded(int position);
    }

    public interface OnPortClickListener {
        void onPortClicked(@NonNull DeviceUiModel device, @NonNull DeviceUiModel.PortChip portChip);
    }

    private static final String PAYLOAD_COLLAPSE = "collapse";

    private List<DeviceInfo> devices;
    private Map<DeviceInfo, Set<Integer>> matchedPortsByDevice = Collections.emptyMap();
    private boolean[] expandedStates;
    private boolean[] technicalExpandedStates;
    private int expandedPosition = -1;
    private int lastExpandedExpectedHeight = 0;
    private OnDeviceExpandListener expandListener;
    private OnPortClickListener portClickListener;

    public DeviceAdapter(List<DeviceInfo> devices) {
        this.devices = devices != null ? new ArrayList<>(devices) : new ArrayList<>();
        this.expandedStates = new boolean[this.devices.size()];
        this.technicalExpandedStates = new boolean[this.devices.size()];
    }

    public void setOnDeviceExpandListener(@Nullable OnDeviceExpandListener listener) {
        this.expandListener = listener;
    }

    public void setOnPortClickListener(@Nullable OnPortClickListener listener) {
        this.portClickListener = listener;
    }

    public int getExpandedPosition() {
        return expandedPosition;
    }

    public int getLastExpandedExpectedHeight() {
        return lastExpandedExpectedHeight;
    }

    public void updateDevices(List<DeviceInfo> newDevices) {
        List<DeviceInfo> sorted = newDevices != null ? new ArrayList<>(newDevices) : new ArrayList<>();
        sorted.sort((d1, d2) -> compareIps(d1.getIp(), d2.getIp()));
        applyUpdatedList(sorted, Collections.emptyMap());
    }

    public void updateFilteredDevices(@NonNull DeviceFilter.FilterResult result) {
        applyUpdatedList(new ArrayList<>(result.devices), result.matchedPortsByDevice);
    }

    private void applyUpdatedList(
            @NonNull List<DeviceInfo> orderedDevices,
            @NonNull Map<DeviceInfo, Set<Integer>> matchedPorts
    ) {
        this.devices = orderedDevices;
        this.matchedPortsByDevice = matchedPorts != null ? new HashMap<>(matchedPorts) : Collections.emptyMap();
        this.expandedStates = new boolean[orderedDevices.size()];
        this.technicalExpandedStates = new boolean[orderedDevices.size()];
        expandedPosition = -1;
        lastExpandedExpectedHeight = 0;
        notifyDataSetChanged();
    }

    @Nullable
    public DeviceUiModel getUiModelForPosition(@NonNull Context ctx, int position) {
        if (devices == null || position < 0 || position >= devices.size()) {
            return null;
        }
        return DeviceUiMapper.map(ctx, devices.get(position));
    }

    @NonNull
    @Override
    public DeviceViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.devices_item, parent, false);
        return new DeviceViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull DeviceViewHolder holder, int position, @NonNull List<Object> payloads) {
        if (payloads.contains(PAYLOAD_COLLAPSE)
                && position >= 0 && position < expandedStates.length
                && !expandedStates[position]) {
            holder.collapse();
            return;
        }
        super.onBindViewHolder(holder, position, payloads);
    }

    @Override
    public void onViewRecycled(@NonNull DeviceViewHolder holder) {
        super.onViewRecycled(holder);
        holder.cancelCurrentAnimator();
    }

    @Override
    public void onBindViewHolder(@NonNull DeviceViewHolder holder, int position) {
        DeviceInfo device = devices.get(position);
        boolean expanded = expandedStates[position];
        boolean technicalExpanded = technicalExpandedStates[position];
        Set<Integer> matchedPorts = matchedPortsByDevice.getOrDefault(device, Collections.emptySet());
        DeviceUiModel model = DeviceUiMapper.map(holder.itemView.getContext(), device);
        holder.bind(model, matchedPorts, expanded, technicalExpanded, isNowOpen -> {
            int pos = holder.getAdapterPosition();
            if (pos != RecyclerView.NO_POSITION && pos < technicalExpandedStates.length) {
                technicalExpandedStates[pos] = isNowOpen;
            }
        }, portClickListener);

        holder.buttonPanel.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            int currentPosition = holder.getAdapterPosition();
            if (currentPosition == RecyclerView.NO_POSITION) return;

            if (expandedPosition != -1 && expandedPosition != currentPosition) {
                expandedStates[expandedPosition] = false;
                notifyItemChanged(expandedPosition, PAYLOAD_COLLAPSE);
            }

            if (expandedStates[currentPosition]) {
                expandedStates[currentPosition] = false;
                expandedPosition = -1;
                lastExpandedExpectedHeight = 0;
                holder.collapse();
            } else {
                expandedStates[currentPosition] = true;
                expandedPosition = currentPosition;
                lastExpandedExpectedHeight = holder.expand();
                if (expandListener != null) {
                    expandListener.onDeviceExpanded(currentPosition);
                }
            }
        });
    }

    @Override
    public int getItemCount() {
        return devices != null ? devices.size() : 0;
    }

    public static class DeviceViewHolder extends RecyclerView.ViewHolder {

        interface TechnicalToggleCallback {
            void onToggle(boolean expanded);
        }

        private final LinearLayout deviceCardRoot;
        private final LinearLayout buttonPanel;
        private final TextView titleTextView;
        private final TextView tagTextView;
        private final TextView subtitleTextView;
        private final ImageView iconImageView;
        private final ImageView accessoryImageView;
        private final LinearLayout detailsPanel;
        private final ChipGroup matchedPortsContainer;
        private final ChipGroup expandedBadgesContainer;
        private final LinearLayout detailsSectionsContainer;
        private final LinearLayout servicesSection;
        private final ChipGroup servicesChipGroup;
        private final TextView portsHeader;
        private final ChipGroup portsChipGroup;
        private final TextView portsNoneText;
        private final LinearLayout technicalSection;
        private final LinearLayout technicalToggleRow;
        private final TextView technicalToggleLabel;
        private final ImageView technicalChevron;
        private final LinearLayout technicalDetailsContainer;

        private final boolean isLightTheme;
        private final int pillStrokePx;
        private final float pillCornerRadiusPx;
        private final int pillPadHPx;
        private final int pillPadVPx;
        private final int pillMinHeightPx;
        private ValueAnimator currentAnimator;
        private ViewTreeObserver.OnPreDrawListener pendingPreDrawListener;
        private boolean hasMatchedPorts = false;

        public DeviceViewHolder(@NonNull View itemView) {
            super(itemView);
            deviceCardRoot = itemView.findViewById(R.id.deviceCardRoot);
            buttonPanel = itemView.findViewById(R.id.buttonPanel);
            titleTextView = itemView.findViewById(R.id.titleTextView);
            tagTextView = itemView.findViewById(R.id.device_tag);
            subtitleTextView = itemView.findViewById(R.id.subtitleTextView);
            iconImageView = itemView.findViewById(R.id.iconImageView);
            accessoryImageView = itemView.findViewById(R.id.accessoryImageView);
            detailsPanel = itemView.findViewById(R.id.details_panel);
            matchedPortsContainer = itemView.findViewById(R.id.matched_ports_container);
            expandedBadgesContainer = itemView.findViewById(R.id.expanded_badges_container);
            detailsSectionsContainer = itemView.findViewById(R.id.details_sections_container);
            servicesSection = itemView.findViewById(R.id.services_section);
            servicesChipGroup = itemView.findViewById(R.id.services_chip_group);
            portsHeader = itemView.findViewById(R.id.ports_header);
            portsChipGroup = itemView.findViewById(R.id.ports_chip_group);
            portsNoneText = itemView.findViewById(R.id.ports_none_text);
            technicalSection = itemView.findViewById(R.id.technical_section);
            technicalToggleRow = itemView.findViewById(R.id.technical_toggle_row);
            technicalToggleLabel = itemView.findViewById(R.id.technical_toggle_label);
            technicalChevron = itemView.findViewById(R.id.technical_chevron);
            technicalDetailsContainer = itemView.findViewById(R.id.technical_details_container);
            Context ctx = itemView.getContext();
            float density = ctx.getResources().getDisplayMetrics().density;
            isLightTheme = detectLightTheme(ctx);
            pillStrokePx = Math.max(1, Math.round(density));
            pillCornerRadiusPx = 999f * density;
            pillPadHPx = Math.round(9 * density);
            pillPadVPx = Math.round(4 * density);
            pillMinHeightPx = computeUnifiedPillHeightPx(ctx, pillPadVPx);
        }

        private void bind(
                DeviceUiModel model,
                @NonNull Set<Integer> matchedPorts,
                boolean expanded,
                boolean technicalExpanded,
                TechnicalToggleCallback technicalToggleCallback,
                @Nullable OnPortClickListener portClickListener
        ) {
            cancelCurrentAnimator();
            Context ctx = itemView.getContext();

            titleTextView.setText(model.title);
            subtitleTextView.setText(model.subtitle);
            iconImageView.setImageResource(iconResFor(model.icon));

            // Pill translúcida minimalista solo para roles especiales
            applyHeaderBadge(ctx, model.headerBadge);

            // Matched port pills shown on collapsed card when a port filter is active
            matchedPortsContainer.removeAllViews();
            hasMatchedPorts = false;
            if (!matchedPorts.isEmpty()) {
                for (DeviceUiModel.PortChip chip : model.ports) {
                    if (matchedPorts.contains(chip.port)) {
                        TextView pill = createPortPill(ctx, chip.formatDisplay());
                        pill.setOnClickListener(v -> {
                            v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                            if (portClickListener != null) {
                                portClickListener.onPortClicked(model, chip);
                            }
                        });
                        matchedPortsContainer.addView(pill);
                        hasMatchedPorts = true;
                    }
                }
            }
            matchedPortsContainer.setVisibility((hasMatchedPorts && !expanded) ? View.VISIBLE : View.GONE);

            // Chips dentro de la tarjeta expandida (todos los roles + device_type)
            expandedBadgesContainer.removeAllViews();
            boolean hasExpandedChips = false;
            for (DeviceUiModel.RoleType role : model.expandedRoles) {
                expandedBadgesContainer.addView(createRolePill(ctx, role));
                hasExpandedChips = true;
            }
            if (model.deviceTypeChip != null && !model.deviceTypeChip.isEmpty()) {
                expandedBadgesContainer.addView(createNeutralPill(ctx, model.deviceTypeChip, false));
                hasExpandedChips = true;
            }
            expandedBadgesContainer.setVisibility(hasExpandedChips ? View.VISIBLE : View.GONE);

            // Secciones clave-valor limpias
            detailsSectionsContainer.removeAllViews();
            for (DeviceUiModel.DetailSection section : model.sections) {
                detailsSectionsContainer.addView(createSectionView(ctx, section, false));
            }

            // Servicios (mDNS + SSDP)
            servicesChipGroup.removeAllViews();
            if (!model.services.isEmpty()) {
                for (String service : model.services) {
                    servicesChipGroup.addView(createNeutralPill(ctx, service, false));
                }
                servicesSection.setVisibility(View.VISIBLE);
            } else {
                servicesSection.setVisibility(View.GONE);
            }

            // Puertos abiertos (pills teal/cian clicables)
            portsChipGroup.removeAllViews();
            if (!model.ports.isEmpty()) {
                portsHeader.setText(ctx.getString(R.string.section_ports_clean) + " (" + model.ports.size() + ")");
                for (DeviceUiModel.PortChip chip : model.ports) {
                    TextView pill = createPortPill(ctx, chip.formatDisplay());
                    pill.setOnClickListener(v -> {
                        v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                        if (portClickListener != null) {
                            portClickListener.onPortClicked(model, chip);
                        }
                    });
                    portsChipGroup.addView(pill);
                }
                portsChipGroup.setVisibility(View.VISIBLE);
                portsNoneText.setVisibility(View.GONE);
            } else {
                portsHeader.setText(ctx.getString(R.string.section_ports_clean));
                portsChipGroup.setVisibility(View.GONE);
                portsNoneText.setVisibility(View.VISIBLE);
            }

            // Sub-desplegable "Detalles técnicos" (colapsado por defecto)
            technicalDetailsContainer.removeAllViews();
            if (!model.technicalRows.isEmpty()) {
                technicalToggleLabel.setText(ctx.getString(R.string.section_technical_details, model.technicalRows.size()));
                for (DeviceUiModel.DetailRow row : model.technicalRows) {
                    technicalDetailsContainer.addView(createDetailRowView(ctx, row, true));
                }
                technicalDetailsContainer.setVisibility(technicalExpanded ? View.VISIBLE : View.GONE);
                technicalChevron.setRotation(technicalExpanded ? 90f : 0f);
                technicalSection.setVisibility(View.VISIBLE);

                technicalToggleRow.setOnClickListener(v -> {
                    v.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                    boolean nextExpanded = technicalDetailsContainer.getVisibility() != View.VISIBLE;
                    technicalDetailsContainer.setVisibility(nextExpanded ? View.VISIBLE : View.GONE);
                    technicalChevron.animate().rotation(nextExpanded ? 90f : 0f).setDuration(180L).start();
                    if (technicalToggleCallback != null) {
                        technicalToggleCallback.onToggle(nextExpanded);
                    }
                    // Asegurar altura WRAP_CONTENT cuando cambia el contenido anidado
                    ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
                    lp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
                    detailsPanel.setLayoutParams(lp);
                });
            } else {
                technicalSection.setVisibility(View.GONE);
                technicalDetailsContainer.setVisibility(View.GONE);
                technicalToggleRow.setOnClickListener(null);
            }

            // Estado inicial del panel y borde de tarjeta
            applyCardBackground(ctx, expanded);
            accessoryImageView.setRotation(expanded ? 90f : 0f);
            detailsPanel.setVisibility(expanded ? View.VISIBLE : View.GONE);
            detailsPanel.setAlpha(expanded ? 1f : 0f);
            ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
            lp.height = expanded ? ViewGroup.LayoutParams.WRAP_CONTENT : 0;
            detailsPanel.setLayoutParams(lp);
        }

        private void applyHeaderBadge(Context ctx, DeviceUiModel.HeaderBadge badge) {
            if (badge == DeviceUiModel.HeaderBadge.NONE) {
                tagTextView.setVisibility(View.GONE);
                tagTextView.setText("");
                return;
            }
            DeviceUiModel.RoleType role;
            if (badge == DeviceUiModel.HeaderBadge.CURRENT) {
                role = DeviceUiModel.RoleType.CURRENT;
            } else if (badge == DeviceUiModel.HeaderBadge.GATEWAY) {
                role = DeviceUiModel.RoleType.GATEWAY;
            } else {
                role = DeviceUiModel.RoleType.DNS;
            }
            styleRolePill(ctx, tagTextView, role);
            tagTextView.setVisibility(View.VISIBLE);
        }

        private TextView createRolePill(Context ctx, DeviceUiModel.RoleType role) {
            TextView pill = new TextView(ctx);
            styleRolePill(ctx, pill, role);
            return pill;
        }

        private void styleRolePill(Context ctx, TextView view, DeviceUiModel.RoleType role) {
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(pillCornerRadiusPx);

            int fillColor;
            int strokeColor;
            int textColor;
            String label;

            if (role == DeviceUiModel.RoleType.CURRENT) {
                label = ctx.getString(R.string.role_badge_current);
                int secondary = isLightTheme
                        ? 0xFF00796B
                        : resolveThemeColor(ctx, com.google.android.material.R.attr.colorSecondary);
                fillColor = ColorUtils.setAlphaComponent(secondary, 28);
                strokeColor = ColorUtils.setAlphaComponent(secondary, 110);
                textColor = secondary;
            } else if (role == DeviceUiModel.RoleType.GATEWAY) {
                label = ctx.getString(R.string.role_badge_gateway);
                int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
                fillColor = ColorUtils.setAlphaComponent(primary, 30);
                strokeColor = ColorUtils.setAlphaComponent(primary, 120);
                textColor = primary;
            } else {
                label = ctx.getString(R.string.role_badge_dns);
                fillColor = resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface);
                strokeColor = resolveThemeColor(ctx, R.attr.colorBackground10);
                textColor = resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface);
            }

            bg.setColor(fillColor);
            bg.setStroke(pillStrokePx, strokeColor);
            view.setBackground(bg);
            view.setText(label);
            view.setTextColor(textColor);
            view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f);
            view.setTypeface(null, Typeface.BOLD);
            view.setLetterSpacing(0.06f);
            applyUniformPillMetrics(view);
        }

        private TextView createPortPill(Context ctx, String text) {
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(pillCornerRadiusPx);
            bg.setColor(isLightTheme ? 0x1400897B : 0x1C03DAC5);
            bg.setStroke(pillStrokePx, isLightTheme ? 0x5500897B : 0x5503DAC5);

            GradientDrawable mask = new GradientDrawable();
            mask.setCornerRadius(pillCornerRadiusPx);
            mask.setColor(Color.WHITE);

            int rippleColor = isLightTheme ? 0x2600897B : 0x3303DAC5;
            RippleDrawable ripple = new RippleDrawable(ColorStateList.valueOf(rippleColor), bg, mask);

            TextView pill = new TextView(ctx);
            pill.setText(text);
            pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            pill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            pill.setTextColor(isLightTheme ? 0xFF00695C : 0xFFB8FFF6);
            pill.setBackground(ripple);
            pill.setClickable(true);
            pill.setFocusable(true);
            applyUniformPillMetrics(pill);
            return pill;
        }

        private TextView createNeutralPill(Context ctx, String text, boolean monospace) {
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(pillCornerRadiusPx);
            bg.setColor(isLightTheme ? 0x10000000 : 0x18FFFFFF);
            bg.setStroke(pillStrokePx, isLightTheme ? 0x26000000 : 0x2EFFFFFF);

            TextView pill = new TextView(ctx);
            pill.setText(text);
            pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            pill.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            if (monospace) {
                pill.setTypeface(Typeface.MONOSPACE);
            }
            pill.setBackground(bg);
            applyUniformPillMetrics(pill);
            return pill;
        }

        private void applyUniformPillMetrics(TextView view) {
            view.setGravity(Gravity.CENTER);
            view.setIncludeFontPadding(false);
            view.setPadding(pillPadHPx, pillPadVPx, pillPadHPx, pillPadVPx);
            view.setMinHeight(pillMinHeightPx);
            view.setMinimumHeight(pillMinHeightPx);
        }

        private static int computeUnifiedPillHeightPx(Context ctx, int padVPx) {
            DisplayMetrics dm = ctx.getResources().getDisplayMetrics();
            int baselinePx = Math.round(24 * dm.density);
            int roleLinePx = measureSingleLineHeightPx(dm, 10f, Typeface.DEFAULT_BOLD);
            int neutralLinePx = measureSingleLineHeightPx(dm, 11f, Typeface.DEFAULT);
            int portLinePx = measureSingleLineHeightPx(dm, 11f, Typeface.create(Typeface.MONOSPACE, Typeface.BOLD));
            int maxLineHeightPx = Math.max(roleLinePx, Math.max(neutralLinePx, portLinePx));
            return Math.max(baselinePx, maxLineHeightPx + (padVPx * 2));
        }

        private static int measureSingleLineHeightPx(DisplayMetrics dm, float sizeSp, Typeface typeface) {
            TextPaint paint = new TextPaint();
            paint.setTextSize(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, sizeSp, dm));
            paint.setTypeface(typeface);
            android.graphics.Paint.FontMetricsInt fm = paint.getFontMetricsInt();
            return fm.descent - fm.ascent;
        }

        private View createSectionView(Context ctx, DeviceUiModel.DetailSection section, boolean technical) {
            float density = ctx.getResources().getDisplayMetrics().density;
            LinearLayout container = new LinearLayout(ctx);
            container.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams containerLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            containerLp.bottomMargin = Math.round(10 * density);
            container.setLayoutParams(containerLp);

            TextView header = new TextView(ctx);
            header.setText(section.title);
            header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            header.setTypeface(null, Typeface.BOLD);
            header.setLetterSpacing(0.06f);
            header.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            header.setAlpha(0.65f);
            LinearLayout.LayoutParams headerLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            headerLp.bottomMargin = Math.round(4 * density);
            header.setLayoutParams(headerLp);
            container.addView(header);

            for (DeviceUiModel.DetailRow row : section.rows) {
                container.addView(createDetailRowView(ctx, row, technical));
            }
            return container;
        }

        private View createDetailRowView(Context ctx, DeviceUiModel.DetailRow row, boolean technical) {
            float density = ctx.getResources().getDisplayMetrics().density;
            LinearLayout rowLayout = new LinearLayout(ctx);
            rowLayout.setOrientation(LinearLayout.HORIZONTAL);
            rowLayout.setBaselineAligned(false);
            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            rowLp.bottomMargin = Math.round((technical ? 5 : 4) * density);
            rowLayout.setLayoutParams(rowLp);

            TextView labelView = new TextView(ctx);
            labelView.setText(row.label);
            labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, technical ? 10.5f : 12f);
            labelView.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnSurface));
            labelView.setAlpha(technical ? 0.56f : 0.65f);
            if (technical) {
                labelView.setTypeface(Typeface.MONOSPACE);
            }
            LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                    Math.round((technical ? 124 : 112) * density),
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            labelLp.setMarginEnd(Math.round(8 * density));
            labelView.setLayoutParams(labelLp);

            TextView valueView = new TextView(ctx);
            valueView.setText(row.value);
            valueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, technical ? 10.5f : 12f);
            valueView.setTextColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorOnBackground));
            valueView.setAlpha(technical ? 0.80f : 0.92f);
            valueView.setTextIsSelectable(true);
            if (technical || "mac".equals(row.key) || "serial_number".equals(row.key)) {
                valueView.setTypeface(Typeface.MONOSPACE);
            }
            valueView.setEllipsize(TextUtils.TruncateAt.END);
            LinearLayout.LayoutParams valueLp = new LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    1f
            );
            valueView.setLayoutParams(valueLp);

            rowLayout.addView(labelView);
            rowLayout.addView(valueView);
            return rowLayout;
        }

        private void applyCardBackground(Context ctx, boolean expanded) {
            float density = ctx.getResources().getDisplayMetrics().density;
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(36 * density);
            int strokePx = Math.max(1, Math.round(density));
            if (expanded) {
                int primary = resolveThemeColor(ctx, androidx.appcompat.R.attr.colorPrimary);
                bg.setColor(resolveThemeColor(ctx, com.google.android.material.R.attr.colorSurface));
                bg.setStroke(strokePx, ColorUtils.setAlphaComponent(primary, 120));
            } else {
                bg.setColor(resolveThemeColor(ctx, android.R.attr.colorBackground));
                bg.setStroke(strokePx, resolveThemeColor(ctx, R.attr.colorBackground10));
            }
            deviceCardRoot.setBackground(bg);
        }

        private void cancelCurrentAnimator() {
            if (pendingPreDrawListener != null) {
                ViewTreeObserver vto = detailsPanel.getViewTreeObserver();
                if (vto.isAlive()) {
                    vto.removeOnPreDrawListener(pendingPreDrawListener);
                }
                pendingPreDrawListener = null;
            }
            if (currentAnimator != null) {
                currentAnimator.cancel();
                currentAnimator = null;
            }
            accessoryImageView.animate().cancel();
        }

        private int expand() {
            cancelCurrentAnimator();
            applyCardBackground(itemView.getContext(), true);
            matchedPortsContainer.setVisibility(View.GONE);
            accessoryImageView.animate().rotation(90f).setDuration(240L).start();

            detailsPanel.setVisibility(View.VISIBLE);
            detailsPanel.setAlpha(0f);

            int parentWidth = ((View) detailsPanel.getParent()).getWidth();
            if (parentWidth > 0) {
                int targetHeight = startExpandAnimation(detailsPanel.getWidth() > 0 ? detailsPanel.getWidth() : parentWidth);
                return buttonPanel.getHeight() + targetHeight;
            } else {
                pendingPreDrawListener = new ViewTreeObserver.OnPreDrawListener() {
                    @Override
                    public boolean onPreDraw() {
                        ViewTreeObserver vto = detailsPanel.getViewTreeObserver();
                        if (vto.isAlive()) {
                            vto.removeOnPreDrawListener(this);
                        }
                        if (pendingPreDrawListener == this) {
                            pendingPreDrawListener = null;
                        }
                        int width = ((View) detailsPanel.getParent()).getWidth();
                        startExpandAnimation(detailsPanel.getWidth() > 0 ? detailsPanel.getWidth() : width);
                        return true;
                    }
                };
                detailsPanel.getViewTreeObserver().addOnPreDrawListener(pendingPreDrawListener);
                return 0;
            }
        }

        private int startExpandAnimation(int availableWidth) {
            final ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
            lp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            detailsPanel.setLayoutParams(lp);
            detailsPanel.forceLayout();

            int widthSpec = View.MeasureSpec.makeMeasureSpec(availableWidth, View.MeasureSpec.EXACTLY);
            int heightSpec = View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED);
            detailsPanel.measure(widthSpec, heightSpec);
            final int targetHeight = detailsPanel.getMeasuredHeight();

            if (targetHeight <= 0) {
                lp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
                detailsPanel.setLayoutParams(lp);
                detailsPanel.setAlpha(1f);
                return 0;
            }

            lp.height = 0;
            detailsPanel.setLayoutParams(lp);

            ValueAnimator animator = ValueAnimator.ofInt(0, targetHeight);
            animator.setDuration(260L);
            animator.setInterpolator(new DecelerateInterpolator());
            animator.addUpdateListener(animation -> {
                lp.height = (int) animation.getAnimatedValue();
                detailsPanel.setLayoutParams(lp);
                detailsPanel.setAlpha(animation.getAnimatedFraction());
            });
            animator.addListener(new AnimatorListenerAdapter() {
                private boolean cancelled = false;

                @Override
                public void onAnimationCancel(Animator animation) {
                    cancelled = true;
                }

                @Override
                public void onAnimationEnd(Animator animation) {
                    if (currentAnimator == animation) {
                        currentAnimator = null;
                    }
                    if (!cancelled) {
                        lp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
                        detailsPanel.setLayoutParams(lp);
                        detailsPanel.setAlpha(1f);
                    }
                }
            });
            currentAnimator = animator;
            animator.start();
            return targetHeight;
        }

        private void collapse() {
            cancelCurrentAnimator();
            applyCardBackground(itemView.getContext(), false);
            matchedPortsContainer.setVisibility(hasMatchedPorts ? View.VISIBLE : View.GONE);
            accessoryImageView.animate().rotation(0f).setDuration(220L).start();

            final int initialHeight = detailsPanel.getMeasuredHeight();
            if (initialHeight <= 0) {
                ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
                lp.height = 0;
                detailsPanel.setLayoutParams(lp);
                detailsPanel.setVisibility(View.GONE);
                detailsPanel.setAlpha(0f);
                return;
            }

            ValueAnimator animator = ValueAnimator.ofInt(initialHeight, 0);
            animator.setDuration(220L);
            animator.setInterpolator(new DecelerateInterpolator());
            animator.addUpdateListener(animation -> {
                ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
                lp.height = (int) animation.getAnimatedValue();
                detailsPanel.setLayoutParams(lp);
                detailsPanel.setAlpha(1f - animation.getAnimatedFraction());
            });
            animator.addListener(new AnimatorListenerAdapter() {
                private boolean cancelled = false;

                @Override
                public void onAnimationCancel(Animator animation) {
                    cancelled = true;
                }

                @Override
                public void onAnimationEnd(Animator animation) {
                    if (currentAnimator == animation) {
                        currentAnimator = null;
                    }
                    if (!cancelled) {
                        ViewGroup.LayoutParams lp = detailsPanel.getLayoutParams();
                        lp.height = 0;
                        detailsPanel.setLayoutParams(lp);
                        detailsPanel.setVisibility(View.GONE);
                        detailsPanel.setAlpha(0f);
                    }
                }
            });
            currentAnimator = animator;
            animator.start();
        }

        private static int iconResFor(DeviceUiModel.DeviceIcon icon) {
            switch (icon) {
                case PHONE:
                    return R.drawable.ic_phone;
                case TABLET:
                    return R.drawable.ic_tablet;
                case ROUTER:
                    return R.drawable.ic_router;
                case DNS:
                    return R.drawable.ic_dns;
                case PRINTER:
                    return R.drawable.ic_printer;
                case CAMERA:
                    return R.drawable.ic_camera;
                case TV:
                    return R.drawable.ic_tv;
                case SPEAKER:
                    return R.drawable.ic_speaker;
                case NAS:
                    return R.drawable.ic_nas;
                case SWITCH:
                    return R.drawable.ic_switch;
                case COMPUTER:
                    return R.drawable.ic_computer;
                default:
                    return R.drawable.ic_device;
            }
        }

        private static boolean detectLightTheme(Context context) {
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

        private static int resolveThemeColor(Context context, int attr) {
            TypedValue tv = new TypedValue();
            if (context.getTheme().resolveAttribute(attr, tv, true)) {
                return tv.data;
            }
            return Color.WHITE;
        }
    }
}
