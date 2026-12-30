package com.av19.netanalyzer.ui.devices;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable-friendly mutable state container for all search, filter, and sort criteria
 * on the Devices screen.
 */
public final class DeviceFilterState {

    public enum PortMatchMode {
        ANY,
        ALL
    }

    public enum PortCountRange {
        ANY,
        ZERO,
        ONE_TO_TWO,
        THREE_TO_FIVE,
        MORE_THAN_FIVE
    }

    public enum ProtocolEvidence {
        SNMP,
        SNMP_WEAK,
        MDNS,
        SSDP,
        WSD_ONVIF,
        NETBIOS,
        RDNS,
        WEB_UI
    }

    public enum IdentityFilter {
        HAS_HOSTNAME,
        UNIDENTIFIED,
        PRIVATE_MAC_LAA,
        CONFIRMED_OS,
        TTL_ONLY_OS
    }

    public enum DeviceCategory {
        INFRA_NETWORK,
        SERVERS_NAS,
        CAMERAS,
        PRINTERS,
        COMPUTERS,
        MEDIA,
        MOBILE
    }

    public enum SortOrder {
        IP_ASC,
        OPEN_PORTS_DESC,
        NAME_ASC,
        VENDOR_ASC
    }

    private String query = "";
    private final EnumSet<DeviceFilter.QuickFilter> quickFilters = EnumSet.noneOf(DeviceFilter.QuickFilter.class);
    private String includePortsExpr = "";
    private String excludePortsExpr = "";
    private PortMatchMode portMatchMode = PortMatchMode.ANY;
    private PortCountRange portCountRange = PortCountRange.ANY;
    private final EnumSet<ProtocolEvidence> protocols = EnumSet.noneOf(ProtocolEvidence.class);
    private final EnumSet<IdentityFilter> identityFilters = EnumSet.noneOf(IdentityFilter.class);
    private final EnumSet<DeviceUiModel.RoleType> roles = EnumSet.noneOf(DeviceUiModel.RoleType.class);
    private final EnumSet<DeviceCategory> categories = EnumSet.noneOf(DeviceCategory.class);
    private String ipFilter = "";
    private String workgroup = "";
    private SortOrder sortOrder = SortOrder.IP_ASC;

    public DeviceFilterState() {
    }

    @NonNull
    public DeviceFilterState copy() {
        DeviceFilterState copy = new DeviceFilterState();
        copy.query = this.query;
        copy.quickFilters.addAll(this.quickFilters);
        copy.includePortsExpr = this.includePortsExpr;
        copy.excludePortsExpr = this.excludePortsExpr;
        copy.portMatchMode = this.portMatchMode;
        copy.portCountRange = this.portCountRange;
        copy.protocols.addAll(this.protocols);
        copy.identityFilters.addAll(this.identityFilters);
        copy.roles.addAll(this.roles);
        copy.categories.addAll(this.categories);
        copy.ipFilter = this.ipFilter;
        copy.workgroup = this.workgroup;
        copy.sortOrder = this.sortOrder;
        return copy;
    }

    public void resetAll() {
        query = "";
        resetSheetAndQuickFilters();
    }

    public void resetSheetAndQuickFilters() {
        quickFilters.clear();
        resetSheetFiltersOnly();
    }

    public void resetSheetFiltersOnly() {
        includePortsExpr = "";
        excludePortsExpr = "";
        portMatchMode = PortMatchMode.ANY;
        portCountRange = PortCountRange.ANY;
        protocols.clear();
        identityFilters.clear();
        roles.clear();
        categories.clear();
        ipFilter = "";
        workgroup = "";
        sortOrder = SortOrder.IP_ASC;
    }

    public boolean hasActiveFiltersOrSort() {
        return !query.trim().isEmpty()
                || !quickFilters.isEmpty()
                || countSheetFilters() > 0;
    }

    public boolean hasAnyFilterExcludingSort() {
        return !query.trim().isEmpty()
                || !quickFilters.isEmpty()
                || countSheetFiltersExcludingSort() > 0;
    }

    public int countSheetFilters() {
        int count = countSheetFiltersExcludingSort();
        if (sortOrder != SortOrder.IP_ASC) {
            count++;
        }
        return count;
    }

    public int countSheetFiltersExcludingSort() {
        int count = 0;
        if (!includePortsExpr.trim().isEmpty()) count++;
        if (!excludePortsExpr.trim().isEmpty()) count++;
        if (portCountRange != PortCountRange.ANY) count++;
        count += protocols.size();
        count += identityFilters.size();
        count += roles.size();
        count += categories.size();
        if (!ipFilter.trim().isEmpty()) count++;
        if (!workgroup.trim().isEmpty()) count++;
        return count;
    }

    @NonNull
    public String getQuery() {
        return query;
    }

    public void setQuery(@Nullable String query) {
        this.query = query != null ? query : "";
    }

    @NonNull
    public Set<DeviceFilter.QuickFilter> getQuickFilters() {
        return quickFilters;
    }

    public void toggleQuickFilter(@NonNull DeviceFilter.QuickFilter filter) {
        if (filter == DeviceFilter.QuickFilter.ALL) {
            quickFilters.clear();
            return;
        }
        if (quickFilters.contains(filter)) {
            quickFilters.remove(filter);
        } else {
            quickFilters.add(filter);
        }
    }

    @NonNull
    public String getIncludePortsExpr() {
        return includePortsExpr;
    }

    public void setIncludePortsExpr(@Nullable String includePortsExpr) {
        this.includePortsExpr = includePortsExpr != null ? includePortsExpr.trim() : "";
    }

    @NonNull
    public String getExcludePortsExpr() {
        return excludePortsExpr;
    }

    public void setExcludePortsExpr(@Nullable String excludePortsExpr) {
        this.excludePortsExpr = excludePortsExpr != null ? excludePortsExpr.trim() : "";
    }

    @NonNull
    public PortMatchMode getPortMatchMode() {
        return portMatchMode;
    }

    public void setPortMatchMode(@Nullable PortMatchMode portMatchMode) {
        this.portMatchMode = portMatchMode != null ? portMatchMode : PortMatchMode.ANY;
    }

    @NonNull
    public PortCountRange getPortCountRange() {
        return portCountRange;
    }

    public void setPortCountRange(@Nullable PortCountRange portCountRange) {
        this.portCountRange = portCountRange != null ? portCountRange : PortCountRange.ANY;
    }

    @NonNull
    public Set<ProtocolEvidence> getProtocols() {
        return protocols;
    }

    @NonNull
    public Set<IdentityFilter> getIdentityFilters() {
        return identityFilters;
    }

    @NonNull
    public Set<DeviceUiModel.RoleType> getRoles() {
        return roles;
    }

    @NonNull
    public Set<DeviceCategory> getCategories() {
        return categories;
    }

    @NonNull
    public String getIpFilter() {
        return ipFilter;
    }

    public void setIpFilter(@Nullable String ipFilter) {
        this.ipFilter = ipFilter != null ? ipFilter.trim() : "";
    }

    @NonNull
    public String getWorkgroup() {
        return workgroup;
    }

    public void setWorkgroup(@Nullable String workgroup) {
        this.workgroup = workgroup != null ? workgroup.trim() : "";
    }

    @NonNull
    public SortOrder getSortOrder() {
        return sortOrder;
    }

    public void setSortOrder(@Nullable SortOrder sortOrder) {
        this.sortOrder = sortOrder != null ? sortOrder : SortOrder.IP_ASC;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DeviceFilterState)) return false;
        DeviceFilterState that = (DeviceFilterState) o;
        return Objects.equals(query, that.query)
                && Objects.equals(quickFilters, that.quickFilters)
                && Objects.equals(includePortsExpr, that.includePortsExpr)
                && Objects.equals(excludePortsExpr, that.excludePortsExpr)
                && portMatchMode == that.portMatchMode
                && portCountRange == that.portCountRange
                && Objects.equals(protocols, that.protocols)
                && Objects.equals(identityFilters, that.identityFilters)
                && Objects.equals(roles, that.roles)
                && Objects.equals(categories, that.categories)
                && Objects.equals(ipFilter, that.ipFilter)
                && Objects.equals(workgroup, that.workgroup)
                && sortOrder == that.sortOrder;
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                query,
                quickFilters,
                includePortsExpr,
                excludePortsExpr,
                portMatchMode,
                portCountRange,
                protocols,
                identityFilters,
                roles,
                categories,
                ipFilter,
                workgroup,
                sortOrder
        );
    }
}
