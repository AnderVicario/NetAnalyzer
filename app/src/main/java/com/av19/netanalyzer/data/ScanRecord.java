package com.av19.netanalyzer.data;

import androidx.annotation.Nullable;

import java.util.List;

public class ScanRecord {
    private long timestamp;
    private long durationSec;
    private int deviceCount;
    private List<DeviceInfo> devices;
    @Nullable
    private String networkName;
    @Nullable
    private String networkCidr;
    @Nullable
    private String connectionType;
    @Nullable
    private String scanLevel;

    public ScanRecord() {
    } // para Gson

    public ScanRecord(long timestamp, long durationSec, int deviceCount, List<DeviceInfo> devices) {
        this(timestamp, durationSec, deviceCount, devices, null, null, null, null);
    }

    public ScanRecord(long timestamp, long durationSec, int deviceCount, List<DeviceInfo> devices,
                      @Nullable String networkName, @Nullable String networkCidr,
                      @Nullable String connectionType, @Nullable String scanLevel) {
        this.timestamp = timestamp;
        this.durationSec = durationSec;
        this.deviceCount = deviceCount;
        this.devices = devices;
        this.networkName = networkName;
        this.networkCidr = networkCidr;
        this.connectionType = connectionType;
        this.scanLevel = scanLevel;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public long getDurationSec() {
        return durationSec;
    }

    public int getDeviceCount() {
        return deviceCount;
    }

    public List<DeviceInfo> getDevices() {
        return devices;
    }

    @Nullable
    public String getNetworkName() {
        return networkName;
    }

    @Nullable
    public String getNetworkCidr() {
        return networkCidr;
    }

    @Nullable
    public String getConnectionType() {
        return connectionType;
    }

    @Nullable
    public String getScanLevel() {
        return scanLevel;
    }
}
