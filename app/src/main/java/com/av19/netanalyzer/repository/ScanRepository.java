package com.av19.netanalyzer.repository;

import android.os.Looper;

import androidx.annotation.Nullable;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.av19.netanalyzer.data.DeviceInfo;
import com.av19.netanalyzer.data.NetworkInfo;
import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;

import java.util.List;
import java.util.Map;

public class ScanRepository {
    private static volatile ScanRepository instance;
    private final MutableLiveData<ScanState> state = new MutableLiveData<>(ScanState.idle());
    private final MutableLiveData<ScanRecord> selectedHistoryScan = new MutableLiveData<>(null);
    private volatile long liveScanStartTime = 0L;

    private ScanRepository() {
    }

    public static ScanRepository getInstance() {
        if (instance == null) {
            synchronized (ScanRepository.class) {
                if (instance == null) {
                    instance = new ScanRepository();
                }
            }
        }
        return instance;
    }

    public LiveData<ScanState> getScanState() {
        return state;
    }

    public LiveData<ScanRecord> getSelectedHistoryScan() {
        return selectedHistoryScan;
    }

    @Nullable
    public ScanRecord getSelectedHistoryScanValue() {
        return selectedHistoryScan.getValue();
    }

    public void selectHistoryScan(@Nullable ScanRecord record) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            selectedHistoryScan.setValue(record);
        } else {
            selectedHistoryScan.postValue(record);
        }
    }

    public void clearSelectedHistoryScan() {
        selectHistoryScan(null);
    }

    public long getLiveScanStartTime() {
        return liveScanStartTime;
    }

    public void setLiveScanStartTime(long startTime) {
        this.liveScanStartTime = startTime;
    }

    // Called by ScanService to update state
    public void updateState(ScanState newState) {
        state.postValue(newState);
    }

    // Convenience methods for the service
    public void setScanning(int progress, ScanState.Phase phase, String currentMethod, String currentHost, List<DeviceInfo> devices, NetworkInfo networkInfo) {
        updateState(ScanState.scanning(progress, phase, currentMethod, currentHost, devices, networkInfo));
    }

    public void setScanning(int progress, ScanState.Phase phase, String currentMethod, String currentHost,
                            List<DeviceInfo> devices, NetworkInfo networkInfo,
                            Map<String, Integer> methodProgress, int completedUnits, int totalUnits) {
        updateState(ScanState.scanning(progress, phase, currentMethod, currentHost, devices, networkInfo,
                methodProgress, completedUnits, totalUnits));
    }

    public void setCompleted(List<DeviceInfo> devices, NetworkInfo networkInfo) {
        updateState(ScanState.completed(devices, networkInfo));
    }

    public void setError(String error, ScanState.Phase phase, String currentMethod) {
        updateState(ScanState.error(error, phase, currentMethod));
    }

    public void reset() {
        updateState(ScanState.idle());
    }

    // Método para cargar dispositivos desde un historial importado
    public void loadDevicesFromHistory(List<DeviceInfo> devices, NetworkInfo networkInfo) {
        NetworkInfo effectiveNetworkInfo = networkInfo;
        if (effectiveNetworkInfo == null) {
            ScanState current = state.getValue();
            if (current != null) {
                effectiveNetworkInfo = current.getNetworkInfo();
            }
        }
        updateState(ScanState.completed(devices, effectiveNetworkInfo));
    }
}