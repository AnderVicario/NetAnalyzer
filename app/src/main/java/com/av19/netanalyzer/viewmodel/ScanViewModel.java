package com.av19.netanalyzer.viewmodel;

import android.app.Application;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.av19.netanalyzer.data.ScanRecord;
import com.av19.netanalyzer.data.ScanState;
import com.av19.netanalyzer.repository.ScanRepository;
import com.av19.netanalyzer.ui.devices.DeviceFilterState;

public class ScanViewModel extends AndroidViewModel {
    private final ScanRepository repository;
    private final MutableLiveData<DeviceFilterState> deviceFilterState =
            new MutableLiveData<>(new DeviceFilterState());
    private long scanStartTime = 0;

    public ScanViewModel(Application application) {
        super(application);
        repository = ScanRepository.getInstance();
    }

    public LiveData<ScanState> getScanState() {
        return repository.getScanState();
    }

    public LiveData<ScanRecord> getSelectedHistoryScan() {
        return repository.getSelectedHistoryScan();
    }

    public void selectHistoryScan(@Nullable ScanRecord record) {
        repository.selectHistoryScan(record);
    }

    public void clearSelectedHistoryScan() {
        repository.clearSelectedHistoryScan();
    }

    public void resetScan() {
        repository.reset();
    }

    public long getScanStartTime() {
        return scanStartTime;
    }

    public void setScanStartTime(long time) {
        scanStartTime = time;
    }

    @NonNull
    public LiveData<DeviceFilterState> getDeviceFilterState() {
        return deviceFilterState;
    }

    @NonNull
    public DeviceFilterState getDeviceFilterStateValue() {
        DeviceFilterState current = deviceFilterState.getValue();
        return current != null ? current : new DeviceFilterState();
    }

    public void setDeviceFilterState(@NonNull DeviceFilterState state) {
        deviceFilterState.setValue(state.copy());
    }
}