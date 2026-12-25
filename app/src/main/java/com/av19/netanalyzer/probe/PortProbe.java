package com.av19.netanalyzer.probe;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

public interface PortProbe {
    @NonNull
    String getId();

    boolean supports(int port, @Nullable String serviceName);

    @NonNull
    PortProbeResult probe(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String path
    );
}
