package com.av19.netanalyzer.probe;

import androidx.annotation.Nullable;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class PortProbeRegistry {

    private static final List<PortProbe> PROBES = Collections.unmodifiableList(Arrays.asList(
            new HttpHeadersProbe(),
            new SshAuthMethodsProbe(),
            new TelnetProbe()
    ));

    private PortProbeRegistry() {
    }

    @Nullable
    public static PortProbe findProbe(int port, @Nullable String serviceName) {
        for (PortProbe probe : PROBES) {
            if (probe.supports(port, serviceName)) {
                return probe;
            }
        }
        return null;
    }

    public static boolean isWebPort(int port, @Nullable String serviceName) {
        return HttpHeadersProbe.isHttpLike(port, serviceName);
    }
}
