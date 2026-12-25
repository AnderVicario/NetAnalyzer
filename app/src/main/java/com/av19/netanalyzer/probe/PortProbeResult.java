package com.av19.netanalyzer.probe;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class PortProbeResult {
    public final boolean success;
    @NonNull
    public final String probeName;
    @Nullable
    public final String methodUsed;
    @Nullable
    public final String scheme;
    @Nullable
    public final Integer statusCode;
    @Nullable
    public final String statusLine;
    @NonNull
    public final List<String> rawLines;
    @Nullable
    public final String summary;
    @Nullable
    public final String errorMessage;

    private PortProbeResult(
            boolean success,
            @NonNull String probeName,
            @Nullable String methodUsed,
            @Nullable String scheme,
            @Nullable Integer statusCode,
            @Nullable String statusLine,
            @NonNull List<String> rawLines,
            @Nullable String summary,
            @Nullable String errorMessage
    ) {
        this.success = success;
        this.probeName = probeName;
        this.methodUsed = methodUsed;
        this.scheme = scheme;
        this.statusCode = statusCode;
        this.statusLine = statusLine;
        this.rawLines = Collections.unmodifiableList(new ArrayList<>(rawLines));
        this.summary = summary;
        this.errorMessage = errorMessage;
    }

    @NonNull
    public static PortProbeResult success(
            @NonNull String probeName,
            @Nullable String methodUsed,
            @Nullable String scheme,
            @Nullable Integer statusCode,
            @Nullable String statusLine,
            @NonNull List<String> rawLines,
            @Nullable String summary
    ) {
        return new PortProbeResult(
                true,
                probeName,
                methodUsed,
                scheme,
                statusCode,
                statusLine,
                rawLines,
                summary,
                null
        );
    }

    @NonNull
    public static PortProbeResult failure(@NonNull String probeName, @NonNull String errorMessage) {
        return new PortProbeResult(
                false,
                probeName,
                null,
                null,
                null,
                null,
                Collections.emptyList(),
                null,
                errorMessage
        );
    }

    @NonNull
    public String formatOutput() {
        if (rawLines.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rawLines.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(rawLines.get(i));
        }
        return sb.toString();
    }
}
