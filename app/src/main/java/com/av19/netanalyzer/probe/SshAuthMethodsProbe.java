package com.av19.netanalyzer.probe;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Logger;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UserInfo;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SshAuthMethodsProbe implements PortProbe {

    public static final String PROBE_ID = "ssh-auth-methods";
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 3000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 3000;
    private static final int RANDOM_USERNAME_LENGTH = 5;
    private static final String LOG_AUTH_PREFIX = "Authentications that can continue:";
    private static final String LOG_REMOTE_VERSION_PREFIX = "Remote version string:";
    private static final Pattern AUTH_FAIL_METHODS_PATTERN =
            Pattern.compile("Auth fail for methods\\s+'([^']*)'", Pattern.CASE_INSENSITIVE);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    public SshAuthMethodsProbe() {
        this(DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS);
    }

    public SshAuthMethodsProbe(int connectTimeoutMs, int readTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    @NonNull
    @Override
    public String getId() {
        return PROBE_ID;
    }

    @Override
    public boolean supports(int port, @Nullable String serviceName) {
        if (port == 22 || port == 2222) {
            return true;
        }
        if (serviceName != null) {
            String lower = serviceName.trim().toLowerCase(Locale.ROOT);
            return "ssh".equals(lower)
                    || "sftp".equals(lower)
                    || lower.startsWith("ssh-")
                    || lower.endsWith("-ssh")
                    || lower.contains("openssh");
        }
        return false;
    }

    @NonNull
    public static String resolveUsername(@Nullable String rawUsername) {
        if (rawUsername != null) {
            String sanitized = rawUsername.replace("\r", "").replace("\n", "").trim();
            if (!sanitized.isEmpty()) {
                return sanitized;
            }
        }
        char[] chars = new char[RANDOM_USERNAME_LENGTH];
        for (int i = 0; i < chars.length; i++) {
            chars[i] = (char) ('a' + RANDOM.nextInt(26));
        }
        return new String(chars);
    }

    @NonNull
    public static List<String> parseAuthMethodsFromLogLine(@Nullable String logMessage) {
        if (logMessage == null) {
            return Collections.emptyList();
        }
        int idx = logMessage.indexOf(LOG_AUTH_PREFIX);
        if (idx < 0) {
            return Collections.emptyList();
        }
        String remainder = logMessage.substring(idx + LOG_AUTH_PREFIX.length());
        return splitMethods(remainder);
    }

    @NonNull
    public static List<String> parseAuthMethodsFromException(@Nullable String exceptionMessage) {
        if (exceptionMessage == null) {
            return Collections.emptyList();
        }
        Matcher matcher = AUTH_FAIL_METHODS_PATTERN.matcher(exceptionMessage);
        if (matcher.find()) {
            return splitMethods(matcher.group(1));
        }
        return Collections.emptyList();
    }

    @NonNull
    private static List<String> splitMethods(@Nullable String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> unique = new LinkedHashSet<>();
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                unique.add(trimmed);
            }
        }
        if (unique.isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(new ArrayList<>(unique));
    }

    @NonNull
    public static List<String> formatOutputLines(
            @Nullable String serverVersion,
            @NonNull String probedUser,
            @NonNull List<String> authMethods,
            @Nullable String banner
    ) {
        List<String> lines = new ArrayList<>();
        if (serverVersion != null && !serverVersion.trim().isEmpty()) {
            lines.add("Server: " + serverVersion.trim());
        }
        lines.add("User probed: " + probedUser);
        lines.add("Supported authentication methods:");
        if (authMethods.isEmpty()) {
            lines.add("  (none reported)");
        } else {
            for (String method : authMethods) {
                lines.add("  - " + method);
            }
        }
        if (banner != null && !banner.trim().isEmpty()) {
            lines.add("Banner:");
            for (String bannerLine : banner.split("\\r?\\n")) {
                lines.add("  " + bannerLine);
            }
        }
        return lines;
    }

    @NonNull
    @Override
    public PortProbeResult probe(
            @NonNull String host,
            int port,
            @Nullable String serviceName,
            @Nullable String param
    ) {
        String username = resolveUsername(param);
        AtomicReference<List<String>> capturedMethods = new AtomicReference<>(Collections.emptyList());
        AtomicReference<String> capturedBanner = new AtomicReference<>(null);
        AtomicReference<String> capturedVersion = new AtomicReference<>(null);

        Logger logger = new Logger() {
            @Override
            public boolean isEnabled(int level) {
                return level >= Logger.INFO;
            }

            @Override
            public void log(int level, String message) {
                if (message == null) {
                    return;
                }
                List<String> methods = parseAuthMethodsFromLogLine(message);
                if (!methods.isEmpty()) {
                    capturedMethods.set(methods);
                }
                int versionIdx = message.indexOf(LOG_REMOTE_VERSION_PREFIX);
                if (versionIdx >= 0) {
                    String version = message.substring(versionIdx + LOG_REMOTE_VERSION_PREFIX.length()).trim();
                    if (!version.isEmpty()) {
                        capturedVersion.set(version);
                    }
                }
            }
        };

        JSch jsch = new JSch();
        jsch.setInstanceLogger(logger);

        Session session = null;
        String serverVersion = null;
        String hostKeySummary = null;
        boolean authNoneAccepted = false;
        String failureMessage = null;

        try {
            session = jsch.getSession(username, host, port);
            session.setLogger(logger);
            session.setConfig("StrictHostKeyChecking", "no");
            session.setConfig("PreferredAuthentications", "none");
            session.setConfig("MaxAuthTries", "1");
            session.setTimeout(readTimeoutMs);
            session.setUserInfo(new UserInfo() {
                @Override
                public String getPassphrase() {
                    return null;
                }

                @Override
                public String getPassword() {
                    return null;
                }

                @Override
                public boolean promptPassword(String message) {
                    return false;
                }

                @Override
                public boolean promptPassphrase(String message) {
                    return false;
                }

                @Override
                public boolean promptYesNo(String message) {
                    return true;
                }

                @Override
                public void showMessage(String message) {
                    if (message != null && !message.trim().isEmpty()) {
                        capturedBanner.set(message);
                    }
                }
            });

            session.connect(connectTimeoutMs);
            authNoneAccepted = true;
        } catch (JSchException e) {
            if (capturedMethods.get().isEmpty()) {
                List<String> fromEx = parseAuthMethodsFromException(e.getMessage());
                if (!fromEx.isEmpty()) {
                    capturedMethods.set(fromEx);
                }
            }
            failureMessage = safeMessage(e);
        } catch (Exception e) {
            failureMessage = safeMessage(e);
        } finally {
            if (session != null) {
                try {
                    String sv = session.getServerVersion();
                    if (sv != null && !sv.trim().isEmpty()) {
                        serverVersion = sv.trim();
                    }
                } catch (Exception ignored) {
                }
                try {
                    HostKey hk = session.getHostKey();
                    if (hk != null) {
                        StringBuilder sb = new StringBuilder();
                        String type = hk.getType();
                        if (type != null && !type.isEmpty()) {
                            sb.append("Type: ").append(type);
                        }
                        String fp = hk.getFingerPrint(jsch);
                        if (fp != null && !fp.isEmpty()) {
                            if (sb.length() > 0) sb.append('\n');
                            sb.append("Fingerprint: ").append(fp);
                        }
                        if (sb.length() > 0) {
                            hostKeySummary = sb.toString();
                        }
                    }
                } catch (Exception ignored) {
                }
                try {
                    session.disconnect();
                } catch (Exception ignored) {
                }
            }
        }

        if (serverVersion == null) {
            serverVersion = capturedVersion.get();
        }

        List<String> methods = authNoneAccepted
                ? Collections.singletonList("none")
                : capturedMethods.get();

        if (!authNoneAccepted && methods.isEmpty()) {
            String err = failureMessage != null ? failureMessage : "SSH authentication enumeration failed";
            if (serverVersion != null && !serverVersion.isEmpty()) {
                err = serverVersion + " — " + err;
            }
            return PortProbeResult.failure(PROBE_ID, err);
        }

        List<String> outputLines = formatOutputLines(serverVersion, username, methods, capturedBanner.get());
        String badgeMethod = methods.isEmpty() ? "SSH" : "SSH · " + methods.size();
        return PortProbeResult.success(
                PROBE_ID,
                badgeMethod,
                null,
                null,
                serverVersion,
                outputLines,
                hostKeySummary
        );
    }

    private static String safeMessage(Throwable t) {
        String msg = t.getMessage();
        if (msg == null || msg.trim().isEmpty()) {
            return t.getClass().getSimpleName();
        }
        return msg.trim();
    }
}
