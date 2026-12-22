package com.av19.netanalyzer.utils;

import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

public class CancellationToken {
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final CopyOnWriteArrayList<Runnable> listeners = new CopyOnWriteArrayList<>();

    public void cancel() {
        if (cancelled.compareAndSet(false, true)) {
            for (Runnable listener : listeners) {
                safeRun(listener);
            }
            listeners.clear();
        }
    }

    public boolean isCancelled() {
        return cancelled.get();
    }

    public void registerListener(Runnable listener) {
        if (listener == null) {
            return;
        }
        if (cancelled.get()) {
            safeRun(listener);
            return;
        }
        listeners.add(listener);
        if (cancelled.get() && listeners.remove(listener)) {
            safeRun(listener);
        }
    }

    public void unregisterListener(Runnable listener) {
        if (listener == null) {
            return;
        }
        listeners.remove(listener);
    }

    private static void safeRun(Runnable listener) {
        try {
            listener.run();
        } catch (Throwable ignored) {
        }
    }
}
