package com.av19.netanalyzer.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class CancellationTokenTest {

    @Test
    public void initialState_isNotCancelled() {
        CancellationToken token = new CancellationToken();
        assertFalse("El token no debería estar cancelado inicialmente", token.isCancelled());
    }

    @Test
    public void cancel_setsCancelledFlag() {
        CancellationToken token = new CancellationToken();
        token.cancel();
        assertTrue("El token debe estar cancelado después de llamar a cancel()", token.isCancelled());
    }

    @Test
    public void cancel_isIdempotent() {
        CancellationToken token = new CancellationToken();
        token.cancel();
        token.cancel(); // segunda llamada no debería cambiar nada
        assertTrue(token.isCancelled());
    }

    @Test
    public void multipleTokens_areIndependent() {
        CancellationToken token1 = new CancellationToken();
        CancellationToken token2 = new CancellationToken();

        token1.cancel();

        assertTrue(token1.isCancelled());
        assertFalse(token2.isCancelled());
    }

    @Test
    public void cancellation_isVolatile_shouldBeVisibleAcrossThreads() throws InterruptedException {
        final CancellationToken token = new CancellationToken();
        final boolean[] threadObserved = {false};

        Thread reader = new Thread(() -> {
            // Esperar activamente hasta que el token sea cancelado (simula uso real)
            while (!token.isCancelled()) {
                Thread.yield();
            }
            threadObserved[0] = true;
        });

        reader.start();
        // Pequeña pausa para asegurar que el hilo lector está en el bucle
        Thread.sleep(50);
        token.cancel();
        reader.join(1000); // esperar a que termine

        assertTrue(threadObserved[0]);
    }

    @Test
    public void listener_invokedExactlyOnceOnCancel() {
        CancellationToken token = new CancellationToken();
        AtomicInteger calls = new AtomicInteger(0);

        token.registerListener(calls::incrementAndGet);
        assertEquals(0, calls.get());

        token.cancel();
        token.cancel();
        assertEquals(1, calls.get());
    }

    @Test
    public void listener_registeredAfterCancel_invokedImmediately() {
        CancellationToken token = new CancellationToken();
        token.cancel();

        AtomicInteger calls = new AtomicInteger(0);
        token.registerListener(calls::incrementAndGet);
        assertEquals(1, calls.get());
    }

    @Test
    public void listener_unregisteredBeforeCancel_isNotInvoked() {
        CancellationToken token = new CancellationToken();
        AtomicInteger calls = new AtomicInteger(0);
        Runnable listener = calls::incrementAndGet;

        token.registerListener(listener);
        token.unregisterListener(listener);
        token.cancel();

        assertEquals(0, calls.get());
    }

    @Test
    public void listener_throwingException_doesNotBlockOtherListeners() {
        CancellationToken token = new CancellationToken();
        AtomicInteger calls = new AtomicInteger(0);

        token.registerListener(() -> {
            throw new RuntimeException("boom");
        });
        token.registerListener(calls::incrementAndGet);

        token.cancel();
        assertEquals(1, calls.get());
    }

    @Test
    public void listener_concurrentCancelAndRegister_invokesAtLeastOnceSafely() throws Exception {
        CancellationToken token = new CancellationToken();
        AtomicInteger calls = new AtomicInteger(0);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(2);

        Thread registrar = new Thread(() -> {
            try {
                start.await();
                token.registerListener(calls::incrementAndGet);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                done.countDown();
            }
        });

        Thread canceller = new Thread(() -> {
            try {
                start.await();
                token.cancel();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                done.countDown();
            }
        });

        registrar.start();
        canceller.start();
        start.countDown();
        assertTrue(done.await(2, TimeUnit.SECONDS));
        assertEquals(1, calls.get());
    }
}
